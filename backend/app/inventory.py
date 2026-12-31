"""Transactional source snapshots, searchable assets and IP decisions for SQLite."""

import csv
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from io import BytesIO, StringIO
from ipaddress import ip_address
from zipfile import ZipFile

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import Response
from openpyxl import Workbook, load_workbook
from openpyxl.cell import WriteOnlyCell
from pydantic import BaseModel
from sqlalchemy.orm import Session

router = APIRouter(prefix="/inventory")

from . import mde_query as mde

CLOUD = ("CN", "Global")
SOURCES = (*CLOUD, "MDE", "网络设备", "FQDN")
HEADERS = {
    "CN": ["CSP", "Location", "Instance_Name", "Private_IP", "Project", "Function_Group", "state"],
    "网络设备": ["city", "ip_address", "system name"],
    "FQDN": ["region", "team", "owner", "fqdn/ip", "port1"],
}
HEADERS["Global"] = HEADERS["CN"] + ["SID"]


def now():
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")


def dump(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str)


def init(db):
    # Never use executescript here, since it implicitly commits the caller's transaction.
    con = db.connection().connection
    for statement in (
        "CREATE TABLE IF NOT EXISTS inv_sync(source TEXT PRIMARY KEY, stamp TEXT, stats TEXT)",
        """CREATE TABLE IF NOT EXISTS inv_row(
        id INTEGER PRIMARY KEY, source TEXT, identity TEXT, name TEXT, ips TEXT, raw TEXT,
        active INTEGER, stamp TEXT, aid INTEGER, UNIQUE(source,identity))""",
        """CREATE TABLE IF NOT EXISTS inv_asset(
        id INTEGER PRIMARY KEY AUTOINCREMENT, summary TEXT, searchable TEXT, stamp TEXT)""",
        """CREATE TABLE IF NOT EXISTS inv_event(
        id INTEGER PRIMARY KEY, rid INTEGER, source TEXT, name TEXT, stamp TEXT,
        kind TEXT, before_ip TEXT, after_ip TEXT, changes TEXT, decision TEXT, decided TEXT)""",
        "CREATE TABLE IF NOT EXISTS inv_event_clear(id INTEGER PRIMARY KEY, through_id INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS inv_by_row ON inv_event(rid,id)",
        "CREATE INDEX IF NOT EXISTS inv_by_asset ON inv_row(aid)",
        "CREATE INDEX IF NOT EXISTS inv_pending ON inv_event(decision,id)",
    ):
        con.execute(statement)
    ensure_ip_history(con)
    return con


def clean(value):
    return "" if value is None else str(value).strip()


def csv_records(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16")
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = data.decode("gb18030")
    if "\x00" in text:
        raise ValueError("CSV 含无效字符，请另存为 UTF-8")
    first = text.partition("\n")[0].rstrip("\r")
    delimiters = ",;\t"
    delimiter = max(delimiters, key=first.count)
    if len(first) == 5 and first[:4].lower() == "sep=" and first[4] in delimiters:
        delimiter = first[4]
        text = text.partition("\n")[2]
    return csv.reader(StringIO(text, newline=""), delimiter=delimiter, strict=True)


def read_inventory(source, data, filename=""):
    if len(data) > 32 * 1024**2:
        raise HTTPException(413, "导入文件不能超过 32 MB")
    if source not in HEADERS:
        raise HTTPException(422, "请选择可导入的数据源")
    is_csv = filename.lower().endswith(".csv")
    try:
        if is_csv:
            values = csv_records(data)
        elif data.startswith(b"\xd0\xcf"):
            import xlrd

            sheet = xlrd.open_workbook(file_contents=data).sheet_by_index(0)
            values = (sheet.row_values(i) for i in range(sheet.nrows))
        else:
            with ZipFile(BytesIO(data)) as z:
                if sum(f.file_size for f in z.infolist()) > 160 * 1024**2:
                    raise ValueError("工作簿过大")
            book = load_workbook(BytesIO(data), read_only=True, data_only=True)
            values = iter(book.worksheets[0].values)
        headers = [clean(h) for h in next(values)]
        fields = [h for h in headers if h]
        missing = set(HEADERS[source]) - set(fields)
        if missing or len(set(fields)) != len(fields):
            raise ValueError("表头重复或缺少 " + "、".join(sorted(missing)))
        if source == "CN" and "SID" in fields:
            raise ValueError("含 SID 的表请导入 Global")
        rows = []
        for n, cells in enumerate(values, 2):
            if is_csv and len(cells) != len(headers):
                if not any(clean(v) for v in cells):
                    continue
                raise ValueError(f"CSV 第 {n} 条记录列数与表头不一致，请检查分隔符及引号")
            row = {
                h: clean(int(v) if isinstance(v, float) and v.is_integer() else v)
                for h, v in zip(headers, cells)
                if h
            }
            if not any(row.values()):
                continue
            if source in CLOUD:
                name, addr = row["Instance_Name"], row["Private_IP"]
            elif source == "网络设备":
                name, addr = row["system name"], row["ip_address"]
            else:
                name, addr = row["fqdn/ip"], ""
                if not name:
                    raise ValueError(f"第 {n} 行缺少域名或 IP")
            if not name and not addr:
                raise ValueError(f"第 {n} 行缺少名称和地址")
            if addr:
                addresses(addr, strict=True)
            rows.append(row)
        if not rows:
            raise ValueError("空表不能覆盖已有资产")
        return rows
    except Exception as exc:
        raise HTTPException(422, f"导入失败，原数据保留。请检查文件格式及表头。{exc}") from exc


def ports(row):
    result = set()
    for i in range(1, 11):
        for v in re.split(r"[,;，；\s]+", row.get(f"port{i}", "")):
            if v:
                result.add(v)
    return ",".join(sorted(result))


def addresses(value, strict=False):
    result = set()
    for item in mde._asset_match_values(value):
        for token in re.split(r"[,;，；\s]+", item):
            if not token:
                continue
            try:
                result.add(str(ip_address(token)))
            except ValueError:
                if strict:
                    raise ValueError("无效 IP " + token)
    return ", ".join(sorted(result))


def normalized(source, row):
    if source in CLOUD:
        name, ip = row.get("Instance_Name"), row.get("Private_IP")
    elif source == "MDE":
        name, ip = clean(row.get("DeviceName")).split(".")[0], row.get("IPAddresses")
    elif source == "网络设备":
        name, ip = row.get("system name"), row.get("ip_address")
    else:
        name = ip = row["fqdn/ip"]
    return clean(name).lower(), addresses(ip)


def identity_hint(source, row, ips):
    if source == "MDE":
        return clean(row.get("DeviceId")).lower()
    if source == "FQDN":
        return dump([row["region"], row["team"], row["owner"]])
    return dump([row.get("city"), row.get("Location"), row.get("VPC"), ips])


def event(con, rid, source, name, stamp, kind, old="", new="", changes=None, decision=""):
    con.execute(
        "INSERT INTO inv_event VALUES(NULL,?,?,?,?,?,?,?,?,?,?)",
        (rid, source, name, stamp, kind, old, new, dump(changes or {}), decision, ""),
    )


def sync(db, source, rows, stamp, rules):
    con = init(db)
    previous = {
        key: (rid, raw, ips, active)
        for key, rid, raw, ips, active in con.execute(
            "SELECT identity,id,raw,ips,active FROM inv_row WHERE source=?", (source,)
        )
    }
    items = [(*normalized(source, row), row) for row in rows]
    names = Counter(name for name, _, _ in items)
    services = Counter((name, ports(row)) for name, _, row in items) if source == "FQDN" else {}
    stats = dict.fromkeys(["新增", "变更", "恢复", "下线", "未变化"], 0)
    stats["总数"] = len(rows)
    # Resolve a repeated name by a source-specific identifier only. Never use
    # an IP across different names, even if a previous address was reassigned.
    known = defaultdict(list)
    mde_ids = {}
    for old_key, (_, raw, ips, active) in previous.items():
        old = json.loads(raw)
        if source == "MDE":
            mde_ids[identity_hint(source, old, ips)] = old_key
            continue
        old_name, _ = normalized(source, old)
        base = dump([old_name, ports(old) if source == "FQDN" else ""])
        known[base].append((old_key, identity_hint(source, old, ips), active))
    seen = set()
    changed_ips = []
    for name, ips, row in items:
        base = dump([name, ports(row) if source == "FQDN" else ""])
        hint = identity_hint(source, row, ips)
        repeated = (services[name, ports(row)] if source == "FQDN" else names[name]) > 1
        choices = [(k, h, live) for k, h, live in known[base] if k not in seen]
        exact = [k for k, h, _ in choices if h == hint]
        live = [k for k, _, active in choices if active]
        key = None
        if source == "MDE":
            # Preserve existing row IDs and history even when devices share a name.
            key = mde_ids.get(hint)
        elif exact:
            key = exact[0]
        elif name and not repeated:
            if len(live) == 1:
                key = live[0]
            elif len(choices) == 1:
                key = choices[0][0]
        if key is None:
            key = base if name and not repeated else dump([base, hint])
            if source == "MDE":
                key = dump(["DeviceId", hint])
            index = 0
            while key in seen or key in previous:
                index += 1
                key = dump([base, hint, index])
        seen.add(key)
        rid, raw, old_ip, active = previous.pop(key, (None, "{}", "", False))
        before = json.loads(raw)
        changes = {
            k: [before.get(k), row.get(k)]
            for k in before.keys() | row.keys()
            if k != "AssetType" and before.get(k) != row.get(k)
        }
        kind = "新增" if not rid else "恢复" if not active else "变更" if changes else "未变化"
        stats[kind] += 1
        if rid:
            con.execute(
                "UPDATE inv_row SET raw=?,ips=?,name=?,active=1,stamp=? WHERE id=?",
                (dump(row), ips, name, stamp, rid),
            )
        else:
            rid = con.execute(
                "INSERT INTO inv_row VALUES(NULL,?,?,?,?,?,1,?,NULL)",
                (source, key, name, ips, dump(row), stamp),
            ).lastrowid
        if kind != "未变化":
            event(con, rid, source, name, stamp, kind, old_ip, ips, changes if before else {})
        if rid and before and old_ip != ips:
            changed_ips.append((rid, name, old_ip, ips, bool(active and old_ip and ips)))
    for rid, raw, ips, active in previous.values():
        if active:
            stats["下线"] += 1
            con.execute("UPDATE inv_row SET active=0,stamp=? WHERE id=?", (stamp, rid))
            event(con, rid, source, normalized(source, json.loads(raw))[0], stamp, "下线", ips)
    con.execute("INSERT OR REPLACE INTO inv_sync VALUES(?,?,?)", (source, stamp, dump(stats)))
    rebuild(con, rules, source, stamp, changed_ips)
    return stats


def compatible(cloud, endpoint):
    os = cloud.get("Operating_System") or cloud.get("Operation_System") or ""
    platform = clean(endpoint.get("OSPlatform")).lower()
    if os and platform:
        if ("win" in os.lower()) != platform.startswith("win"):
            return False
    a, b = cloud.get("Function_Group"), endpoint.get("MachineGroup")
    return not (a in ("SCCHK", "SCCTW") and b in ("SCCHK", "SCCTW") and a != b)


def groups(con):
    by_name = defaultdict(list)
    for rid, src, name, ips, raw, active, stamp, aid in con.execute(
        "SELECT id,source,name,ips,raw,active,stamp,aid FROM inv_row ORDER BY id"
    ):
        record = dict(
            rid=rid, src=src, name=name, ips=ips, raw=json.loads(raw), active=active, stamp=stamp, aid=aid
        )
        if not name or src in ("网络设备", "FQDN"):
            yield [record]
        else:
            by_name[name].append(record)
    for records in by_name.values():
        records.sort(key=lambda r: SOURCES.index(r["src"]))
        live = [r for r in records if r["active"]]
        # Only one cloud server and one compatible MDE device may share an ID.
        if (
            len(live) == 2
            and live[0]["src"] in CLOUD
            and live[1]["src"] == "MDE"
            and compatible(live[0]["raw"], live[1]["raw"])
        ):
            yield live
            records = [r for r in records if not r["active"]]
        elif len(live) > 1:
            for r in live:
                yield [r]
            records = [r for r in records if not r["active"]]
        # A missing source stays attached when another source is still present.
        remaining = defaultdict(list)
        for r in records:
            remaining[r["aid"] or -r["rid"]].append(r)
        yield from remaining.values()


def summary(records, compiled, rules):
    live = [r for r in records if r["active"]]
    current = live or records
    primary = current[0]
    src, name, row = primary["src"], primary["name"], primary["raw"]
    endpoint = next((r["raw"] for r in current if r["src"] == "MDE"), {})
    os = row.get("Operating_System") or row.get("Operation_System") or endpoint.get("OSPlatform")
    ips = list(dict.fromkeys(ip for r in current for ip in r["ips"].split(", ") if ip))
    fields = dict(
        endpoint,
        DeviceName=[name, endpoint.get("DeviceName")],
        IPAddresses=ips,
        OSPlatform=[os, endpoint.get("OSPlatform")],
        MachineGroup=[row.get("Function_Group"), endpoint.get("MachineGroup")],
    )
    category = {"FQDN": "应用服务", "网络设备": "网络设备"}.get(src, "未分类")
    exempt = False
    for rule, (label, field, pattern) in zip(rules, compiled):
        if any(pattern.search(x) for x in mde._asset_match_values(fields.get(field))):
            category, exempt = label, rule.get("skip_dr", False)
    region = row.get("region") or row.get("city") or ""
    if src == "CN":
        region = "CN"
    if src == "Global":
        region = {"SCCHK": "HK", "SCCTW": "TW"}.get(row.get("Function_Group"), "Global")
    return dict(
        name=name,
        category=category,
        ips=", ".join(ips),
        primary=primary["ips"],
        region=region,
        project=row.get("Project"),
        os=os,
        owner=row.get("Application_Owner") or row.get("owner"),
        ops=row.get("Operation_Management"),
        manager=row.get("Application_Management"),
        team=row.get("team"),
        ports=ports(row) if src == "FQDN" else "",
        login=endpoint.get("LoginName"),
        sources=[r["src"] for r in current],
        status="下线" if not live else "关机" if clean(row.get("state")).lower() == "stopped" else "在线",
        exempt=exempt,
        stamp=max(r["stamp"] for r in records),
    )


def rebuild(con, rules, source=None, stamp=None, changed_ips=()):
    compiled = mde._compile_asset_rules(rules)
    used = set()
    pending = {x[0]: x[1:] for x in changed_ips}
    updates, links = [], []
    decisions = {}
    for rid, decision, old in con.execute(
        "SELECT rid,decision,before_ip FROM inv_event WHERE decision IN ('DR切换','DR回切','待确认') ORDER BY id"
    ):
        state = decisions.setdefault(rid, {})
        if decision == "待确认":
            state["pending"] = True
        else:
            state["production"] = old if decision == "DR切换" else ""
    for records in groups(con):
        aid = next((r["aid"] for r in records if r["aid"] and r["aid"] not in used), None)
        if not aid:
            aid = con.execute("INSERT INTO inv_asset DEFAULT VALUES").lastrowid
        used.add(aid)
        data = summary(records, compiled, rules)
        data.update(dr="正常", production="")
        for r in records:
            rid = r["rid"]
            if r["aid"] != aid:
                links.append((aid, rid))
            state = decisions.get(rid, {})
            if rid in pending:
                name, old, new, eligible = pending[rid]
                notify = eligible and name and not data["exempt"] and source != "FQDN"
                if source == "MDE" and any(x["src"] in CLOUD for x in records):
                    notify = False
                event(
                    con,
                    rid,
                    source,
                    name,
                    stamp,
                    "IP变更",
                    old,
                    new,
                    decision="待确认" if notify else "仅记录",
                )
                if notify:
                    state["pending"] = True
            if state.get("production"):
                data["production"] = state["production"]
            if state.get("pending"):
                data["dr"] = "待确认"
        if data["production"] and data["dr"] != "待确认":
            data["dr"] = "灾备中"
        raw = dump(data)
        search = raw + " " + " ".join(dump(r["raw"]) for r in records)
        updates.append((raw, search.lower(), data["stamp"], aid))
    con.executemany("UPDATE inv_row SET aid=? WHERE id=?", links)
    con.executemany("UPDATE inv_asset SET summary=?,searchable=?,stamp=? WHERE id=?", updates)
    con.execute("DELETE FROM inv_asset WHERE NOT EXISTS (SELECT 1 FROM inv_row WHERE aid=inv_asset.id)")

    index_ips(con)
    save_ip_changes(con, stamp or now(), source or "资产规则", moves=changed_ips)


def index_ips(con):
    """Only index current addresses. An asset can appear in two shared IP groups
    without joining other devices on those different networks to one another."""
    con.execute(
        "CREATE TABLE IF NOT EXISTS inv_ip_index(bucket TEXT, aid INTEGER, PRIMARY KEY(bucket,aid))"
    )
    con.execute("CREATE INDEX IF NOT EXISTS inv_ip_by_asset ON inv_ip_index(aid)")
    con.execute("DELETE FROM inv_ip_index")
    members = {}
    counts = Counter()
    for aid, addresses, status in con.execute(
        "SELECT id,json_extract(summary,'$.ips'),json_extract(summary,'$.status') FROM inv_asset"
    ):
        valid = []
        if status != "下线":
            for value in (addresses or "").split(", "):
                if not value:
                    continue
                addr = ip_address(value)
                if (
                    addr.is_loopback
                    or addr.is_unspecified
                    or addr.is_link_local
                    or addr.is_multicast
                    or value == "255.255.255.255"
                ):
                    continue
                valid.append(value)
        members[aid] = valid
        counts.update(valid)

    def pairs():
        for aid, ips in members.items():
            shared = [ip for ip in ips if counts[ip] > 1]
            for bucket in shared or [f"asset:{aid}"]:
                yield bucket, aid

    con.executemany("INSERT INTO inv_ip_index VALUES (?,?)", pairs())


def merge_members(bucket, records):
    if len(records) == 1:
        return dict(records[0], bucket=bucket)
    # Keep source order deterministic and retain conflicting values, including
    # multi-valued MDE tags and accounts. The detail view keeps the original pairs.
    merged = dict(bucket=bucket, id=records[0]["id"], stamp=max(r["stamp"] for r in records))
    for key in LABELS:
        if key in merged:
            continue
        values = {}
        for r in records:
            value = r.get(key)
            if key == "ips":
                value = (value or "").split(", ")
            elif key == "ports":
                value = (value or "").split(",")
            for v in value if isinstance(value, list) else [value]:
                if v is not None and v != "":
                    values.setdefault(dump(v), v)
        parts = list(values.values())
        if key == "sources":
            merged[key] = parts
        elif key == "ips":
            merged[key] = bucket  # Per-source columns retain the full address lists.
        elif key == "ports":
            merged[key] = ",".join(parts)
        elif parts:
            merged[key] = parts[0] if len(parts) == 1 else ", ".join(map(str, parts))
    return merged


def grouped_rows(con, cursor):
    while True:
        buckets = [r[0] for r in cursor.fetchmany(400)]
        if not buckets:
            return
        marks = ",".join("?" for _ in buckets)
        members = defaultdict(list)
        for bucket, aid in con.execute(
            f"SELECT bucket,aid FROM inv_ip_index WHERE bucket IN ({marks}) ORDER BY bucket,aid", buckets
        ):
            members[bucket].append(aid)
        assets = con.execute(
            f"SELECT id,summary FROM inv_asset WHERE id IN (SELECT aid FROM inv_ip_index WHERE bucket IN ({marks}))",
            buckets,
        )
        rows = {row["id"]: row for row in wide_rows(con, assets)}
        for bucket in buckets:
            yield merge_members(bucket, [rows[aid] for aid in members[bucket]])


def bootstrap(db):
    con = init(db)
    if not con.execute("SELECT 1 FROM inv_sync WHERE source='MDE'").fetchone():
        cache = db.get(mde.MDEAssetCache, 1)
        if cache and cache.updated_at:
            sync(
                db,
                "MDE",
                json.loads(cache.rows_json),
                cache.updated_at,
                mde._saved_asset_rules(db.get(mde.MDEAssetTypeRules, 1)),
            )
    return con


def ready(db):
    con = db.connection().connection
    if (
        con.execute(
            "SELECT count(*) FROM sqlite_master WHERE name IN ('inv_ip_index','inv_ip_delta')"
        ).fetchone()[0]
        != 2
    ):
        with mde._asset_write_lock:
            mde._begin_asset_write(db)
            index_ips(bootstrap(db))
            db.commit()
    return db.connection().connection


@router.post("/import/{source}")
def upload(source: str, file: UploadFile = File(...)):
    rows = read_inventory(source, file.file.read(32 * 1024**2 + 1), file.filename or "")
    with mde._asset_write_lock, Session(mde.engine) as db:
        mde._begin_asset_write(db)
        bootstrap(db)
        rules = mde._saved_asset_rules(db.get(mde.MDEAssetTypeRules, 1))
        stats = sync(db, source, rows, now(), rules)
        db.commit()
    return stats


@router.post("/events/clear")
def clear_events():
    # IP history and DR decisions share inv_event. Only reset the change feed.
    with mde._asset_write_lock, Session(mde.engine) as db:
        mde._begin_asset_write(db)
        con = bootstrap(db)
        last = con.execute("SELECT coalesce(max(id),0) FROM inv_event").fetchone()[0]
        count = con.execute(
            "SELECT count(*) FROM inv_event WHERE id > coalesce((SELECT through_id FROM inv_event_clear WHERE id=1),0)"
        ).fetchone()[0]
        con.execute("INSERT OR REPLACE INTO inv_event_clear VALUES(1,?)", (last,))
        db.commit()
    return {"count": count}


class Decision(BaseModel):
    ids: list[int]
    action: str


@router.post("/confirm")
def confirm(body: Decision):
    if body.action not in ("DR切换", "DR回切", "普通变更") or not 1 <= len(body.ids) <= 500:
        raise HTTPException(422, "请选择 1 至 500 条记录及有效操作")
    with mde._asset_write_lock, Session(mde.engine) as db:
        mde._begin_asset_write(db)
        con = bootstrap(db)
        stamp = now()
        affected = set()
        for eid in sorted(set(body.ids)):
            row = con.execute(
                "SELECT rid,name FROM inv_event WHERE id=? AND decision='待确认'", (eid,)
            ).fetchone()
            if not row:
                raise HTTPException(409, "变更已处理，请刷新")
            rid, name = row
            affected.add(con.execute("SELECT aid FROM inv_row WHERE id=?", (rid,)).fetchone()[0])
            if con.execute(
                "SELECT 1 FROM inv_event WHERE rid=? AND id<? AND decision='待确认'", (rid, eid)
            ).fetchone():
                raise HTTPException(409, name + " 请先处理较早的变更")
            last = con.execute(
                "SELECT decision FROM inv_event WHERE rid=? AND decision IN ('DR切换','DR回切') ORDER BY id DESC LIMIT 1",
                (rid,),
            ).fetchone()
            in_dr = last and last[0] == "DR切换"
            if (body.action == "DR切换" and in_dr) or (body.action == "DR回切" and not in_dr):
                raise HTTPException(409, name + " 当前灾备状态与所选操作不符")
            con.execute("UPDATE inv_event SET decision=?,decided=? WHERE id=?", (body.action, stamp, eid))
        # A decision changes only DR state. Do not re-run regex rules or
        # rewrite unrelated assets while the SQLite writer is held.
        affected_ips = {}
        for aid in affected:
            raw, search = con.execute(
                "SELECT summary,searchable FROM inv_asset WHERE id=?", (aid,)
            ).fetchone()
            data = json.loads(raw)
            if data["status"] != "下线":
                affected_ips[aid] = data["ips"]
            pending = False
            production = {}
            for rid, decision, old in con.execute(
                """
                SELECT e.rid,decision,before_ip FROM inv_event e JOIN inv_row r ON r.id=e.rid
                WHERE r.aid=? AND e.kind='IP变更' ORDER BY e.id""",
                (aid,),
            ):
                if decision == "待确认":
                    pending = True
                elif decision == "DR切换":
                    production[rid] = old
                elif decision == "DR回切":
                    production.pop(rid, None)
            data["production"] = next(iter(production.values()), "")
            data["dr"] = "待确认" if pending else "灾备中" if production else "正常"
            updated = dump(data)
            con.execute(
                "UPDATE inv_asset SET summary=?,searchable=? WHERE id=?",
                (updated, updated.lower() + search[len(raw.lower()) :], aid),
            )
        if affected_ips:
            save_ip_changes(con, stamp, body.action, affected_ips)
        db.commit()
    return {"count": len(set(body.ids))}


@router.get("/meta")
def meta():
    with Session(mde.engine) as db:
        con = ready(db)
        return {
            "pending": con.execute("SELECT count(*) FROM inv_event WHERE decision='待确认'").fetchone()[
                0
            ],
            "sources": {
                s: dict(stamp=t, stats=json.loads(v)) for s, t, v in con.execute("SELECT * FROM inv_sync")
            },
            "options": {
                k: [
                    r[0]
                    for r in con.execute(
                        f"SELECT DISTINCT json_extract(summary,'$.{k}') AS val FROM inv_asset WHERE val!='' ORDER BY val"
                    )
                ]
                for k in ("category", "region")
            },
        }


@router.get("/detail/{aid}")
def detail(aid: int, bucket: str = ""):
    with Session(mde.engine) as db:
        con = ready(db)
        if (
            bucket
            and not con.execute(
                "SELECT 1 FROM inv_ip_index WHERE bucket=? AND aid=?", (bucket, aid)
            ).fetchone()
        ):
            raise HTTPException(409, "资产关联已更新，请刷新列表")
        match = "aid IN (SELECT aid FROM inv_ip_index WHERE bucket=?)" if bucket else "aid=?"
        params = (bucket or aid,)
        rows = [
            dict(source=s, active=bool(a), stamp=t, raw=json.loads(v), asset_id=member)
            for s, a, t, v, member in con.execute(
                "SELECT source,active,stamp,raw,aid FROM inv_row WHERE " + match + " ORDER BY aid,id",
                params,
            )
        ]
        ips = list(
            con.execute(
                """SELECT e.stamp,e.source,before_ip,after_ip,decision FROM inv_event e
            JOIN inv_row r ON e.rid=r.id WHERE """ + match + " AND kind='IP变更' ORDER BY e.id DESC",
                params,
            )
        )
        return {"rows": rows, "ips": ips}


LABELS = dict(
    id="ID",
    name="设备名称 / 服务",
    category="资产类型",
    ips="IP 地址",
    primary="主 IP",
    region="区域",
    project="项目",
    os="操作系统",
    owner="应用负责人",
    ops="运维负责人",
    manager="应用管理负责人",
    team="团队",
    ports="端口",
    login="登录账号",
    sources="数据来源",
    status="资产状态",
    dr="DR 状态",
    production="原生产 IP",
    stamp="更新时间",
    exempt="免 DR 提醒",
)


# Shared columns keep their existing titles. Expose original values separately where
# normalization or merging can change the value (names, IPs, OS, region and owners).
MDE_COLUMNS = dict(
    DeviceName="MDE 设备全名",
    DeviceId="MDE 设备 ID",
    MachineGroup="设备组",
    DeviceManualTags="设备手动标签",
    IPAddresses="MDE 本地 IP",
    PublicIP="公网 IP",
    AccountDisplayName="用户姓名",
    Department="部门",
    SensorHealthState="传感器健康状态",
    LastSeen="最近上报时间",
    OSPlatform="MDE 操作系统",
    MostLogin="最频繁登录账号",
    LeastLogin="最少登录账号",
    LatestLogin="最近登录账号",
    AssetType="MDE 资产类型",
)
SERVER_COLUMNS = dict(
    CSP="云平台",
    Location="部署位置",
    Environment="环境",
    Business_Group="业务组",
    Function_Group="职能组",
    Instance_Name="实例名称",
    Private_IP="服务器私网 IP",
    Application_Owner="服务器应用负责人",
    Detail_Purpose="详细用途",
    Operating_System="服务器操作系统",
    CPU="CPU",
    DR="台账 DR",
    VPC="VPC",
    AZ="可用区",
    state="实例状态",
    SID="SID",
    **{"Memory(GB)": "内存 (GB)", "Disk(GB)": "磁盘 (GB)"},
)
DEVICE_COLUMNS = {"city": "网络设备地点", "ip_address": "网络设备 IP", "system name": "网络设备原名"}
SERVICE_COLUMNS = {
    "fqdn/ip": "域名 / IP",
    "region": "服务区域",
    "owner": "服务负责人",
    **{f"port{i}": f"端口 {i}" for i in range(1, 11)},
}
RAW_FIELDS = {
    "MDE": MDE_COLUMNS,
    "CN": SERVER_COLUMNS,
    "Global": SERVER_COLUMNS,
    "网络设备": DEVICE_COLUMNS,
    "FQDN": SERVICE_COLUMNS,
}
for prefix, schema in (
    ("mde", MDE_COLUMNS),
    ("cloud", SERVER_COLUMNS),
    ("net", DEVICE_COLUMNS),
    ("service", SERVICE_COLUMNS),
):
    LABELS.update({f"{prefix}_{k}": v for k, v in schema.items()})


def wide_rows(con, cursor):
    # One indexed lookup per page or export batch, including pre-upgrade caches.
    while True:
        batch = cursor.fetchmany(500)
        if not batch:
            return
        rows = {aid: dict(json.loads(raw), id=aid) for aid, raw in batch}
        marks = ",".join("?" for _ in rows)
        for aid, source, active, raw in con.execute(
            f"SELECT aid,source,active,raw FROM inv_row WHERE aid IN ({marks})", tuple(rows)
        ):
            target = rows[aid]
            if not active and target["status"] != "下线":
                continue
            record = json.loads(raw)
            prefix = {
                "MDE": "mde",
                "CN": "cloud",
                "Global": "cloud",
                "网络设备": "net",
                "FQDN": "service",
            }[source]
            if source in CLOUD:
                record["Operating_System"] = record.get("Operating_System") or record.get(
                    "Operation_System"
                )
            for k in RAW_FIELDS[source]:
                target[f"{prefix}_{k}"] = record.get(k)
        yield from rows.values()


def current_ip_values(con, only=None):
    """Build comparable values from the same cached fields used by the unified list."""
    grouped = defaultdict(list)
    query = "SELECT id,summary FROM inv_asset WHERE json_extract(summary,'$.status')!='下线'"
    if only is not None:
        # DR confirmation only affects the selected addresses and their peers.
        query += " AND id IN (SELECT value FROM json_each(?))"
        ids, addresses_to_update = set(only[0]), only[1]
        ids.update(
            row[0]
            for row in con.execute(
                "SELECT aid FROM inv_ip_index WHERE bucket IN (SELECT value FROM json_each(?))",
                (dump(list(addresses_to_update)),),
            )
        )
        cursor = con.execute(query, (dump(list(ids)),))
    else:
        cursor = con.execute(query)
    for record in wide_rows(con, cursor):
        for address in record["ips"].split(", "):
            if address and (only is None or address in addresses_to_update):
                grouped[address].append(record)
    for address, records in grouped.items():
        result = {}
        for record in records:
            for key, value in record.items():
                if key in ("id", "stamp", "ips") or key not in LABELS or value is None or value == "":
                    continue
                if key == "ports":
                    value = value.split(",")
                elif key == "cloud_Private_IP":
                    value = addresses(value).split(", ")
                elif key.startswith("mde_") or key == "login":
                    value = mde._asset_match_values(value)
                for item in value if isinstance(value, list) else [value]:
                    if item is not None and item != "":
                        result.setdefault(key, set()).add(str(item))
        yield address, {k: sorted(values) for k, values in result.items()}


def ensure_ip_history(con):
    if con.execute("SELECT 1 FROM sqlite_master WHERE name='inv_ip_delta'").fetchone():
        return
    con.execute("CREATE TABLE inv_ip_current(ip TEXT PRIMARY KEY, fields TEXT NOT NULL)")
    con.execute(
        """CREATE TABLE inv_ip_delta(
        id INTEGER PRIMARY KEY, ip TEXT NOT NULL, stamp TEXT NOT NULL, source TEXT NOT NULL, changes TEXT NOT NULL)"""
    )
    con.execute("CREATE INDEX inv_ip_timeline ON inv_ip_delta(ip,id DESC)")
    # Seed from the local snapshot before the first write on an upgraded database.
    con.executemany(
        "INSERT INTO inv_ip_current VALUES(?,?)",
        ((ip, dump(fields)) for ip, fields in current_ip_values(con)),
    )


def save_ip_changes(con, stamp, source, only=None, moves=()):
    """Save the current comparison state separately from the sparse journal."""
    if only is None:
        previous = dict(con.execute("SELECT ip,fields FROM inv_ip_current"))
    else:
        targets = {ip for ips in only.values() for ip in ips.split(", ") if ip}
        only = (set(only), targets)
        previous = dict(
            con.execute(
                "SELECT ip,fields FROM inv_ip_current WHERE ip IN (SELECT value FROM json_each(?))",
                (dump(list(targets)),),
            )
        )
    updates, deltas = [], {}
    for ip, fields in current_ip_values(con, only):
        raw = previous.pop(ip, None)
        encoded = dump(fields)
        if raw == encoded:
            continue
        if raw is not None:
            old = json.loads(raw)
            changes = {
                key: [old.get(key, []), fields.get(key, [])]
                for key in LABELS
                if old.get(key) != fields.get(key)
            }
            if not changes:
                continue
            deltas[ip] = changes
        updates.append((ip, encoded))
    for ip, raw in previous.items():
        old = json.loads(raw)
        if old.get("status") != ["下线"]:
            deltas[ip] = {"status": [old.get("status", []), ["下线"]]}
            old["status"] = ["下线"]
            updates.append((ip, dump(old)))
    # Record address moves on both sides, even when the new IP has no baseline.
    for rid, name, old, new, _ in moves:
        before, after = set(old.split(", ")), set(new.split(", "))
        for ip in (before ^ after) - {""}:
            delta = deltas.setdefault(ip, {})
            key = f"IP 地址 · {name or rid}"
            if key in delta:
                key += f" (#{rid})"
            delta[key] = [sorted(before - {""}), sorted(after - {""})]
    con.executemany("INSERT OR REPLACE INTO inv_ip_current VALUES(?,?)", updates)
    con.executemany(
        "INSERT INTO inv_ip_delta(ip,stamp,source,changes) VALUES(?,?,?,?)",
        ((ip, stamp, source, dump(changes)) for ip, changes in deltas.items()),
    )


@router.get("/ip-history")
def ip_history(ip: str, page: int = 1):
    try:
        ip = str(ip_address(ip.strip()))
    except ValueError:
        raise HTTPException(422, "请输入有效 IP")
    with Session(mde.engine) as db:
        con = ready(db)
        total = con.execute("SELECT count(*) FROM inv_ip_delta WHERE ip=?", (ip,)).fetchone()[0]
        result = []
        for eid, stamp, source, raw in con.execute(
            "SELECT id,stamp,source,changes FROM inv_ip_delta WHERE ip=? ORDER BY id DESC LIMIT 20 OFFSET ?",
            (ip, max(0, page - 1) * 20),
        ):
            changes = json.loads(raw)
            # Coalesce mirrored raw and unified fields only when both changed identically.
            for raw_key, key in (
                ("cloud_Application_Owner", "owner"),
                ("service_owner", "owner"),
                ("cloud_Operating_System", "os"),
                ("mde_OSPlatform", "os"),
                ("mde_AssetType", "category"),
                ("net_city", "region"),
                ("service_region", "region"),
                ("cloud_Private_IP", "primary"),
                ("net_ip_address", "primary"),
                ("mde_IPAddresses", "primary"),
            ):
                if key in changes and changes.get(raw_key) == changes[key]:
                    del changes[raw_key]
            result.append(
                dict(
                    id=eid,
                    stamp=stamp,
                    source=source,
                    changes={LABELS.get(k, k): v for k, v in changes.items()},
                )
            )
        return {"total": total, "rows": result}


def excel(rows, columns):
    book = Workbook(write_only=True)
    ws = book.create_sheet("资产")

    def append(values):
        cells = []
        for value in values:
            cell = WriteOnlyCell(ws, value=dump(value) if isinstance(value, (list, dict)) else value)
            if cell.data_type == "f":
                cell.data_type = "s"
            cells.append(cell)
        ws.append(cells)

    append(columns.values())
    for row in rows:
        append(row.get(k) for k in columns)
    out = BytesIO()
    book.save(out)
    return Response(
        out.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": "attachment; filename=inventory.xlsx"},
    )


@router.get("/list")
def listing(
    view: str = "assets",
    source: str = "",
    keyword: str = "",
    filters: str = "{}",
    page: int = 1,
    size: int = 20,
    export: bool = False,
    visible: str = "",
):
    try:
        f = json.loads(filters)
        if not isinstance(f, dict):
            raise ValueError()
    except ValueError:
        raise HTTPException(422, "筛选条件无效")
    where, args = ["1"], []

    def add(sql, *params):
        where.append(sql)
        args.extend(params)

    keyword = keyword.strip().lower()
    if view == "assets":
        table, fields = "inv_ip_index", "bucket"
        if keyword:
            add(
                """(instr(searchable,?) OR cast(id AS TEXT)=? OR id IN (
            SELECT aid FROM inv_event e JOIN inv_row r ON r.id=e.rid
            WHERE kind='IP变更' AND (instr(before_ip,?) OR instr(after_ip,?))))""",
                keyword,
                keyword,
                keyword,
                keyword,
            )
        for k in ("category", "region", "status", "dr"):
            if f.get(k):
                add(f"json_extract(summary,'$.{k}') IN (SELECT value FROM json_each(?))", dump(f[k]))
        if f.get("sources"):
            add(
                "EXISTS(SELECT 1 FROM json_each(summary,'$.sources') WHERE value IN (SELECT value FROM json_each(?)))",
                dump(f["sources"]),
            )
        if f.get("owner"):
            add(
                "instr(lower(coalesce(json_extract(summary,'$.owner'),'')||' '||coalesce(json_extract(summary,'$.ops'),'')||' '||coalesce(json_extract(summary,'$.manager'),'')),?)",
                f["owner"].lower(),
            )
        if f.get("project"):
            add("instr(lower(json_extract(summary,'$.project')),?)", f["project"].lower())
        if f.get("range"):
            add("stamp BETWEEN ? AND ?", *f["range"])
    elif view == "raw" and source in SOURCES:
        table, fields = "inv_row", "id,raw"
        add("source=? AND active=1", source)
        if keyword:
            add("instr(lower(raw),?)", keyword)
    elif view in ("pending", "events"):
        table, fields = "inv_event", "*"
        if view == "pending":
            add("decision='待确认'")
        else:
            add("id > coalesce((SELECT through_id FROM inv_event_clear WHERE id=1),0)")
        if keyword:
            add(
                "instr(lower(name||' '||source||' '||kind||' '||before_ip||' '||after_ip||' '||changes||' '||decision),?)",
                keyword,
            )
    else:
        raise HTTPException(422, "无效列表")
    if view == "assets":
        # Match within a group before paging. A filter on one member must not
        # remove fields contributed by the other sources.
        where = ["1"] + [
            "bucket IN (SELECT bucket FROM inv_ip_index WHERE aid IN (SELECT id FROM inv_asset WHERE "
            + condition
            + "))"
            for condition in where[1:]
        ]
        if keyword:
            try:
                address = str(ip_address(keyword))
            except ValueError:
                pass
            else:
                # Avoid returning every shared address of a multi-homed member
                # for an exact lookup. Unrelated historical hits remain searchable.
                add(
                    """(bucket=? OR bucket NOT IN (
                    SELECT other.bucket FROM inv_ip_index other JOIN inv_ip_index hit
                    ON hit.aid=other.aid WHERE hit.bucket=?
                ))""",
                    address,
                    address,
                )
    query = " FROM " + table + " WHERE " + " AND ".join(where)
    with Session(mde.engine) as db:
        con = ready(db)
        if view == "assets":
            if not con.in_transaction:
                con.execute("BEGIN")
            total = con.execute("SELECT count(DISTINCT bucket)" + query, args).fetchone()[0]
            query += " GROUP BY bucket ORDER BY max(aid) DESC, bucket"
        else:
            total = con.execute("SELECT count(*)" + query, args).fetchone()[0]
            query += " ORDER BY id DESC"
        if not export:
            size = max(1, min(500, size))
            query += " LIMIT ? OFFSET ?"
            args.extend([size, max(0, page - 1) * size])
        cur = con.execute("SELECT " + fields + query, args)
        if view == "assets":
            rows = grouped_rows(con, cur)
            if export:
                keys = visible.split(",") if visible else list(LABELS)
                if not all(k in LABELS for k in keys):
                    raise HTTPException(422, "导出字段无效")
                return excel(rows, {k: LABELS[k] for k in keys})
            return {"rows": list(rows), "total": total, "columns": LABELS}
        if view == "raw":
            rows = (dict(json.loads(raw), _rid=rid) for rid, raw in cur)
            if export:
                sample = con.execute(
                    "SELECT raw FROM inv_row WHERE source=? AND active=1 LIMIT 1", (source,)
                ).fetchone()
                return excel(rows, {k: k for k in json.loads(sample[0])} if sample else {})
        else:
            rows = (dict(zip([x[0] for x in cur.description], r)) for r in cur)
        return {"rows": list(rows), "total": total}


class QuickExport(BaseModel):
    search: str


@router.post("/quick-export")
def quick_export(body: QuickExport):
    """Authenticated internal export. Count and rows come from one local snapshot."""
    keyword = body.search.strip()
    if not keyword:
        raise HTTPException(422, "请输入查询内容")
    result = listing(keyword=keyword, size=100)
    if result["total"] > 100:
        raise HTTPException(413, "匹配结果超过 100 条，请缩小查询范围")
    if not result["total"]:
        return Response(status_code=204)
    response = excel(result["rows"], LABELS)
    response.headers["Cache-Control"] = "no-store"
    return response


from . import inventory_wecom

router.include_router(inventory_wecom.router)
