"""Excel scan findings, independent of the managed vulnerability register."""
from datetime import datetime, timedelta, timezone
import csv
import hashlib
import json
from io import BytesIO, StringIO
from pathlib import Path
from typing import Annotated, Literal
from zipfile import ZipFile

import xlrd
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from openpyxl import Workbook, load_workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter
from pydantic import BaseModel, Field
from sqlalchemy import JSON, Integer, delete, func, insert, select
from sqlalchemy import String, UniqueConstraint, literal, text, union_all, or_
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Mapped, Session, mapped_column

from .scan_dates import scan_date
from .scan_sla import active_rules, scan_limits
from .scan_csv import csv_field, csv_rows
from .scan_dedup import (ALIASES, HISTORY, PORT_SEPARATOR, analyze, finding_keys, history_scope, identifiers,
                         normalize_port, region_value, report_fields, split_ports, target)
from .core import Base, auth, engine
from .tabular_import import MAX_BYTES, normalize_header

router = APIRouter(prefix="/api/v1/scan-records", dependencies=[Depends(auth)])
HEADERS = ("#", "Category", "Severity", "Status", "CVE", "Finding Name",
           "Historical Appearance", "First Discovery", "Days Outstanding",
           "Description", "Recommendation", "Affected Hosts", "Affected Ports",
           "Plugin Output", "Source", "Owner", "Team", "Scan Date", "Region", "通知日", "Fix", "Fix Date")
FIX_LABELS = {"备注": "Fix", "通知日期": "通知日"}
DISPLAY_HEADERS = ("漏扫月份", "漏扫类型") + HEADERS
LABELS = {normalize_header(h): h for h in HEADERS[1:]}
LABELS.update(FIX_LABELS)
LABELS.update({"rawscanresult": "Plugin Output", "advice": "Recommendation", "port": "Affected Ports"})
LABELS.update({"recommendations": "Recommendation",
               "historicalappearances": HEADERS[6], "historicalappearancecount": HEADERS[6]})


class ScanRecord(Base):
    __tablename__ = "scan_records"
    __table_args__ = {"sqlite_autoincrement": True}
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fields: Mapped[dict] = mapped_column(JSON, nullable=False)


ScanRecord.__table__.create(engine, checkfirst=True)


def migrate_multi_ports():
    # Older raw scans could contain lists. History imports previously rejected them.
    with engine.begin() as conn:
        conn.execute(text("BEGIN IMMEDIATE"))
        if conn.scalar(text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_ports_backup_v1'")):
            return
        conn.execute(text("CREATE TABLE scan_ports_backup_v1 AS SELECT * FROM scan_records WHERE 0"))
        table = ScanRecord.__table__
        last = 0
        end = conn.scalar(select(func.max(table.c.id))) or 0
        while last < end:
            batch = conn.execute(select(table).where(table.c.id.between(last + 1, end))
                                 .order_by(table.c.id).limit(200)).all()
            if not batch:
                break
            last = batch[-1].id
            for row in batch:
                raw = row.fields.get("Affected Ports") or ""
                if not PORT_SEPARATOR.search(raw):
                    continue
                try:
                    ports = split_ports(raw)
                except ValueError:
                    continue  # Preserve legacy free text without guessing.
                conn.execute(text("INSERT INTO scan_ports_backup_v1 SELECT * FROM scan_records WHERE id=:id"),
                             {"id": row.id})
                conn.execute(table.update().where(table.c.id == row.id).values(
                    fields={**row.fields, "Affected Ports": ports[0]}))
                if len(ports) > 1:
                    conn.execute(table.insert(), [{"fields": {**row.fields, "Affected Ports": p}} for p in ports[1:]])


migrate_multi_ports()


def expand_ports(fields, key, line):
    try:
        ports = split_ports(fields.get(key, ""))
    except ValueError as exc:
        raise HTTPException(422, f"第 {line} 行端口「{exc}」无效，多个端口请用逗号或分号分隔") from exc
    for port in ports:
        yield {**fields, key: port}


def sheet_index(names, name):
    if not names:
        raise HTTPException(422, "Excel 中没有工作表")
    if not name:
        return 0
    if name not in names:
        raise HTTPException(422, f"未找到工作表「{name}」，未导入任何记录。可选工作表有 {'、'.join(names[:12])}")
    return names.index(name)


def read_excel(data, name, severity, parser=None):
    parser = parser or parse_rows
    stream = BytesIO(data)
    if data.startswith(b"PK"):
        with ZipFile(stream) as archive:
            if sum(f.file_size for f in archive.infolist()) > 256 * 1024**2:
                raise HTTPException(413, "工作簿解压后超过 256 MB，请拆分导入")
        book = load_workbook(stream, read_only=True, data_only=True, keep_links=False)
        try:
            sheets = book.worksheets
            sheet = sheets[sheet_index([s.title for s in sheets], name)]
            return sheet.title, parser(sheet.values, severity)
        finally:
            book.close()
    with xlrd.open_workbook(file_contents=data, on_demand=True) as book:
        sheet = book.sheet_by_index(sheet_index(book.sheet_names(), name))
        rows = ([xlrd.xldate_as_datetime(c.value, book.datemode)
                 if c.ctype == xlrd.XL_CELL_DATE else c.value for c in sheet.row(i)]
                for i in range(sheet.nrows))
        return sheet.name, parser(rows, severity)


def cell_text(value):
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat(sep=" ") if value.time() != datetime.min.time() else value.date().isoformat()
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def parse_rows(rows, severity):
    columns = {}
    records = []
    skipped = 0
    target = severity.strip().casefold()
    for n, row in enumerate(rows, 1):
        if not columns:
            if n > 30:
                break
            labels = [LABELS.get(normalize_header(v)) for v in row]
            if "Finding Name" not in labels or "Affected Hosts" not in labels:
                continue
            for i, label in enumerate(labels):
                if label:
                    if label in columns:
                        raise HTTPException(422, f"第 {n} 行存在重复列 {label}")
                    columns[label] = i
            if target and "Severity" not in columns:
                raise HTTPException(422, "工作表缺少 Severity 列，无法按等级导入")
            continue
        fields = {h: cell_text(row[i]) for h, i in columns.items() if i < len(row)}
        if any(v.strip() for v in fields.values()):
            if target and fields.get("Severity", "").strip().casefold() != target:
                skipped += 1
                continue
            fields["Region"] = region_value(fields)
            fields.pop("Team", None)
            fields["Affected Ports"] = normalize_port(fields.get("Affected Ports"))
            if PORT_SEPARATOR.search(fields["Affected Ports"]):
                records.extend({"fields": item} for item in expand_ports(fields, "Affected Ports", n))
            else:
                records.append({"fields": fields})
    if not columns:
        raise HTTPException(422, "前 30 行未识别到漏扫表头，请检查 Finding Name 和 Affected Hosts 列")
    if not records and skipped:
        raise HTTPException(422, f"未找到 Severity 为「{severity.strip()}」的记录，未导入任何数据")
    if not records:
        raise HTTPException(422, "工作表没有可导入的数据")
    return records, skipped


def read_upload(file, sheet_name, severity="", parser=parse_rows):
    filename = file.filename or ""
    ext = Path(filename).suffix.lower()
    if ext not in (".xlsx", ".xlsm", ".xls", ".csv"):
        raise HTTPException(415, "请选择 Excel 或 CSV 文件")
    data = file.file.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise HTTPException(413, "文件不能为空，最大 20 MB")
    try:
        if ext == ".csv":
            return "CSV", parser(csv_rows(data), severity)
        return read_excel(data, sheet_name.strip(), severity, parser)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(422, "无法读取表格，请检查文件格式、编码或是否加密") from exc


def default_notice_date(rows):
    today = datetime.now(timezone(timedelta(hours=8))).date().isoformat()
    for fields in rows:
        if not fields.get("通知日", "").strip():
            fields["通知日"] = today


@router.post("/import")
def import_records(
    file: UploadFile = File(...),
    sheet_name: str = Form(""),
    severity: str = Form(""),
    scan_month: str = Form(..., pattern=r"^[1-9][0-9]{3}-(0[1-9]|1[0-2])$"),
    scan_type: Literal["内网", "外网"] = Form(...),
):
    title, (records, skipped) = read_upload(file, sheet_name, severity)
    default_notice_date(record["fields"] for record in records)
    for record in records:
        value = record["fields"].get("Scan Date", "").strip()
        if value:
            try:
                date = scan_date(value, scan_month[:4])
            except ValueError:
                raise HTTPException(422, f"无法识别 Scan Date「{value[:40]}」，请检查年月或月日")
            if date != scan_month:
                raise HTTPException(422, f"Scan Date「{date}」与所选月份不一致，请按月导入")
        record["fields"]["Scan Date"] = scan_month
        record["fields"].update({"漏扫月份": scan_month, "漏扫类型": scan_type})
    with Session(engine) as db, db.begin():
        db.execute(text("BEGIN IMMEDIATE"))
        fresh = unique_findings(db, ScanRecord, (r["fields"] for r in records))
        if fresh:
            db.execute(insert(ScanRecord), [{"fields": fields} for fields in fresh])
        # Include earlier batches in the same scope, without adding anything to history.
        options = ScanOptions(month=scan_month, scan_type=scan_type)
        result = preview(db, options)
    return {"sheet": title, "count": len(fresh), "skipped": skipped, "duplicates": len(records) - len(fresh),
            "options": options.model_dump(exclude={"revision"}), "dedup": result}


class ScanSelection(BaseModel):
    ids: list[Annotated[int, Field(strict=True, gt=0, le=2**63-1)]] = Field(min_length=1, max_length=500)


@router.post("/bulk-delete")
def bulk_delete(selection: ScanSelection):
    ids = set(selection.ids)
    with Session(engine) as db, db.begin():
        result = db.execute(delete(ScanRecord).where(ScanRecord.id.in_(ids)))
        if result.rowcount != len(ids):
            raise HTTPException(409, "选中的部分记录已不存在，本次未删除，请刷新后重新选择")
    return {"deleted": len(ids)}


def scan_search(model, keyword):
    # Match decoded JSON values, including non-ASCII text and literal % and _.
    values = func.json_each(model.fields).table_valued("value")
    return select(1).select_from(values).where(
        func.instr(func.lower(values.c.value), func.lower(keyword)) > 0
    ).correlate(model).exists()


@router.get("")
def list_records(page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=500),
                 month: str = "", scan_type: Literal["", "内网", "外网"] = "", q: str = ""):
    filters = []
    for archived, model in enumerate((ScanRecord, ScanHistory)):
        date = ScanHistory.month if archived else ScanRecord.fields["漏扫月份"].as_string()
        scope = ScanHistory.scope if archived else ScanRecord.fields["漏扫类型"].as_string()
        part = select(ScanIndex.id.label("uid"), model.id.label("rid"), date.label("month"),
                      scope.label("scope"), literal(archived).label("archived")).join_from(
            model, ScanIndex, (ScanIndex.archived == archived) & (ScanIndex.rid == model.id))
        if month:
            part = part.where(date == month)
        if scan_type:
            part = part.where(scope == scan_type)
        if q:
            part = part.where(or_(func.instr(ScanIndex.id, q) > 0, func.instr(scope, q) > 0,
                                  func.instr(date, q) > 0, scan_search(model, q)))
        filters.append(part)
    combined = union_all(*filters).subquery()
    query = select(combined).order_by(combined.c.month.desc(), combined.c.uid.desc())
    with Session(engine) as db:
        total = db.scalar(select(func.count()).select_from(combined))
        keys = db.execute(query.offset((page - 1) * page_size).limit(page_size)).all()
        records = {}
        for archived, model in enumerate((ScanRecord, ScanHistory)):
            ids = [k.rid for k in keys if k.archived == archived]
            if ids:
                for rid, fields in db.execute(select(model.id, model.fields).where(model.id.in_(ids))):
                    records[archived, rid] = fields
        rules = active_rules(db)
        items = []
        for k in keys:
            fields = records.get((k.archived, k.rid))
            if fields is None:
                continue
            meta = {"ID": k.uid, "Scan Date": k.month, "漏扫类型": k.scope,
                    **scan_limits(rules, k.scope, fields)}
            items.append({**report_fields(fields), **meta, "id": f"history-{k.rid}" if k.archived else k.rid,
                          "fix_history": fields.get("_fix_history", []),
                          "archived": bool(k.archived), "revision": digest([fields, k.scope]),
                          "details": {"ID": k.uid, **{h: v for h, v in fields.items() if not h.startswith("_") and h != "Team"}, "Region": region_value(fields), **meta}})
        return {"headers": ("ID", "Scan Date", "漏扫类型", *HISTORY[1:]), "total": total, "items": items}


def add_sheet(book, title, headers):
    sheet = book.create_sheet(title)
    sheet.freeze_panes = "A2"
    header = []
    for i, h in enumerate(headers, 1):
        sheet.column_dimensions[get_column_letter(i)].width = (
            45 if h in ("Finding Name", "Description", "Recommendation", "Affected Hosts",
                        "Plugin Output", "Raw Scan Result", "Advice") else 23
        )
        cell = WriteOnlyCell(sheet, value=h)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="24476A")
        header.append(cell)
    sheet.append(header)
    return sheet


def append_text(sheet, headers, fields):
    cells = []
    for h in headers:
        cell = WriteOnlyCell(sheet, value=str(fields.get(h, "")))
        cell.data_type = "s"
        cells.append(cell)
    sheet.append(cells)


def export_table(rows, fmt, history=False):
    name = "scan-history" if history else "scan-records"
    if fmt == "csv":
        stream = StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(HISTORY)
        for fields in rows:
            values = report_fields(fields)
            # Avoid spreadsheet formula evaluation when opening untrusted scan results.
            writer.writerow([csv_field(values[h]) for h in HISTORY])
        return Response(stream.getvalue().encode("utf-8-sig"), media_type="text/csv",
                        headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})
    book = Workbook(write_only=True)
    sheet = add_sheet(book, "历史漏扫记录" if history else "漏扫记录", HISTORY)
    raw = None if history else add_sheet(book, "原始详情", DISPLAY_HEADERS)
    for fields in rows:
        append_text(sheet, HISTORY, report_fields(fields))
        if raw is not None:
            append_text(raw, DISPLAY_HEADERS, fields)
    output = BytesIO()
    book.save(output)
    return Response(output.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="{name}.xlsx"'})


@router.get("/export")
def export_records(fmt: Literal["xlsx", "csv"] = "xlsx"):
    with Session(engine) as db:
        query = select(ScanIndex.id, ScanRecord.fields).join_from(ScanRecord, ScanIndex,
            (ScanIndex.archived == 0) & (ScanIndex.rid == ScanRecord.id)).order_by(
            ScanRecord.fields["漏扫月份"].as_string().desc(), ScanIndex.id.desc()).execution_options(yield_per=200)
        return export_table(({"#": uid, **fields, "Scan Date": fields["漏扫月份"]}
                             for uid, fields in db.execute(query)), fmt)


class ScanHistory(Base):
    __tablename__ = "scan_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scope: Mapped[str] = mapped_column(String, index=True)
    month: Mapped[str] = mapped_column(String, index=True)
    fingerprint: Mapped[str] = mapped_column(String, unique=True)
    fields: Mapped[dict] = mapped_column(JSON)


ScanHistory.__table__.create(engine, checkfirst=True)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def parse_history(rows, _, year="", fixed_month="", month_year=False):
    labels = {normalize_header(h): h for h in HISTORY}
    labels.update(FIX_LABELS)
    labels["team"] = "Team"
    columns, result = {}, []
    for n, row in enumerate(rows, 1):
        if not columns:
            if n > 30:
                break
            found = [labels.get(normalize_header(v)) for v in row]
            if not {"Scan Date", "Affected Hosts", "Port", "Finding Name"}.issubset(found):
                continue
            for i, field in enumerate(found):
                if field:
                    if field in columns:
                        raise HTTPException(422, f"历史表重复列 {field}")
                    columns[field] = i
            if "CVE" not in columns:
                raise HTTPException(422, "历史表缺少 CVE 列")
            continue
        data = {h: cell_text(row[columns[h]]).strip() if h in columns and columns[h] < len(row)
                else "" for h in HISTORY}
        if "Team" in columns and columns["Team"] < len(row) and not data["Region"]:
            data["Region"] = cell_text(row[columns["Team"]]).strip()
        if not any(data.values()):
            continue
        try:
            data["Scan Date"] = fixed_month or scan_date(data["Scan Date"], year, month_year=month_year)
        except ValueError as exc:
            raw = data["Scan Date"][:60] or "空白"
            raise HTTPException(422, f"第 {n} 行 Scan Date「{raw}」无法识别，{exc}") from exc
        if not target({**data, "Port": ""}):
            raise HTTPException(422, f"第 {n} 行 Affected Hosts 需填写单个域名或 IP")
        if not identifiers(data):
            raise HTTPException(422, f"第 {n} 行需填写 CVE 或 Finding Name")
        result.extend(expand_ports(data, "Port", n))
    if not result:
        raise HTTPException(422, "未识别到历史数据，请检查工作表及 Scan Date、Affected Hosts、Port、CVE、Finding Name 表头")
    return result


def stored_keys(db, model, exclude=None):
    # Recompute from saved fields so pre-MD5 records and legacy duplicates
    # remain intact and continue to match even after one copy is deleted.
    port = "Port" if model is ScanHistory else "Affected Ports"
    fields = model.fields
    query = select(fields["Affected Hosts"].as_string(), fields[port].as_string(),
                   fields["CVE"].as_string(), fields["Finding Name"].as_string(), fields["_names"])
    if exclude is not None:
        query = query.where(model.id != exclude)
    for host, port_value, cve, name, names in db.execute(query.execution_options(yield_per=500)):
        yield from finding_keys({"Affected Hosts": host or "", "Port": port_value or "",
                                 "CVE": cve or "", "Finding Name": name or "", "_names": names or []})


def record_keys(fields):
    return finding_keys({**report_fields(fields), "_names": fields.get("_names", [])})


def unique_findings(db, model, rows):
    seen = set(stored_keys(db, model))
    result = []
    for row in rows:
        keys = record_keys(row)
        if not keys:  # No reliable match, keep the raw finding for manual review.
            result.append(row)
            continue
        remaining = [code for fp, code in keys.items() if fp not in seen]
        if not remaining:
            continue
        if len(remaining) != len(keys):
            row = {**row, "CVE": ", ".join(c for c in remaining if not c.startswith("name:")),
                   "_names": [c for c in remaining if c.startswith("name:")]}
        seen.update(keys)
        result.append(row)
    return result


def check_new_keys(db, row, fields):
    added = record_keys(fields).keys() - record_keys(row.fields).keys()
    if added and not added.isdisjoint(stored_keys(db, type(row), row.id)):
        raise HTTPException(409, "已存在相同主机、端口和漏洞的记录")


def history_fingerprint(fields):
    keys = sorted(record_keys(fields))
    if len(keys) == 1:
        return keys[0]
    return hashlib.md5(json.dumps(keys).encode(), usedforsecurity=False).hexdigest()


def legacy_history_fingerprint(scope, month, fields):
    return digest([scope, month, target(fields), identifiers(fields)])


def migrate_import_scopes():
    # The backup table doubles as the completion marker. SQLite rolls back
    # both the DDL and data changes together if any step fails.
    with engine.begin() as conn:
        conn.execute(text("BEGIN IMMEDIATE"))
        if conn.scalar(text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_scope_backup_v1'")):
            return
        conn.execute(text("CREATE TABLE scan_scope_backup_v1 AS SELECT * FROM scan_history WHERE 0"))
        table = ScanHistory.__table__
        last = 0
        while True:
            batch = conn.execute(select(table).where(table.c.id > last).order_by(table.c.id).limit(500)).all()
            if not batch:
                break
            last = batch[-1].id
            for row in batch:
                if row.fields.get("来源") not in ("CSV 导入", "Excel 导入"):
                    continue
                scope = history_scope(row.fields["Affected Hosts"])
                if scope == row.scope:
                    continue
                fingerprint = legacy_history_fingerprint(scope, row.month, row.fields)
                conn.execute(text("INSERT INTO scan_scope_backup_v1 SELECT * FROM scan_history WHERE id=:id"),
                             {"id": row.id})
                if conn.scalar(select(table.c.id).where(table.c.fingerprint == fingerprint)):
                    # The destination already has this finding. Retain the original in the backup.
                    conn.execute(table.delete().where(table.c.id == row.id))
                else:
                    conn.execute(table.update().where(table.c.id == row.id).values(scope=scope, fingerprint=fingerprint))


def migrate_zero_ports():
    # Keep a copy of each changed row, including collisions with existing blank ports.
    with engine.begin() as conn:
        conn.execute(text("BEGIN IMMEDIATE"))
        if conn.scalar(text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_zero_history_v1'")):
            return
        conn.execute(text("""CREATE TABLE scan_zero_records_v1 AS SELECT * FROM scan_records
            WHERE trim(json_extract(fields, '$."Affected Ports"')) = '0'"""))
        conn.execute(text("""UPDATE scan_records SET fields=json_set(fields, '$."Affected Ports"', '')
            WHERE id IN (SELECT id FROM scan_zero_records_v1)"""))
        conn.execute(text("""CREATE TABLE scan_zero_history_v1 AS SELECT * FROM scan_history
            WHERE trim(json_extract(fields, '$.Port')) = '0'"""))
        table = ScanHistory.__table__
        backup = text("SELECT id, scope, month, fields FROM scan_zero_history_v1").columns(fields=JSON)
        for row in conn.execute(backup):
            fields = {**row.fields, "Port": ""}
            key = legacy_history_fingerprint(row.scope, row.month, fields)
            other = conn.scalar(select(table.c.id).where(table.c.fingerprint == key, table.c.id != row.id))
            if other is not None:
                conn.execute(table.delete().where(table.c.id == row.id))
            else:
                conn.execute(table.update().where(table.c.id == row.id).values(fields=fields, fingerprint=key))


migrate_zero_ports()
migrate_import_scopes()


class ScanIndex(Base):
    """Stable public IDs shared by raw and historical findings."""
    __tablename__ = "scan_index"
    __table_args__ = (UniqueConstraint("archived", "rid"), {"sqlite_autoincrement": True})
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    archived: Mapped[int] = mapped_column(Integer)
    rid: Mapped[int] = mapped_column(Integer)


def init_scan_index():
    with engine.begin() as conn:
        conn.execute(text("BEGIN IMMEDIATE"))
        ScanIndex.__table__.create(conn, checkfirst=True)
        for archived, table in enumerate(("scan_records", "scan_history")):
            conn.execute(text(f"""CREATE TRIGGER IF NOT EXISTS {table}_assign_id AFTER INSERT ON {table}
                BEGIN INSERT INTO scan_index (archived, rid) VALUES ({archived}, NEW.id); END"""))
            conn.execute(text(f"""CREATE TRIGGER IF NOT EXISTS {table}_release_id AFTER DELETE ON {table}
                BEGIN DELETE FROM scan_index WHERE archived={archived} AND rid=OLD.id; END"""))
            conn.execute(text(f"""INSERT INTO scan_index (archived, rid)
                SELECT {archived}, id FROM {table} AS s WHERE NOT EXISTS
                (SELECT 1 FROM scan_index WHERE archived={archived} AND rid=s.id) ORDER BY id"""))


init_scan_index()


def locked_finding(db, uid, revision):
    db.execute(text("BEGIN IMMEDIATE"))
    return checked_finding(db, uid, revision)


def checked_finding(db, uid, revision):
    link = db.get(ScanIndex, uid)
    if not link:
        raise HTTPException(404, "记录已删除，请刷新列表")
    row = db.get(ScanHistory if link.archived else ScanRecord, link.rid)
    scope = row.scope if link.archived else row.fields["漏扫类型"]
    if revision != digest([row.fields, scope]):
        raise HTTPException(409, "记录已被修改，请刷新后重试")
    return row


class SelectedFinding(BaseModel):
    uid: Annotated[int, Field(strict=True, gt=0, le=2**63-1)]
    revision: str


class FindingSelection(BaseModel):
    items: list[SelectedFinding] = Field(min_length=1, max_length=500)


@router.post("/items/bulk-delete")
def delete_findings(selection: FindingSelection):
    if len({item.uid for item in selection.items}) != len(selection.items):
        raise HTTPException(422, "请勿重复选择记录")
    with Session(engine) as db, db.begin():
        db.execute(text("BEGIN IMMEDIATE"))
        rows = [checked_finding(db, item.uid, item.revision) for item in selection.items]
        for row in rows:
            db.delete(row)
    return {"deleted": len(rows)}


def update_fix(fields, value):
    if value == fields.get("Fix", ""):
        return fields
    stamp = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
    history = [{"time": stamp, "content": value}, *fields.get("_fix_history", [])][:3]
    updated = {**fields, "Fix": value, "_fix_history": history}
    if not fields.get("Fix Date", "").strip() or fields.get("_fix_auto"):
        updated.update({"Fix Date": stamp, "_fix_auto": True})
    return updated


class FixEdit(BaseModel):
    revision: str
    content: str


@router.patch("/item/{uid}/fix")
def edit_fix(uid: int, edit: FixEdit):
    with Session(engine) as db, db.begin():
        row = locked_finding(db, uid, edit.revision)
        row.fields = update_fix(row.fields, edit.content)
        scope = row.scope if isinstance(row, ScanHistory) else row.fields["漏扫类型"]
        return {"Fix": edit.content, "Fix Date": row.fields.get("Fix Date", ""),
                "fix_history": row.fields.get("_fix_history", []),
                "revision": digest([row.fields, scope])}


class ScanEdit(BaseModel):
    revision: str
    fields: dict[str, str]
    scan_type: Literal["内网", "外网"]


@router.put("/item/{uid}")
def edit_finding(uid: int, edit: ScanEdit):
    optional = {"通知日", "Fix", "Fix Date"}
    if not (set(HISTORY) - optional <= set(edit.fields) <= set(HISTORY)):
        raise HTTPException(422, "请提交完整的漏扫记录")
    fields = dict(edit.fields)
    try:
        fields["Scan Date"] = scan_date(fields["Scan Date"])
        ports = split_ports(fields["Port"])
    except ValueError as exc:
        raise HTTPException(422, f"请检查年月或端口「{exc}」") from exc
    if len(ports) != 1:
        raise HTTPException(422, "单条记录只能填写一个端口")
    fields["Port"] = ports[0]
    fields["Affected Hosts"] = fields["Affected Hosts"].strip()
    if not target(fields) or not identifiers(fields):
        raise HTTPException(422, "请填写有效的主机及 CVE 或漏洞名称")
    with Session(engine) as db, db.begin():
        row = locked_finding(db, uid, edit.revision)
        fields.pop("Fix Date", None)  # Imported dates and automatic timestamps are read-only.
        if "Fix" in fields:
            row.fields = update_fix(row.fields, fields.pop("Fix"))
        month = fields["Scan Date"]
        if isinstance(row, ScanHistory):
            scope = edit.scan_type if row.fields.get("来源") == "确认下发" else history_scope(fields["Affected Hosts"])
            updated = {**row.fields, **fields}
            if any(fields[h] != row.fields.get(h) for h in ("Finding Name", "CVE")):
                updated.pop("_names", None)
            check_new_keys(db, row, updated)
            fingerprint = (history_fingerprint(updated) if record_keys(updated) != record_keys(row.fields)
                           else row.fingerprint)
            row.scope, row.month, row.fields, row.fingerprint = scope, month, updated, fingerprint
        else:
            updated = {**{k: v for k, v in row.fields.items() if k != "Team"}, **{ALIASES.get(k, k): v for k, v in fields.items()},
                       "漏扫月份": month, "漏扫类型": edit.scan_type}
            check_new_keys(db, row, updated)
            row.fields = updated
    return {"id": uid}


@router.delete("/item/{uid}")
def remove_finding(uid: int, revision: str):
    with Session(engine) as db, db.begin():
        db.delete(locked_finding(db, uid, revision))
    return {"deleted": 1}


def save_history(db, scope, rows, origin):
    if not rows:
        return {"count": 0, "skipped": 0}
    values = []
    for row in unique_findings(db, ScanHistory, rows):
        fields = {h: row[h] for h in HISTORY}
        if row.get("_fix_history"):
            fields["_fix_history"] = row["_fix_history"]
            fields["_fix_auto"] = row.get("_fix_auto", False)
        if row.get("_names"):
            fields["_names"] = row["_names"]
        month = fields["Scan Date"] = fields["Scan Date"][:7]
        values.append(dict(scope=scope, month=month, fingerprint=history_fingerprint(fields),
                           fields={**fields, "来源": origin, "来源编号": row.get("来源编号", "")}))
    if not values:
        return {"count": 0, "skipped": len(rows)}
    stmt = sqlite_insert(ScanHistory.__table__).on_conflict_do_nothing(index_elements=["fingerprint"])
    count = db.connection().execute(stmt, values).rowcount
    return {"count": count, "skipped": len(rows) - count}


@router.post("/history/import")
def import_history(file: UploadFile = File(...), sheet_name: str = Form(""),
                   month_year: bool = Form(False),
                   scan_year: str = Form("", pattern=r"^(?:[1-9][0-9]{3})?$"),
                   fixed_month: str = Form("", pattern=r"^(?:[1-9][0-9]{3}-(?:0[1-9]|1[0-2]))?$")):
    title, rows = read_upload(file, sheet_name, parser=lambda rows, level: parse_history(rows, level, scan_year, fixed_month, month_year))
    default_notice_date(rows)
    buckets = {"内网": [], "外网": []}
    for row in rows:
        buckets[history_scope(row["Affected Hosts"])].append(row)
    origin = "CSV 导入" if (file.filename or "").lower().endswith(".csv") else "Excel 导入"
    with Session(engine) as db, db.begin():
        db.execute(text("BEGIN IMMEDIATE"))
        counts = {scope: save_history(db, scope, items, origin)["count"] for scope, items in buckets.items()}
    count = sum(counts.values())
    return {"count": count, "skipped": len(rows) - count, "counts": counts}


@router.get("/history/export")
def export_history(scan_type: Literal["内网", "外网"], month: str = "", fmt: Literal["xlsx", "csv"] = "xlsx"):
    query = select(ScanHistory.fields).where(ScanHistory.scope == scan_type)
    if month:
        query = query.where(ScanHistory.month == month)
    query = query.order_by(ScanHistory.month.desc(), ScanHistory.id.desc()).execution_options(yield_per=200)
    with Session(engine) as db:
        return export_table(db.scalars(query), fmt, history=True)


@router.get("/history")
def history_list(scan_type: Literal["内网", "外网"], month: str = "",
                 page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=500)):
    filters = [ScanHistory.scope == scan_type]
    if month:
        filters.append(ScanHistory.month == month)
    with Session(engine) as db:
        total = db.scalar(select(func.count()).select_from(ScanHistory).where(*filters))
        query = select(ScanIndex.id, ScanHistory.fields).join_from(ScanHistory, ScanIndex,
            (ScanIndex.archived == 1) & (ScanIndex.rid == ScanHistory.id)).where(*filters).order_by(
            ScanHistory.month.desc(), ScanHistory.id.desc()).offset((page-1)*page_size).limit(page_size)
        rules = active_rules(db)
        items = [{**scan_limits(rules, scan_type, r),
                  **{key: value for key, value in r.items() if not key.startswith("_fix_")},
                  "fix_history": r.get("_fix_history", []), "ID": uid, "Scan Date": r["Scan Date"][:7]}
                 for uid, r in db.execute(query)]
        return {"total": total, "headers": ("ID", *HISTORY, "SLA时限", "SLA截止时间"), "items": items}


class ScanOptions(BaseModel):
    month: str = Field(pattern=r"^[1-9]\d{3}-(0[1-9]|1[0-2])$")
    scan_type: Literal["内网", "外网"]
    severity: str = ""
    history: bool = True
    merge: bool = True
    revision: str = ""


def preview(db, opts):
    fields = ScanRecord.fields
    query = select(ScanIndex.id, fields).join_from(ScanRecord, ScanIndex,
        (ScanIndex.archived == 0) & (ScanIndex.rid == ScanRecord.id)).where(
                                     fields["漏扫月份"].as_string() == opts.month,
                                     fields["漏扫类型"].as_string() == opts.scan_type).order_by(ScanRecord.id)
    level = opts.severity.strip().casefold()
    records = ((r.id, r.fields) for r in db.execute(query.execution_options(yield_per=200))
               if not level or r.fields.get("Severity", "").strip().casefold() == level)
    previous = []
    if opts.history:
        previous = ((r["Scan Date"][:7], r) for r in db.scalars(select(ScanHistory.fields).execution_options(yield_per=200)))
    result = analyze(records, previous, opts.merge)
    return {"groups": result, "revision": digest([opts.model_dump(exclude={"revision"}), result])}


@router.post("/dedup")
def scan_preview(opts: ScanOptions):
    with Session(engine) as db:
        return preview(db, opts)


def checked_result(db, opts):
    result = preview(db, opts)
    if result["revision"] != opts.revision:
        raise HTTPException(409, "记录或筛选条件已变化，请重新预览")
    return result["groups"]


@router.post("/dedup/confirm")
def confirm_scan(opts: ScanOptions):
    with Session(engine) as db, db.begin():
        db.execute(text("BEGIN IMMEDIATE"))
        rows = checked_result(db, opts)["保留"]
        if any(not target(r) or not identifiers(r) for r in rows):
            raise HTTPException(422, "存在无法匹配的主机、端口或漏洞，请核对后再加入历史库")
        return save_history(db, opts.scan_type, rows, "确认下发")


@router.post("/dedup/export")
def export_dedup(opts: ScanOptions):
    with Session(engine) as db:
        groups = checked_result(db, opts)
    book = Workbook(write_only=True)
    headers = HISTORY + ("漏扫类型", "产品", "修复版本", "来源编号", "原因")
    for name, rows in groups.items():
        sheet = book.create_sheet("整改清单" if name == "保留" else name)
        sheet.freeze_panes = "A2"
        for i, h in enumerate(headers, 1):
            sheet.column_dimensions[get_column_letter(i)].width = 45 if h in ("Finding Name", "Raw Scan Result", "Advice", "原因") else 23
        sheet.append(headers)
        for item in rows:
            cells = []
            for h in headers:
                value = opts.scan_type if h == "漏扫类型" else item[h]
                if len(value) > 32767:
                    raise HTTPException(422, f"{h} 超过 Excel 单元格限制，请缩小筛选范围")
                cell = WriteOnlyCell(sheet, value=value)
                cell.data_type = "s"
                cells.append(cell)
            sheet.append(cells)
    output = BytesIO()
    book.save(output)
    return Response(output.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": 'attachment; filename="remediation.xlsx"'})
