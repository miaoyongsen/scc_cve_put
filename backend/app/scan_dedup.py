"""Pure matching rules for monthly scan reports. Never resolve host names."""
import hashlib
import ipaddress
import json
import re
from collections import defaultdict

HISTORY = ("Scan Date", "Severity", "CVE", "Finding Name", "Raw Scan Result",
           "Advice", "Affected Hosts", "Port", "Region", "Owner", "通知日", "Fix", "Fix Date")
ALIASES = {"Raw Scan Result": "Plugin Output", "Advice": "Recommendation", "Port": "Affected Ports"}
CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
VERSION = re.compile(r"^\s*(Installed|Fixed) version\s*:\s*(\d{1,8}(?:\.\d{1,8}){1,5})\s*$", re.I | re.M)
RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}


def region_value(raw):
    return (raw.get("Region") or "").strip() or (raw.get("Team") or "").strip()


def report_fields(raw):
    fields = {key: raw.get(key) or raw.get(ALIASES.get(key, key), "") for key in HISTORY}
    fields["Region"] = region_value(raw)
    fields["Port"] = normalize_port(fields["Port"])
    fields["Scan Date"] = raw.get("漏扫月份") or fields["Scan Date"][:7]
    return fields


PRIVATE_NETWORKS = tuple(ipaddress.ip_network(cidr) for cidr in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
))


def history_scope(host):
    """Only literal private addresses count as internal. Never resolve DNS."""
    try:
        ip = ipaddress.ip_address(host.strip())
    except ValueError:
        return "外网"
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return "内网" if any(ip in network for network in PRIVATE_NETWORKS) else "外网"


PORT = re.compile(r"\d{1,5}(?:/(?:tcp|udp))?", re.I)
PORT_SEPARATOR = re.compile(r"[,;，；]")


def normalize_port(value):
    port = str(value or "").strip()
    return "" if port == "0" else port


def split_ports(value):
    """Return distinct ports in source order, preserving a host-only finding."""
    ports = {}
    for item in PORT_SEPARATOR.split(str(value or "")):
        item = normalize_port(item)
        if not item:
            continue
        if not PORT.fullmatch(item):
            raise ValueError(item[:40])
        ports.setdefault(item.lower(), item)
    return list(ports.values()) or [""]


def target(row):
    host = row["Affected Hosts"].strip().lower()
    port = normalize_port(row["Port"]).lower()
    if not host or host in ("-", "/", "n/a", "unknown"):
        return None
    # A host-level finding has no port. Keep the empty string as a distinct key.
    if port and not PORT.fullmatch(port):
        return None
    try:
        ip = ipaddress.ip_address(host)
        return ("ip", str(ip), port)
    except ValueError:
        if re.fullmatch(r"[\w.-]+", host) and not re.fullmatch(r"[\d.]+", host):
            return ("domain", host.rstrip("."), port)
    return None


def identifiers(row):
    codes = sorted(set(CVE.findall(row["CVE"].upper())))
    if codes or row.get("_names"):
        return codes + row.get("_names", [])
    name = " ".join(row["Finding Name"].casefold().split())
    return ["name:" + name] if name else []


def finding_md5(key, code):
    # JSON preserves field boundaries, including an empty port and IPv6 addresses.
    _, host, port = key
    payload = json.dumps([host, port, code], ensure_ascii=False, separators=(",", ":"))
    return hashlib.md5(payload.encode("utf-8"), usedforsecurity=False).hexdigest()


def finding_keys(row):
    key = target(row)
    return {finding_md5(key, code): code for code in identifiers(row)} if key else {}


def product_version(row):
    # Require an unambiguous plugin result, including a single installed version.
    output = row["Raw Scan Result"]
    values = VERSION.findall(output)
    if len(values) != 2 or len(re.findall(r"(?im)^\s*(?:Installed|Fixed) version\s*:", output)) != 2:
        return None
    versions = {k.lower(): tuple(map(int, v.split("."))) for k, v in values}
    if len(versions) != 2:
        return None
    current, fixed = versions["installed"], versions["fixed"]
    name = " ".join(row["Finding Name"].split())
    match = re.match(r"^(.+?)\s+(?:[<>]=?\s*)?v?\d+\.\d+", name, re.I)
    if not match or current > fixed or current[0] != fixed[0]:
        return None
    product = match[1].strip()
    # Additional modules or multiple products need separate review.
    if any(c in product for c in "/,;<>") or not re.search(r"[a-zA-Z]", product):
        return None
    return product, current, fixed


def analyze(records, history, merge):
    known = {}
    for date, row in history:
        for fingerprint in finding_keys(row):
            known[fingerprint] = max(date, known.get(fingerprint, ""))
    groups = defaultdict(list)
    excluded, merged, kept = [], [], []
    for rid, raw in records:
        row = {k: v.strip() for k, v in report_fields(raw).items()}
        row.update({"编号": str(rid), "原因": "",
                    "产品": "", "修复版本": "", "来源编号": str(rid)})
        if raw.get("_fix_history"):
            row["_fix_history"] = raw["_fix_history"]
            row["_fix_auto"] = raw.get("_fix_auto", False)
        key, codes = target(row), identifiers(row)
        hits = {code: known[fp] for fp, code in finding_keys(row).items() if fp in known}
        if hits:
            row["原因"] = "历史命中 " + "、".join(
                ("同名漏洞" if c.startswith("name:") else c) + " (" + hits[c] + ")" for c in hits)
            if len(hits) == len(codes):
                excluded.append(row)
                continue
            row["CVE"] = ", ".join(c for c in codes if c not in hits)
        parsed = product_version(row)
        group = (rid,)
        if parsed:
            product, installed, fixed = parsed
            row["产品"] = product
            row["修复版本"] = ".".join(map(str, fixed))
            if merge and key and key[2] and codes:
                group = (key, product.casefold(), installed, fixed[:2])
        if not key:
            row["原因"] += " 主机或端口不明确，单独保留"
        elif merge and not key[2]:
            row["原因"] += " 端口为空，单独保留"
        elif merge and len(group) == 1:
            row["原因"] += " 无法可靠比较版本，单独保留"
        groups[group].append((parsed[2] if parsed else (), row))
    for entries in groups.values():
        entries.sort(key=lambda x: x[0], reverse=True)
        best = entries[0][1].copy()
        if len(entries) > 1:
            rows = [r for _, r in entries]
            best["来源编号"] = ", ".join(r["编号"] for r in rows)
            all_ids = sorted({code for r in rows for code in identifiers(r)})
            best["CVE"] = ", ".join(code for code in all_ids if not code.startswith("name:"))
            best["_names"] = [code for code in all_ids if code.startswith("name:")]
            best["Severity"] = max((r["Severity"] for r in rows), key=lambda s: RANK.get(s.lower(), 0))
            for field in ("Owner", "Region"):
                best[field] = ", ".join(dict.fromkeys(r[field] for r in rows if r.get(field)))
            best["原因"] += f" 合并 {len(rows)} 条，保留最高修复版本"
            for row in rows[1:]:
                row["原因"] += f' 同主机、端口及产品，合入 #{best["编号"]}（{best["修复版本"]}）'
                merged.append(row)
        best["原因"] = best["原因"].strip() or "保留"
        kept.append(best)
    return {"保留": kept, "历史排除": excluded, "版本合并": merged}

