"""Deterministic MSOC logdata rendering; never modifies the stored source."""
import json
import re
from datetime import datetime
from ipaddress import IPv4Address, IPv4Network

ISM_BASE_URL = "https://msocism.ey.com.cn/NimsoftServiceDesk/servicedesk/sso/msocism.ey.com.cn?redirectUrl=/#ticket/"
ALIASES = {
    "标题": ("title", "alert title", "alert name", "标题", "告警标题"),
    "告警等级": ("severity", "priority", "level", "告警等级", "严重程度", "等级"),
    "事件状态": ("incident status", "alert status", "status", "cause", "告警状态", "事件状态", "状态"),
    "事件编号": ("incident id", "incident identifier", "事件编号", "事件id"),
    "工单编号": ("ticket identifier", "ticket id", "工单编号", "工单号"),
    "涉及设备": ("device", "devices", "affected device", "affected devices", "device name", "hostname", "涉及设备", "设备"),
    "涉及账户": ("account", "accounts", "user name", "username", "user", "affected user", "涉及账户", "账号", "账户"),
    "事件名称": ("incident name", "事件名称"),
    "告警类型": ("escalation", "alert type", "告警类型"),
    "告警来源": ("service source", "alert source", "source", "告警来源"),
    "创建时间": ("created time", "creation time", "created at", "创建时间"),
    "更新时间": ("last update time", "updated time", "updated at", "last updated time", "更新时间"),
    "告警时间": ("alert time", "event time", "timestamp", "time", "告警时间", "事件时间", "时间"),
    "事件链接": ("incident url", "alert url", "incident link", "事件链接"),
    "工单链接": ("ticket url", "ticket link", "工单链接"),
    "告警详情": ("disposal", "alert detail", "description", "告警详情", "描述"),
    "告警分析": ("analysis", "告警分析"),
    "处置建议": ("recommendation", "建议", "处置建议"),
}
def _key(value):
    return re.sub(r"[\s_-]+", " ", str(value).strip().casefold())

LABELS = {_key(alias): label for label, aliases in ALIASES.items() for alias in aliases}
TIME_LABELS = {"创建时间", "更新时间", "告警时间"}
# Use WeCom Markdown font colors directly, without emoji glyphs.
SEVERITY_LABELS = {
    "1": "严重", "critical": "严重", "严重": "严重",
    "2": "高危", "high": "高危", "高危": "高危", "高": "高危",
    "3": "中危", "medium": "中危", "moderate": "中危", "中危": "中危", "中": "中危",
    "4": "低危", "low": "低危", "低危": "低危", "低": "低危",
    "0": "信息级", "informational": "信息级", "信息级": "信息级",
    "unknown": "未知", "未知": "未知",
}
SEVERITY_COLORS = {"严重": "warning", "高危": "warning", "中危": "warning", "低危": "info", "信息级": "comment", "未知": "comment"}
FIELD = re.compile(r"^\s*([A-Za-z\u3400-\u9fff][\w .()/\\-]{0,79})\s*[:：]\s*(.*)$")


class _ObjectPairs(list):
    """Preserve repeated JSON keys rather than silently accepting the last value."""


def _json_text(value):
    if isinstance(value, _ObjectPairs):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _json_text(v)
                              for k, v in value) + "}"
    if isinstance(value, list):
        return "[" + ",".join(_json_text(v) for v in value) + "]"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _text(value):
    if isinstance(value, str):
        return value
    return _json_text(value)


def _display(value):
    # Prevent upstream text from embedding WeCom mentions or HTML formatting.
    return value.replace("<", "＜").replace(">", "＞")


def _ticket_link(ticket, fallback=""):
    """Use the requested ISM deep-link formula for a valid ticket identifier."""
    ticket = str(ticket or "").strip()
    if re.fullmatch(r"[A-Za-z0-9_-]{1,80}", ticket):
        return ISM_BASE_URL + ticket
    return str(fallback or "").strip()


def _severity(value):
    if not value or value == "null":
        return _display(value)
    label = SEVERITY_LABELS.get(value.strip().casefold())
    if label is None:
        return _display(value)
    return '<font color="' + SEVERITY_COLORS[label] + '">' + label + '</font>'


def _extract(raw):
    """Read JSON or line-oriented logs without discarding any upstream keys."""
    try:
        parsed = json.loads(raw, object_pairs_hook=_ObjectPairs)
    except (ValueError, TypeError, RecursionError):
        parsed = raw
    if isinstance(parsed, _ObjectPairs):
        if not any(key == "logdata" for key, _ in parsed):
            return list(parsed), ""
        fields, remainder = [], []
        for key, value in parsed:
            if key != "logdata":
                fields.append((key, value))
                continue
            inner, extra = _extract_logdata(value)
            fields.extend(inner)
            if not inner and not extra:
                fields.append((key, value))
            if extra:
                remainder.append(extra)
        return fields, "\n".join(remainder)
    return _extract_logdata(parsed)


def _extract_logdata(value):
    if isinstance(value, str):
        try:
            nested = json.loads(value, object_pairs_hook=_ObjectPairs)
            if isinstance(nested, _ObjectPairs):
                return list(nested), ""
        except (ValueError, RecursionError):
            pass
    if isinstance(value, _ObjectPairs):
        return list(value), ""
    body = _text(value)
    body = body.replace("\r\n", "\n").replace("\r", "\n")
    if "\n" not in body and re.search(r"\\n\s*[A-Za-z\u3400-\u9fff][\w .()/\-]{0,79}[:：]", body):
        body = body.replace(r"\r\n", "\n").replace(r"\n", "\n")
    fields, remainder = [], []
    for line in body.split("\n"):
        matched = FIELD.match(line)
        if matched and not matched.group(2).startswith("//"):
            fields.append([matched.group(1).strip(), matched.group(2)])
        elif fields:
            fields[-1][1] += "\n" + line
        else:
            remainder.append(line)
    return fields, "\n".join(remainder).strip()


def render_delivery(row):
    raw = row["content"]
    try:
        pairs, remainder = _extract(raw)
        values = {}
        for key, value in pairs:
            key = str(key)
            label = LABELS.get(_key(key), key)
            # Keep source keys; missing/null values display as empty.
            original = _text(value).strip()
            text = "" if value is None else original
            # Upstream supplies its own event time. Preserve it verbatim and
            # omit empty time fields rather than adding placeholder keys.
            if label in TIME_LABELS and (not text or text in ('""', "''")):
                continue
            # Same value can be shown once; conflicting values remain separate.
            # Original source keys remain available in the stored raw log.
            bucket = values.setdefault(label, {})
            sources = bucket.setdefault((original, text), [])
            if key not in sources:
                sources.append(key)
        lines = ["## MSOC告警提醒"]
        tickets = values.get("工单编号", {})
        linked = [_ticket_link(text) for _, text in tickets if text]
        linked = [link for link in linked if link]
        links = values.pop("工单链接", {})
        if linked:
            links = {(link, link): [] for link in linked}
        order = list(ALIASES)
        for label in order + [label for label in values if label not in order]:
            if label not in values:
                continue
            for _, text in values[label]:
                shown = _severity(text) if label == "告警等级" else _display(text)
                lines.append("**" + _display(label) + "**：" + shown)
        if remainder:
            lines.extend(["**原始内容**", _display(remainder)])
        elif not pairs:
            lines.extend(["**原始内容**", _display(_text(raw))])
        for _, link in links:
            if link:
                lines.append("**工单链接**：" + _display(link))
        return "\n\n".join(lines)
    except Exception:
        # A malformed payload must not prevent other records from being delivered.
        return "## MSOC告警提醒\n\n**原始内容**\n" + _display(str(raw))


# Route on the exact top-level keys, not on the words inside a log.
AUTO_KEYS = frozenset({"logdata"})
MANUAL_KEYS = frozenset({"disposal", "priority", "cause", "ticket_identifier", "escalation", "ticket_url"})


def classify_payload(raw):
    try:
        obj = json.loads(raw, object_pairs_hook=_ObjectPairs)
    except (ValueError, TypeError, RecursionError):
        return "invalid"
    if not isinstance(obj, _ObjectPairs):
        return "invalid"
    names = [key for key, _ in obj]
    # Duplicate outer keys are ambiguous. Inner logdata fields remain unrestricted.
    if len(names) != len(set(names)):
        return "invalid"
    keys = frozenset(names)
    if keys == AUTO_KEYS:
        return "auto"
    if keys == MANUAL_KEYS:
        return "manual"
    return "invalid"


def render_manual_delivery(row):
    """Fixed template for a manually escalated ISM ticket."""
    fields = dict(json.loads(row["content"], object_pairs_hook=_ObjectPairs))
    lines = ["## MSOC告警提醒"]
    for key, label in (
        ("ticket_identifier", "工单编号"),
        ("priority", "告警等级"),
        ("cause", "告警状态"),
        ("escalation", "升级事件"),
        ("disposal", "处置建议"),
    ):
        value = fields[key]
        text = "" if value is None else _text(value).strip()
        shown = _severity(text) if key == "priority" else _display(text)
        lines.append("**" + label + "**：" + shown)
    ticket = fields["ticket_identifier"]
    provided = fields["ticket_url"]
    link = _ticket_link("" if ticket is None else _text(ticket),
                        "" if provided is None else _text(provided))
    if link:
        lines.append("**工单链接**：" + _display(link))
    return "\n\n".join(lines)


# The vendor's AI work_description has known field markers, often concatenated
# without whitespace (e.g. "nslookup.exehashsha1:..."). Do not split on
# generic colons: timestamps, URLs, command lines and correlated alerts use them.
VENDOR_ANALYSIS_LABELS = {
    "title": "告警标题",
    "incidentid": "事件编号",
    "incident id": "事件编号",
    "alertid": "告警 ID",
    "alert id": "告警 ID",
    "time": "告警时间",
    "device name": "涉及设备",
    "file name": "文件名称",
    "hashsha1": "文件 SHA1",
    "hash sha1": "文件 SHA1",
    "threatbook search hash": "ThreatBook 查询哈希",
    "threatbook result": "ThreatBook 查询结果",
    "account name": "涉及账户",
    "process command line": "进程命令行",
    "remediation status": "处置状态",
    "correlated alert": "关联告警",
}
VENDOR_FIELD = re.compile(
    r"(" + "|".join(re.escape(key) for key in sorted(VENDOR_ANALYSIS_LABELS, key=len, reverse=True))
    + r")\s*[:：]\s*", re.IGNORECASE
)
VENDOR_SECTION = re.compile(r"(Suggestion|Analysis\s+Result)\s*[:：]\s*", re.IGNORECASE)


def _vendor_parts(value):
    """Recognize the fixed six-position format without changing normal logs."""
    if not isinstance(value, str):
        return None
    parts = value.split(";", 5)
    if len(parts) != 6:
        return None
    priority, cause, ticket, escalation, url, body = parts
    # Priority codes may be unknown; show their original value. Requiring a
    # plausible metadata prefix avoids misinterpreting arbitrary prose.
    first = priority.strip().casefold()
    if not (re.fullmatch(r"\d+", first) or first in SEVERITY_LABELS or
            (not first and re.fullmatch(r"[A-Za-z0-9_-]+", ticket.strip()))):
        return None
    if any("\n" in part or "\r" in part for part in parts[:5]):
        return None
    return parts


def _render_vendor_analysis(text):
    matches = list(VENDOR_FIELD.finditer(text))
    if not matches:
        return [_display(text.strip())] if text.strip() else []
    lines = []
    prefix = text[:matches[0].start()].strip()
    if prefix:
        lines.append(_display(prefix))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        value = text[match.end():end].strip()
        label = VENDOR_ANALYSIS_LABELS[match.group(1).casefold()]
        if value:
            lines.append("**" + label + "**：" + _display(value))
    return lines


def _is_close_body(body):
    # A closure can carry just the source timestamp in the description slot.
    if not body:
        return True
    for fmt in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            datetime.strptime(body, fmt)
            return True
        except ValueError:
            continue
    return False


def _render_vendor_auto(parts):
    priority, cause, ticket, escalation, url, body = parts
    body = body.strip()
    closing = _is_close_body(body)
    lines = ["## MSOC-工单关闭" if closing else "## MSOC告警提醒"]
    for label, value in (
        ("工单编号", ticket), ("告警等级", priority), ("告警状态", cause),
        ("升级事件", escalation),
    ):
        value = value.strip()
        if value:
            shown = _severity(value) if label == "告警等级" else _display(value)
            lines.append("**" + label + "**：" + shown)
    link = _ticket_link(ticket, url)
    sections = list(VENDOR_SECTION.finditer(body))
    if not sections:
        if closing and body:
            lines.append("**时间**：" + _display(body))
        elif body:
            lines.extend(["**告警正文**", _display(body)])
        if link:
            lines.append("**工单链接**：" + _display(link))
        return "\n\n".join(lines)
    prefix = body[:sections[0].start()].strip()
    if prefix:
        lines.extend(["**告警正文**", _display(prefix)])
    suggestions = []
    for index, match in enumerate(sections):
        end = sections[index + 1].start() if index + 1 < len(sections) else len(body)
        value = body[match.end():end].strip()
        if not value:
            continue
        if match.group(1).casefold() == "suggestion":
            suggestions.append(value)
        else:
            lines.append("**告警分析**")
            lines.extend(_render_vendor_analysis(value))
    for suggestion in suggestions:
        lines.extend(["**处置建议**", _display(suggestion)])
    if link:
        lines.append("**工单链接**：" + _display(link))
    return "\n\n".join(lines)


def render_routed_delivery(row, kind=None):
    """Only the two recognized schemas may be sent to the normal robot."""
    kind = classify_payload(row["content"]) if kind is None else kind
    if kind == "manual":
        return render_manual_delivery(row)
    if kind == "auto":
        fields = dict(json.loads(row["content"], object_pairs_hook=_ObjectPairs))
        parts = _vendor_parts(fields["logdata"])
        if parts is not None:
            return _render_vendor_auto(parts)
        return render_delivery(row)
    raise ValueError("MSOC 请求体格式异常")


def invalid_payload_message(raw):
    """Keep the entire source in SQLite; alert with at most 100 characters."""
    preview = str(raw)[:100]
    return "MSOC 请求体格式异常（不符合两种升级类型）\n\n**请求体**：\n" + _display(preview)


def split_markdown(content, limit=3800):
    """Produce complete UTF-8 chunks; no truncation and no lost characters."""
    if len(content.encode("utf-8")) <= limit:
        return [content]
    # Reserve enough space for part numbering, even for very large messages.
    size = limit - 100
    if size < 4:
        raise ValueError("message limit too small")
    data = content.encode("utf-8")
    pieces = []
    start = 0
    while start < len(data):
        if len(data) - start <= size:
            pieces.append(data[start:].decode("utf-8"))
            break
        cut = start + len(data[start:start + size].decode("utf-8", errors="ignore").encode("utf-8"))
        newline = data.rfind(b"\n", start, cut)
        if newline >= start + (cut - start) // 2:
            cut = newline + 1
        pieces.append(data[start:cut].decode("utf-8"))
        start = cut
    return ["## MSOC 日志（%d/%d）\n\n%s" % (i, len(pieces), piece)
            for i, piece in enumerate(pieces, 1)]


_PRIVATE_IP = re.compile(r"(?<![\d.])(?:10|172|192)(?:\.[0-9]{1,3}){3}(?!\d|\.\d)")
_PRIVATE_NETS = tuple(IPv4Network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _private_ips(body):
    addresses = {}
    for match in _PRIVATE_IP.finditer(body):
        value = match.group()
        try:
            address = IPv4Address(value)
        except ValueError:
            continue
        if any(address in network for network in _PRIVATE_NETS):
            addresses[value] = None
    return list(addresses)


def log_summary(raw):
    """Read the full description before the UI truncates it for display."""
    try:
        payload = json.loads(raw)
    except (ValueError, RecursionError, TypeError):
        payload = None
    fields = payload if isinstance(payload, dict) else {}
    parts = _vendor_parts(fields.get("logdata"))
    closing = False
    if parts:
        priority, _, ticket, event, _, description = (part.strip() for part in parts)
        closing = _is_close_body(description)
        body = event if closing else description
    else:
        pairs, _ = _extract(raw)
        values = {LABELS.get(_key(k)): _text(v).strip() for k, v in pairs if v is not None}
        ticket = values.get("工单编号", "")
        priority = values.get("告警等级", "")
        content = fields.get("logdata", fields.get("disposal", raw))
        body = content if isinstance(content, str) else json.dumps(content, ensure_ascii=False)
    return {
        "ticket": ticket, "severity": SEVERITY_LABELS.get(priority.casefold(), priority or "未知"),
        "log_type": "关闭" if closing else "告警", "body": body,
        "involved_ips": _private_ips(body),
    }
