"""Deterministic MSOC logdata rendering; never modifies the stored source."""
import json
import re
from datetime import datetime
from urllib.parse import quote
from zoneinfo import ZoneInfo

SHANGHAI = ZoneInfo("Asia/Shanghai")
ISM_BASE_URL = "https://msocism.ey.com.cn/NimsoftServiceDesk/servicedesk/sso/msocism.ey.com.cn?redirectUrl="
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
# Match the existing SCC_CVE WeCom severity colors.
SEVERITY_LABELS = {
    "critical": "严重", "严重": "严重",
    "high": "高危", "高危": "高危", "高": "高危",
    "medium": "中危", "moderate": "中危", "中危": "中危", "中": "中危",
    "low": "低危", "低危": "低危", "低": "低危",
    "unknown": "未知", "未知": "未知",
}
SEVERITY_BADGES = {"严重": "🔴", "高危": "🟠", "中危": "🟡", "低危": "🟢", "未知": "⚪"}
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


def _time(value):
    # Only convert timestamps with an explicit offset; do not invent a timezone.
    candidate = value.strip().strip('"').strip("'")
    # Python 3.9 fromisoformat only accepts 3 or 6 fractional-second digits.
    candidate = re.sub(r"(\d{2}:\d{2}:\d{2})\.(\d+)(?=Z|z|[+-]|$)",
                       lambda match: match.group(1) + "." + match.group(2)[:6].ljust(6, "0"),
                       candidate)
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
        if parsed.tzinfo is None:
            return value + "（原始时间，时区未提供）", False
        return parsed.astimezone(SHANGHAI).strftime("%Y-%m-%d %H:%M:%S") + "（北京时间；原始：" + value + "）", True
    except (ValueError, OverflowError):
        return value + "（原始时间，无法识别）", False


def _display(value):
    # Prevent upstream text from embedding WeCom mentions or HTML formatting.
    return value.replace("<", "＜").replace(">", "＞")


def _severity(value):
    if not value or value == "null":
        return _display(value)
    label = SEVERITY_LABELS.get(value.strip().casefold())
    if label is None:
        return "⚪ " + _display(value)
    badge = SEVERITY_BADGES[label]
    if label in ("严重", "高危"):
        return badge + ' <font color="warning">' + label + '</font>'
    return badge + " " + label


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
            # Empty fields remain empty; explicit JSON null remains null.
            original = _text(value).strip()
            text = original
            if label in TIME_LABELS:
                if value is None or not text:
                    text = ""
                else:
                    text, _ = _time(text)
            # Same value can be shown once; conflicting values remain separate.
            # Original source keys remain available in the stored raw log.
            bucket = values.setdefault(label, {})
            sources = bucket.setdefault((original, text), [])
            if key not in sources:
                sources.append(key)
        lines = ["## MSOC 安全告警通知"]
        if "告警等级" not in values:
            values["告警等级"] = {("未知", "未知"): []}
        tickets = values.get("工单编号", {})
        ticket = next((original for original, _ in tickets if original), "")
        if "工单链接" not in values and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", ticket):
            link = ISM_BASE_URL + quote("/#ticket/" + ticket, safe="")
            values["工单链接"] = {(link, link): []}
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
        return "\n\n".join(lines)
    except Exception:
        # A malformed payload must not prevent other records from being delivered.
        return "## MSOC 安全告警通知\n\n**原始内容**\n" + _display(str(raw))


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
