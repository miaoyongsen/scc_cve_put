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
FIELD = re.compile(r"^\s*([A-Za-z\u3400-\u9fff][\w .()/\\-]{0,79})\s*[:：]\s*(.*)$")


def _text(value):
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _time(value):
    # Only convert timestamps with an explicit offset; do not invent a timezone.
    candidate = value.strip().strip('"').strip("'")
    candidate = re.sub(r"(\.\d{6})\d+", r"\1", candidate)
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
        if parsed.tzinfo is None:
            return value + "（原始时间，时区未提供）", False
        return parsed.astimezone(SHANGHAI).strftime("%Y-%m-%d %H:%M:%S") + "（北京时间）", True
    except (ValueError, OverflowError):
        return value + "（原始时间，无法识别）", False


def _display(value):
    # Prevent upstream text from embedding WeCom mentions or HTML formatting.
    return value.replace("<", "＜").replace(">", "＞")


def _extract(raw):
    """Read dictionaries, line-based fields, or free text. Keep unknown fields."""
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        parsed = raw
    if isinstance(parsed, dict) and "logdata" in parsed:
        parsed = parsed["logdata"]
        if isinstance(parsed, str):
            try:
                nested = json.loads(parsed)
                if isinstance(nested, dict):
                    parsed = nested
            except (ValueError, RecursionError):
                pass
    if isinstance(parsed, dict):
        return list(parsed.items()), ""
    body = _text(parsed) if not isinstance(parsed, str) else parsed
    # Handle real newlines as well as payloads containing literal escaped line endings.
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
            label = LABELS.get(_key(key), str(key).strip())
            text = _text(value).strip()
            if not text or value is None:
                continue
            if label in TIME_LABELS:
                text, _ = _time(text)
            bucket = values.setdefault(label, [])
            if text not in bucket:
                bucket.append(text)
        lines = ["## MSOC 安全告警通知"]
        titles = values.pop("标题", [])
        if titles:
            lines.extend(_display(title) for title in titles)
        if "告警等级" not in values:
            values["告警等级"] = ["未知"]
        received = str(row.get("received_at") or "").strip()
        if not any(label in values for label in TIME_LABELS):
            values["平台接收时间"] = [_time(received)[0] if received else "未知"]
        ticket = values.get("工单编号", [""])[0]
        if "工单链接" not in values and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", ticket):
            values["工单链接"] = [ISM_BASE_URL + quote("/#ticket/" + ticket, safe="")]
        order = list(ALIASES) + ["平台接收时间"]
        for label in order + [label for label in values if label not in order]:
            if label in values:
                lines.append("**" + _display(label) + "**：" + "\n".join(_display(v) for v in values[label]))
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
