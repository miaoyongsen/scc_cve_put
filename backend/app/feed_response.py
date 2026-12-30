"""Retry invalid feed responses before any records reach the collector."""
import logging
import re
import time
import xml.etree.ElementTree as ET

from .feed_xml import parse_feed

log = logging.getLogger(__name__)
_ATOM = "{http://www.w3.org/2005/Atom}feed"
_SECRET = re.compile(
    r"(?i)\b(?:authorization|(?:set-)?cookie|[\w.-]*(?:token|secret|password|passwd|api[_-]?key|sessionid|signature)|key|auth|bearer|basic)\b"
    r"""["'\s]*(?:[:=>]|\s)""")
_HTML = re.compile(r"(?i)<!doctype\s+html|<html\b|<body\b")


def _diagnostic(data, mime, status, key, reason):
    text = data[:8192].decode("utf-8-sig", "replace")
    if status == 429 or re.search(r"rate[ -]?limit|too many requests|请求过于频繁|限流", text, re.I):
        kind = "疑似限流"
    elif status in (401, 403) or re.search(r"access denied|forbidden|captcha|拒绝访问|access blocked", text, re.I):
        kind = "疑似拒绝访问"
    elif not data.strip():
        kind = "空响应"
    elif _HTML.search(text) or mime == "text/html":
        kind = "HTML 页面"
    elif not text.lstrip().startswith("<"):
        kind = "非 XML 响应"
    else:
        kind = "RSS/Atom 解析失败"
    if key:
        for value in (key, key.split()[-1] if key.strip() else key):
            text = text.replace(value, "***")
    # Drop everything after a credential label, including multi-word values.
    match = _SECRET.search(text)
    if match:
        text = text[:match.start()] + "***"
    text = re.sub(r"(?is)<(?:script|style)\b.*?(?:</(?:script|style)>|\Z)|<[^>]*(?:>|\Z)", " ", text)
    text = re.sub(r"(?i)https?://\S+|\S+@\S+|\?[^ \n]*|[\w+/=-]{24,}", "***", text, flags=re.ASCII)
    text = "".join(c if c.isprintable() else " " for c in text)
    preview = " ".join(text.split())[:300].replace("\\", "／").replace("@", "＠")
    return (f"{kind}，HTTP {status}，类型 {mime}，大小 {len(data)} 字节，"
            f"{reason[:65]}，摘要 {preview or '（无可显示文本）'}")


def fetch_root(client, url, headers, api_key, on_status, recovery):
    for attempt in range(2):
        stats = {}
        data = bytearray()
        with client.stream("GET", url, headers=headers) as response:
            status = response.status_code
            if on_status:
                on_status(status)
            if not response.is_success and status not in (401, 403, 429):
                raise ValueError(f"订阅请求失败，HTTP {status}")
            mime = response.headers.get("content-type", "").split(";")[0].strip().lower()
            if not re.fullmatch(r"[\w.+-]+/[\w.+-]{1,40}", mime, re.ASCII) or len(mime) > 50:
                mime = "未知"
            for chunk in response.iter_bytes():
                if len(data) + len(chunk) > 30_000_000:
                    raise ValueError("Feed too large (30 MB limit)")
                data.extend(chunk)
        try:
            if status in (401, 403, 429):
                raise ET.ParseError("订阅请求被拒")
            root = parse_feed(bytes(data), stats)
            if not root.tag.lower().endswith("rss") and root.tag != _ATOM:
                raise ET.ParseError("不支持的 XML 根节点")
        except (ET.ParseError, LookupError, ValueError) as exc:
            reason = str(exc) if isinstance(exc, ET.ParseError) else "XML 编码异常"
            message = _diagnostic(data, mime, status, api_key, reason)
            if status in (401, 403, 429):
                raise ValueError(message) from None
            if attempt:
                raise ValueError("重试后仍失败，" + message) from None
            log.warning("RSS %s，10 秒后重试：%s", response.url.host, message)
            time.sleep(10)
            continue
        if recovery is not None:
            recovery.update(stats)
        return root
