"""Strict XML first. Isolate malformed RSS/Atom records only on parse failure."""
import logging
import re
import xml.etree.ElementTree as ET
from xml.sax.saxutils import quoteattr

log = logging.getLogger(__name__)
_ATOM = "{http://www.w3.org/2005/Atom}feed"
_PROTECTED = rb"<!\[CDATA\[.*?\]\]>|<!--.*?-->|<\?.*?\?>"
_AMP = re.compile(_PROTECTED + rb"|&(?!amp;|lt;|gt;|quot;|apos;|#\d+;|#x[\da-fA-F]+;)", re.S)
_CONTROL = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _isolate(data, stats):
    # Preserve inherited namespaces when validating individual records.
    parser = ET.XMLPullParser(events=("start", "start-ns", "end-ns"))
    ns = []
    root = None
    for pos in range(0, len(data), 4096):
        parser.feed(data[pos:pos+4096])
        for event, value in parser.read_events():
            if event == "start-ns":
                ns.append(value)
            elif event == "end-ns":
                ns.pop()
            elif root is None:
                root = value.tag
                if root == _ATOM:
                    break
            elif root == "rss" and value.tag == "channel":
                break
        else:
            continue
        break
    if root not in ("rss", _ATOM):
        raise ET.ParseError("Unsupported malformed feed")
    attrs = "".join(" xmlns" + (":" + k if k else "") + "=" + quoteattr(v)
                    for k, v in dict(ns).items())
    wrapper = ("<wrapper" + attrs + ">").encode()
    tag = rb"item" if root == "rss" else rb"(?:[\w.-]+:)?entry"
    tokens = re.compile(_PROTECTED + rb"|<(/?)" + tag + rb"(?=[\s/>])[^>]*>", re.S)
    kept = []
    cursor = skipped = 0
    start = None

    def reject(end, reason):
        nonlocal cursor, skipped
        skipped += 1
        if skipped <= 3:
            log.warning("Skipping feed record: %s raw=%r", reason, data[start:min(start+240, end)])
        kept.append(data[cursor:start])
        cursor = end

    for match in tokens.finditer(data):
        if match[1] is None:
            continue
        if not match[1]:
            if start is not None:
                reject(match.start(), "missing closing tag")
            start = match.start()
            if not match[0].endswith(b"/>"):
                continue
        if start is not None:
            try:
                ET.fromstring(wrapper + data[start:match.end()] + b"</wrapper>")
            except ET.ParseError as exc:
                reject(match.end(), exc)
            start = None
    if start is not None:
        end = data.rfind(b"</channel>" if root == "rss" else b"</")
        if end > start:
            reject(end, "missing closing tag")
    kept.append(data[cursor:])
    result = ET.fromstring(b"".join(kept))
    stats["skipped"] = skipped
    return result


def parse_feed(data, stats):
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        if b"<!DOCTYPE" in data or data.startswith((b"\xff\xfe", b"\xfe\xff")):
            raise
        stats["reason"] = str(exc)
    cleaned = _CONTROL.sub(b"", data)
    cleaned = _AMP.sub(lambda m: b"&amp;" if m[0] == b"&" else m[0], cleaned)
    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError:
        root = _isolate(cleaned, stats)
        if not root.findall("./channel/item") and not root.findall("{http://www.w3.org/2005/Atom}entry"):
            raise
    log.warning("Recovered feed XML: %s; skipped=%d", stats["reason"], stats.get("skipped", 0))
    return root
