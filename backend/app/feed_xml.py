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


_TEXT = re.compile(
    _PROTECTED + rb"|<((?:[\w.-]+:)?(?:title|description|summary|content|encoded))"
    rb"(?:\s[^<>]*)?>((?:(?!<\1[\s>]).)*?)</\1\s*>", re.S)
_LITERAL = re.compile(_PROTECTED + rb"|<|]]>|&#(?:\d+|x[\da-fA-F]+);", re.S)


def _literal(match):
    token = match[0]
    if token == b"<":
        return b"&lt;"
    if token == b"]]>":
        return b"]]&gt;"
    if token.startswith(b"&#"):
        try:
            ET.fromstring(b"<x>" + token + b"</x>")
        except ET.ParseError:
            return b"&amp;" + token[1:]
    return token


def _repair_field(match):
    if not match[1]:
        return match[0]
    body = match[2]
    # Never absorb another feed field into a damaged text element.
    if re.search(rb"</?(?:[\w.-]+:)?(?:item|entry|title|description|summary|content|encoded|link|guid|pubDate)\b", body):
        return match[0]
    body = body.decode("utf-8", "replace").replace("\ufffe", "\ufffd").replace("\uffff", "\ufffd").encode()
    return (match[0][:match.start(2)-match.start()] + _LITERAL.sub(_literal, body)
            + match[0][match.end(2)-match.start():])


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
    number = 0
    utf8 = not re.match(rb'(?:\xef\xbb\xbf)?<\?xml\b[^>]*encoding\s*=\s*["\x27](?!utf-?8["\x27])', data, re.I)

    def reject(end, reason):
        nonlocal cursor, skipped
        skipped += 1
        if skipped == 1:
            cve = re.search(rb"\bCVE-\d{4}-\d{4,12}\b", data[start:end], re.I)
            hint = " " + cve[0].decode() if cve else ""
            stats["first_failure"] = "第 {} 条{}：{}".format(number, hint, reason)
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
            number += 1
            start = match.start()
            if not match[0].endswith(b"/>"):
                continue
        if start is not None:
            record = data[start:match.end()]
            try:
                ET.fromstring(wrapper + record + b"</wrapper>")
            except ET.ParseError as exc:
                if not utf8 or len(record) > 512 * 1024:
                    reject(match.end(), exc)
                    start = None
                    continue
                fixed = _TEXT.sub(_repair_field, record)
                try:
                    ET.fromstring(wrapper + fixed + b"</wrapper>")
                except ET.ParseError:
                    reject(match.end(), exc)
                else:
                    kept.extend((data[cursor:start], fixed))
                    cursor = match.end()
                    stats["repaired"] = stats.get("repaired", 0) + 1
            start = None
    if start is not None:
        end = data.rfind(b"</channel>" if root == "rss" else b"</")
        if end > start:
            reject(end, "missing closing tag")
    kept.append(data[cursor:])
    result = ET.fromstring(b"".join(kept))
    stats["skipped"] = skipped
    if skipped:
        stats["reason"] += "；单条解析失败：" + stats["first_failure"]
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
