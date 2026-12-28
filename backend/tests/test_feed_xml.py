import xml.etree.ElementTree as ET
import pytest
from app.feed_xml import parse_feed
from app import error_alert


def test_clean_and_preserve():
    stats = {}
    raw = b"<rss><channel><item><title>A &amp; B</title></item></channel></rss>"
    assert parse_feed(raw, stats).findtext(".//title") == "A & B"
    assert not stats
    raw = raw.replace(b"A &amp; B", b"A & B\x01 &amp; C <![CDATA[&foo;]]>")
    assert parse_feed(raw, stats).findtext(".//title") == "A & B & C &foo;"
    assert "invalid token" in stats["reason"]


@pytest.mark.parametrize("bad", [b"<item><title>x</item>", b"<item><title>x</title>", b"<item>&#0;</item>"])
def test_bad_middle_item(bad):
    stats = {}
    raw = (b'<rss xmlns:c="urn:test"><channel><item><title>first</title></item>' +
           bad + b'<item><title>last</title><c:text><![CDATA[<item>]]></c:text></item></channel></rss>')
    root = parse_feed(raw, stats)
    assert [t.text for t in root.findall(".//title")] == ["first", "last"]
    assert stats["skipped"] == 1


def test_atom():
    stats = {}
    raw = (b'<feed xmlns="http://www.w3.org/2005/Atom"><entry><title></entry>'
           b'<entry><title>good</title></entry></feed>')
    assert parse_feed(raw, stats)[0][0].text == "good"
    assert stats["skipped"] == 1


def test_no_usable_records():
    with pytest.raises(ET.ParseError):
        parse_feed(b"<rss><channel><item><title></item></channel></rss>", {})


def test_single_error(monkeypatch):
    sent = []
    monkeypatch.setattr(error_alert, "send_error_alert", lambda mode, msg: sent.append(msg) or True)
    error_alert.alert_run_errors("采集", "部分失败", {
        "errors": ["vuldb: bad XML"], "details": [
            dict(status="partial", name="vuldb", http_status=200, error="bad XML")]})
    assert sent[0].count("bad XML") == 1 and "HTTP：200" in sent[0]


def test_feed_response(monkeypatch):
    import httpx
    from app import collector
    data = (b"<rss><channel>" + b"\n"*3749 + b" "*200 +
            b"<item><title>& bad</title></item><item><title></item>"
            b"<item><title>CVE-2026-12345</title></item></channel></rss>")
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, content=data)))
    monkeypatch.setattr(collector, "validate_url", lambda url: url)
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: client)
    statuses, stats = [], {}
    items = list(collector.read_feed("https://example.org/rss", on_status=statuses.append, recovery=stats))
    assert statuses == [200]
    assert "line 3750, column 214" in stats["reason"]
    assert stats["skipped"] == 1
    assert [i["title"] for i in items] == ["& bad", "CVE-2026-12345"]
