"""MSOC dynamic rendering and UTF-8 delivery chunk coverage."""
import json
from app.msoc_log_format import render_delivery, split_markdown


def item(payload, received_at="2026-12-17T16:02:00+08:00"):
    return {"source_id": 1, "source_month": "202612", "received_at": received_at,
            "content": json.dumps(payload, ensure_ascii=False)}


def test_mde_fields_aliases_and_timezones():
    body = render_delivery(item({"logdata": "\n".join([
        "title: Certificate services enumeration", "device: host1 host2",
        "account: Test User", "incident name: Credential access",
        "incident id: 1234", "incident status: Active",
        'created time: "2026-12-17T16:00:59.241547622+08:00"',
        "last update time: 2026-12-17T07:49:58.12Z",
        "incident url: https://security.microsoft.com/incidents/1234?x=y",
        "severity: Medium", "user_name: Test User", "affected_device: host1 host2",
        "custom field: value: with colon",
    ])}))
    assert "Certificate services enumeration" in body
    assert body.count("Test User") == 1 and body.count("host1 host2") == 1
    assert "16:00:59（北京时间）" in body and "15:49:58（北京时间）" in body
    assert "https://security.microsoft.com/incidents/1234?x=y" in body
    assert "custom field**：value: with colon" in body
    assert "平台接收时间" not in body


def test_missing_fields_unknown_and_unstructured():
    body = render_delivery(item({"logdata": "first line\nsecond line"}))
    assert "MSOC 安全告警通知" in body and "未知" in body
    assert "平台接收时间" in body and "16:02:00" in body
    assert "first line\nsecond line" in body
    body = render_delivery(item({"logdata": "new field: X\nnew field: Y\naccount: A\nuser_name: B"}))
    assert "X\nY" in body and "A\nB" in body
    assert "时区未提供" in render_delivery(item({"logdata": "time: 2026-12-17 12:00:00"}))


def test_legacy_and_json_payloads():
    body = render_delivery(item({"ticket_identifier": "T-99", "priority": "High",
                                 "disposal": "告警详情：test\n建议：确认"}))
    assert "T-99" in body and "%2F%23ticket%2FT-99" in body and "确认" in body
    assert "recent**：true" in render_delivery(item({"recent": True}))
    assert "nested" in render_delivery(item({"logdata": '{"title":"nested","other":42}'}))
    assert "bad text" in render_delivery({"content": "bad text", "received_at": ""})


def test_multiline_and_escaped_fields():
    body = render_delivery(item({"logdata": "title: example\\nseverity: High\\nsource: example"}))
    assert "告警等级**：High" in body
    body = render_delivery(item({"logdata": "description: first\n  continued\nurl: https://example.org/a:b"}))
    assert "first\n  continued" in body and "https://example.org/a:b" in body
    assert r"C:\new\file" in render_delivery(item({"logdata": r"path: C:\new\file"}))


def test_chunks_keep_every_character_within_byte_limit():
    content = "## MSOC\n" + ("中英文🙂\n" * 1500) + "最后一段"
    parts = split_markdown(content)
    assert len(parts) > 1
    assert all(len(part.encode("utf-8")) <= 3800 for part in parts)
    assert "".join(part.split("\n\n", 1)[1] for part in parts) == content
    assert split_markdown("small") == ["small"]
