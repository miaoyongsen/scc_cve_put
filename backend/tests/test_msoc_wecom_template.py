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
    assert "16:00:59（北京时间；原始：" in body and "15:49:58（北京时间；原始：" in body
    assert "241547622+08:00" in body
    assert "device / affected_device" in body and "account / user_name" in body
    assert "https://security.microsoft.com/incidents/1234?x=y" in body
    assert "custom field**：value: with colon" in body
    assert "平台接收时间" not in body


def test_missing_fields_unknown_and_unstructured():
    body = render_delivery(item({"logdata": "first line\nsecond line"}))
    assert "MSOC 安全告警通知" in body and "未知" in body
    assert "平台接收时间" not in body and "16:02:00" not in body
    assert "first line\nsecond line" in body
    body = render_delivery(item({"logdata": "new field: X\nnew field: Y\naccount: A\nuser_name: B"}))
    assert "new field**：X" in body and "new field**：Y" in body
    assert "涉及账户（account）**：A" in body and "涉及账户（user_name）**：B" in body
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
    assert "告警等级（severity）**：High" in body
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


def test_empty_fields_and_missing_times_are_not_filled():
    body = render_delivery(item({"logdata": "title: a\ncreated time:\ncustom field:\nseverity:"}))
    assert "**创建时间（created time）**：" in body
    assert "**custom field**：" in body
    assert "**告警等级（severity）**：" in body
    assert "平台接收时间" not in body and "16:02:00" not in body and "未知" not in body
    body = render_delivery(item({"logdata": {"time": None, "flag": False, "count": 0,
                                             "extra": None, "empty": ""}}))
    assert "**告警时间（time）**：\n" in body
    assert "**flag**：false" in body and "**count**：0" in body
    assert "**extra**：null" in body and "**empty**：" in body


def test_repeated_json_keys_and_outer_fields_are_kept():
    body = render_delivery({"content": '{"logdata":{"title":"A","title":"B","deep":{"k":1,"k":2}},'
                                       '"origin":"sender","origin":"relay","outer_empty":""}',
                            "received_at": "2026-12-17T16:02:00+08:00"})
    assert "**标题（title）**：A" in body and "**标题（title）**：B" in body
    assert '{"k":1,"k":2}' in body
    assert "**origin**：sender" in body and "**origin**：relay" in body
    assert "**outer_empty**：" in body
