"""MSOC dynamic rendering and UTF-8 delivery chunk coverage."""
import json
from app.msoc_log_format import (classify_payload, invalid_payload_message,
                                 render_delivery, render_routed_delivery, split_markdown)


def item(payload, received_at="2026-12-17T16:02:00+08:00"):
    return {"source_id": 1, "source_month": "202612", "received_at": received_at,
            "content": json.dumps(payload, ensure_ascii=False)}


def test_mde_fields_aliases_and_source_times():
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
    assert '**创建时间**："2026-12-17T16:00:59.241547622+08:00"' in body
    assert "**更新时间**：2026-12-17T07:49:58.12Z" in body
    assert "原始：" not in body and "北京时间" not in body
    assert "**涉及设备**：host1 host2" in body and "**涉及账户**：Test User" in body
    assert "affected_device" not in body and "user_name" not in body
    assert '**告警等级**：<font color="warning">中危</font>' in body
    assert "https://security.microsoft.com/incidents/1234?x=y" in body
    assert "custom field**：value: with colon" in body
    assert "平台接收时间" not in body


def test_missing_fields_unknown_and_unstructured():
    body = render_delivery(item({"logdata": "first line\nsecond line"}))
    assert "MSOC告警提醒" in body and "未知" not in body
    assert "平台接收时间" not in body and "16:02:00" not in body
    assert "first line\nsecond line" in body
    body = render_delivery(item({"logdata": "new field: X\nnew field: Y\naccount: A\nuser_name: B"}))
    assert "new field**：X" in body and "new field**：Y" in body
    assert "涉及账户**：A" in body and "涉及账户**：B" in body
    assert "**告警时间**：2026-12-17 12:00:00" in render_delivery(item({"logdata": "time: 2026-12-17 12:00:00"}))


def test_legacy_and_json_payloads():
    body = render_delivery(item({"ticket_identifier": "T-99", "priority": "High",
                                 "disposal": "告警详情：test\n建议：确认"}))
    assert "T-99" in body and "/#ticket/T-99" in body and "确认" in body
    assert "recent**：true" in render_delivery(item({"recent": True}))
    assert "nested" in render_delivery(item({"logdata": '{"title":"nested","other":42}'}))
    assert "bad text" in render_delivery({"content": "bad text", "received_at": ""})


def test_multiline_and_escaped_fields():
    body = render_delivery(item({"logdata": "title: example\\nseverity: High\\nsource: example"}))
    assert "告警等级**：<font color=\"warning\">高危</font>" in body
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
    assert "**创建时间**：" not in body
    assert "**custom field**：" in body
    assert "**告警等级**：" in body
    assert "平台接收时间" not in body and "16:02:00" not in body and "未知" not in body
    body = render_delivery(item({"logdata": {"time": None, "flag": False, "count": 0,
                                             "extra": None, "empty": ""}}))
    assert "**告警时间**：" not in body
    assert "**flag**：false" in body and "**count**：0" in body
    assert "**extra**：\n" in body and "**empty**：" in body


def test_repeated_json_keys_and_outer_fields_are_kept():
    body = render_delivery({"content": '{"logdata":{"title":"A","title":"B","deep":{"k":1,"k":2}},'
                                       '"origin":"sender","origin":"relay","outer_empty":""}',
                            "received_at": "2026-12-17T16:02:00+08:00"})
    assert "**标题**：A" in body and "**标题**：B" in body
    assert '{"k":1,"k":2}' in body
    assert "**origin**：sender" in body and "**origin**：relay" in body
    assert "**outer_empty**：" in body


def test_severity_uses_native_font_color_without_emoji():
    for original, expected in [
        ("Critical", '<font color="warning">严重</font>'),
        ("HIGH", '<font color="warning">高危</font>'),
        ("Medium", '<font color="warning">中危</font>'), ("Low", '<font color="info">低危</font>'),
        ("Unknown", '<font color="comment">未知</font>'), ("Informational", '<font color="comment">信息级</font>'),
    ]:
        body = render_delivery(item({"logdata": "severity: " + original}))
        assert "**告警等级**：" + expected in body
        assert "(severity)" not in body and "（severity）" not in body
        assert not any(emoji in body for emoji in ("🔴", "🟠", "🟡", "🟢", "⚪"))


def test_fractional_seconds_and_timezone_are_preserved():
    for fraction in ["1", "12", "123", "1234", "12345", "123456", "123456789"]:
        original = "2026-12-17T07:49:58." + fraction + "Z"
        body = render_delivery(item({"logdata": "last update time: " + original}))
        assert "**更新时间**：" + original in body
        assert "北京时间" not in body


def test_time_fallback_no_annotations_and_no_invented_fields():
    body = render_delivery(item({"logdata": "created time: not-a-timestamp\nlast update time: 2026-12-17 12:00:00\nalert time:\nextra: raw"}))
    assert "**创建时间**：not-a-timestamp\n\n" in body
    assert "**更新时间**：2026-12-17 12:00:00\n\n" in body
    assert "**告警时间**：" not in body
    assert all(note not in body for note in ("原始时间", "无法识别", "时区未提供", "平台接收时间", "告警等级"))
    body = render_delivery(item({"logdata": {"title": "test", "severity": None, "time": None}}))
    assert "**告警等级**：" in body and "**告警时间**：" not in body


def test_no_time_keys_when_received_time_exists_but_event_time_is_empty():
    body = render_delivery(item({"logdata": {"created time": "", "last update time": None,
                                             "event time": "   ", "other": "value"}}))
    assert all(label not in body for label in ("创建时间", "更新时间", "告警时间", "平台接收时间"))
    assert "**other**：value" in body
    assert "**告警时间**：" not in render_delivery(item({"logdata": 'time: ""\nother: value'}))


def manual_payload():
    return {"disposal": "检查来源\n确认权限", "priority": "High", "cause": "Escalated",
            "ticket_identifier": "T-99", "escalation": "手工升级事件",
            "ticket_url": "https://example.org/tickets/T-99"}


def test_exact_outer_keys_classify_the_two_schemas():
    assert classify_payload(item({"logdata": "title: example"})["content"]) == "auto"
    assert classify_payload(item({"logdata": {"other": 1}})["content"]) == "auto"
    assert classify_payload(item(manual_payload())["content"]) == "manual"
    for bad in ({}, {"logdata": "a", "extra": 1}, {"disposal": "a"},
                dict(manual_payload(), extra=1), ["logdata"]):
        assert classify_payload(item(bad)["content"]) == "invalid"
    assert classify_payload('{"logdata":"a","logdata":"b"}') == "invalid"
    assert classify_payload("bad text") == "invalid"


def test_two_templates_and_generated_manual_ticket_link():
    auto = render_routed_delivery(item({"logdata": "title: example\nseverity: Medium\nnew field: custom"}))
    assert auto.startswith("## MSOC告警提醒")
    assert "**new field**：custom" in auto
    manual = render_routed_delivery(item(manual_payload()))
    assert manual.startswith("## MSOC告警提醒")
    assert "**工单编号**：T-99" in manual
    assert '**告警等级**：<font color="warning">高危</font>' in manual
    assert "**告警状态**：Escalated" in manual
    assert "**升级事件**：手工升级事件" in manual
    assert "**处置建议**：检查来源\n确认权限" in manual
    link = "https://msocism.ey.com.cn/NimsoftServiceDesk/servicedesk/sso/msocism.ey.com.cn?redirectUrl=/#ticket/T-99"
    assert manual.endswith("**工单链接**：" + link)
    assert render_routed_delivery(item(dict(manual_payload(), ticket_url=""))).endswith("**工单链接**：" + link)


def test_invalid_alert_is_limited_to_100_characters():
    raw = '{"unexpected":"' + "中文" * 100 + '"}'
    message = invalid_payload_message(raw)
    assert message.split("**请求体**：\n", 1)[1] == raw[:100]
    short = '{"x":1}'
    assert invalid_payload_message(short).endswith(short)
    try:
        render_routed_delivery({"content": raw})
    except ValueError:
        pass
    else:
        raise AssertionError("invalid schema was rendered for the normal robot")


def test_vendor_priority_codes_apply_to_both_escalation_types():
    colors = {"0": ("comment", "信息级"), "1": ("warning", "严重"),
              "2": ("warning", "高危"), "3": ("warning", "中危"),
              "4": ("info", "低危")}
    for code, (color, label) in colors.items():
        expected = '**告警等级**：<font color="' + color + '">' + label + '</font>'
        auto = render_routed_delivery(item({"logdata": code + ";Escalated;T-99;Test;;body"}))
        manual = render_routed_delivery(item(dict(manual_payload(), priority=code)))
        assert expected in auto and expected in manual
    assert "**告警等级**：9" in render_routed_delivery(item({"logdata": "9;Active;T-99;Test;;body"}))


def test_vendor_auto_contiguous_fields_and_semicolons_in_description():
    body = render_routed_delivery(item({"logdata":
        "3;Escalated;300-212367;Discovery incident on multiple endpoints reported;;"
        "Suggestion: \nPlease contact user; confirm software.Analysis Result:"
        "title: [Network mapping for reconnaissance,Network mapping reconnaissance (DNS)]"
        "IncidentId: [2124923]alertid: [a123,b456]time: 2026-12-14T16:41:30.2966667Z"
        "device name: 172.30.105.47,src105011.swiretest.comfile name:cmd.exe,nslookup.exe"
        "hashsha1:abc123,def456Threatbook search hash: [abc123,def456] Threatbook result: [unknown,clean] "
        "account name: Madan process command line: cmd.exe /x/d/c nslookup -timeout=10 2>&1 "
        "remediation status: None correlated alert: [alert:SPAC_ML:Network mapping]"
    }))
    for expected in [
        "**工单编号**：300-212367",
        '**告警等级**：<font color="warning">中危</font>',
        "**告警状态**：Escalated",
        "**升级事件**：Discovery incident on multiple endpoints reported",
        "**告警标题**：[Network mapping for reconnaissance,Network mapping reconnaissance (DNS)]",
        "**事件编号**：[2124923]", "**告警 ID**：[a123,b456]",
        "**告警时间**：2026-12-14T16:41:30.2966667Z",
        "**涉及设备**：172.30.105.47,src105011.swiretest.com",
        "**文件名称**：cmd.exe,nslookup.exe", "**文件 SHA1**：abc123,def456",
        "**ThreatBook 查询哈希**：[abc123,def456]", "**ThreatBook 查询结果**：[unknown,clean]",
        "**涉及账户**：Madan", "**进程命令行**：cmd.exe /x/d/c nslookup -timeout=10 2＞&1",
        "**处置状态**：None", "**关联告警**：[alert:SPAC_ML:Network mapping]",
        "Please contact user; confirm software.",
    ]:
        assert expected in body, (expected, body)
    assert body.endswith("**工单链接**：https://msocism.ey.com.cn/NimsoftServiceDesk/servicedesk/sso/msocism.ey.com.cn?redirectUrl=/#ticket/300-212367")
    assert body.index("**处置建议**") > body.index("**告警分析**")


def test_vendor_plain_description_and_link_and_legacy_fallback():
    plain = render_routed_delivery(item({"logdata": "0;;T-9;Test;https://example.org/ticket;body;with;semicolons"}))
    assert plain.endswith("**工单链接**：https://msocism.ey.com.cn/NimsoftServiceDesk/servicedesk/sso/msocism.ey.com.cn?redirectUrl=/#ticket/T-9")
    assert "body;with;semicolons" in plain
    legacy = render_routed_delivery(item({"logdata": "title: example\nseverity: High\nnew field: a;b;c;d;e;f"}))
    assert "**标题**：example" in legacy and "**new field**：a;b;c;d;e;f" in legacy


def test_ticket_link_formula_at_bottom_for_both_types_and_legacy():
    expected = "https://msocism.ey.com.cn/NimsoftServiceDesk/servicedesk/sso/msocism.ey.com.cn?redirectUrl=/#ticket/300-213386"
    payloads = [
        dict(manual_payload(), ticket_identifier="300-213386", ticket_url=""),
        dict(manual_payload(), ticket_identifier="300-213386", ticket_url="https://example.org/old"),
        {"logdata": "3;Escalated;300-213386;Test;;Suggestion: check.Analysis Result:title: alert"},
        {"logdata": "ticket_identifier: 300-213386\ntitle: alert\nunknown field: raw"},
    ]
    for payload in payloads:
        result = render_routed_delivery(item(payload))
        assert result.endswith("**工单链接**：" + expected)
        assert result.count("**工单链接**：") == 1
    no_ticket = render_routed_delivery(item(dict(manual_payload(), ticket_identifier="", ticket_url="")))
    assert "工单链接" not in no_ticket
    fallback = render_routed_delivery(item(dict(manual_payload(), ticket_identifier="", ticket_url="https://example.org/old")))
    assert fallback.endswith("**工单链接**：https://example.org/old")


def test_vendor_closure_without_description():
    prefix = "4;Escalated;300-216638;On-Prem log interruption;;"
    for tail in ("", " \n ", "2026-12-30 11:02", "2026-12-30 11:02:05"):
        body = render_routed_delivery(item({"logdata": prefix + tail}))
        assert body.startswith("## MSOC-工单关闭\n")
        assert "告警正文" not in body and "MSOC告警提醒" not in body
        assert "**告警状态**：Escalated" in body
        assert "**升级事件**：On-Prem log interruption" in body
        assert body.endswith("/#ticket/300-216638")
        if tail.strip():
            assert "**时间**：" + tail in body
        else:
            assert "**时间**" not in body


def test_vendor_blank_url_with_actual_description_stays_an_alert():
    for tail in ("2026-12-30 11:02 interruption", "log interrupted;2026-12-30 11:02",
                 "2026-02-30 11:02"):
        body = render_routed_delivery(item({"logdata": "4;Escalated;T-1;Test;;" + tail}))
        assert body.startswith("## MSOC告警提醒")
        assert "**告警正文**" in body and tail in body
