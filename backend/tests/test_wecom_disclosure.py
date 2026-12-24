import pytest
from app import core, legacy_notify, push_config


@pytest.mark.parametrize("raw,display", [
    (None, "-"), ("", "-"), ("invalid", "-"), ("2026-12-24", "2026-12-24"),
    ("2026-12-23T17:02:03Z", "2026-12-24 01:02:03"),
    ("2026-12-24T01:02:03+08:00", "2026-12-24 01:02:03"),
    ("2026-12-23T17:02:03.111", "2026-12-24 01:02:03"),
    ("Wed, 23 Dec 2026 17:02:03 GMT", "2026-12-24 01:02:03"),
])
def test_wecom_disclosure(monkeypatch, raw, display):
    for template in ("{cve}", "{cve}\\n> **披露日期**：{disclosure}", "时间：{disclosure}"):
        monkeypatch.setattr(push_config, "current", lambda: {"message_template": template})
        body = legacy_notify.format_wecom({"cve": "CVE-2026-1234", "disclosure": raw})
        assert body.endswith("："+display)
        assert body.count("：") == 1


def test_article_template_unmodified(monkeypatch):
    monkeypatch.setattr(push_config, "current", lambda: {"article_template": "{title}"})
    assert legacy_notify.format_wecom({"content_type":"article","title":"News"}) == "News"
