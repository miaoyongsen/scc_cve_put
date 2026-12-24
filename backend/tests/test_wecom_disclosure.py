from datetime import datetime, timezone
import pytest
from app import core, legacy_notify, push_config


class FixedClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return cls(2026, 12, 24, 2, 0, tzinfo=timezone.utc).astimezone(tz)


@pytest.mark.parametrize("raw,display", [
    ("2026-12-24 02:00:00", "2026-12-24 10:00:00"),
    ("2026-12-24 02:00:01", "2026-12-24 02:00:01"),
    ("2026-12-24T09:30:00Z", "2026-12-24 09:30:00"),
    ("Thu, 24 Dec 2026 09:30:00 GMT", "2026-12-24 09:30:00"),
    (None, "-"), ("", "-"), ("invalid", "-"), ("2026-12-24", "2026-12-24"),
    ("2026-12-23T17:02:03Z", "2026-12-24 01:02:03"),
    ("2026-12-24T01:02:03+08:00", "2026-12-24 01:02:03"),
    ("2026-12-23T17:02:03.111", "2026-12-24 01:02:03"),
    ("Wed, 23 Dec 2026 17:02:03 GMT", "2026-12-24 01:02:03"),
])
def test_wecom_disclosure(monkeypatch, raw, display):
    monkeypatch.setattr(legacy_notify, "datetime", FixedClock)
    for template in ("> **披露时间（北京时间）**：{disclosure}", "{cve}", "{cve}\\n> **披露日期**：{disclosure}", "时间：{disclosure}"):
        monkeypatch.setattr(push_config, "current", lambda: {"message_template": template})
        body = legacy_notify.format_wecom({"cve": "CVE-2026-1234", "disclosure": raw})
        assert "北京时间" not in body
        assert body.endswith("："+display)
        assert body.count("：") == 1


def test_article_template_unmodified(monkeypatch):
    monkeypatch.setattr(push_config, "current", lambda: {"article_template": "{title}"})
    assert legacy_notify.format_wecom({"content_type":"article","title":"News"}) == "News"
