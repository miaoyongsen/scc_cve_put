"""Monitoring groups use CVE delivery status and show every visible source."""
import os
from datetime import datetime, timedelta

os.environ.setdefault("API_TOKEN", "test-only")
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from app import core
from app.review import Review
from app.bulk_delayed_push import DelayedBulkPush
from app.manual_cve_push import ManualCVEQueue


@pytest.fixture
def monitor(monkeypatch):
    engine = create_engine("sqlite:///:memory:", poolclass=StaticPool)
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(core, "engine", engine)
    return engine


def test_group_status_and_all_visible_sources(monitor):
    code = "CVE-2026-12345"
    sent_at = datetime(2026, 12, 21, 3)
    with Session(monitor) as db:
        rows = [
            core.Vulnerability(key="first", title="First", cve=code, source="A", severity="高危", first_seen=sent_at),
            core.Vulnerability(key="second", title="Second", cve=code.lower(), source="B", severity="未知", first_seen=sent_at+timedelta(minutes=1), wecom_sent=True, wecom_sent_at=sent_at),
            core.Vulnerability(key="third", title="Third", cve=code, source="C", first_seen=sent_at+timedelta(minutes=2), wecom_sent_at=sent_at+timedelta(hours=1)),
            core.Vulnerability(key="review", title="Review", cve=code, source="D"),
            core.Vulnerability(key="legacy", title="Legacy article", cve=code, content_type="article", wecom_sent=True),
            core.Vulnerability(key="unsent", title="Unsent", cve="CVE-2026-12346"),
        ]
        db.add_all(rows)
        db.flush()
        first, second, third, review, legacy, unsent = [row.id for row in rows]
        db.add(Review(vulnerability_id=review,status="pending"))
        db.add(ManualCVEQueue(cve=code, item_json="{}",status="queued"))
        db.add(DelayedBulkPush(vulnerability_id=unsent,cve="CVE-2026-12346",status="queued",created_at=sent_at,due_at=sent_at+timedelta(hours=1)))
        db.commit()

    result = core.list_vulnerabilities(grouped=True,sort_by="first_seen")["data"]
    assert result["total"] == 2
    groups = {row["cve"].upper():row for row in result["list"]}
    group = groups[code]
    assert group["id"] == first
    assert group["group_count"] == 3
    assert group["group_sent_count"] == 1
    assert group["pending_push"] is True
    assert group["wecom_sent"] is True
    assert group["delivery_status"] == "已推送"
    assert group["wecom_sent_at"] == sent_at
    assert groups["CVE-2026-12346"]["delivery_status"] == "未推送"
    assert groups["CVE-2026-12346"]["pending_push"] is True

    # Search filters can choose a different representative, but can't hide siblings.
    filtered = core.list_vulnerabilities(grouped=True,source="C",sort_by="first_seen")["data"]
    assert filtered["total"] == 1
    assert filtered["list"][0]["id"] == third
    assert filtered["list"][0]["delivery_status"] == "已推送"
    assert filtered["list"][0]["group_count"] == 3
    for representative in (first, second, third):
        sources = core.related_vulnerabilities(representative)["data"]
        assert [row["id"] for row in sources] == [first, second, third]
        assert [row["wecom_sent"] for row in sources] == [False, True, False]
    ungrouped = core.list_vulnerabilities(sort_by="first_seen")["data"]["list"]
    assert {row["id"]:row["delivery_status"] for row in ungrouped} == {
        first:"未推送", second:"已推送", third:"未推送", unsent:"未推送",
    }
