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


def test_monitor_delivery_filter_and_export(monitor):
    import json
    from io import BytesIO
    from openpyxl import load_workbook

    code = "CVE-2026-12345"
    payload = json.dumps({"key":"first","body":"文"*40000}, ensure_ascii=False)
    with Session(monitor) as db:
        hidden = core.Vulnerability(key="hidden", title="Hidden", cve="CVE-2026-12346", wecom_sent=True)
        db.add_all([
            core.Vulnerability(key="first", title="=1+1", cve=code, source="A", severity="高危"),
            core.Vulnerability(key="sent", title="Success", cve=code.lower(), source="B", wecom_sent=True),
            core.Vulnerability(key="other", title="Other", cve="CVE-2026-12346", source="A"),
            core.Vulnerability(key="single", title="Single", source="A"),
            core.RawCollectionItem(run_id=8, payload=payload, original_severity="未知"),
            core.RawCollectionItem(run_id=9, payload='{"key":"other"}'),
            hidden,
        ])
        db.flush()
        db.add(Review(vulnerability_id=hidden.id, status="pending"))
        db.commit()
    args = dict(source="A", sort_by="first_seen")
    unsent = core.list_vulnerabilities(**args, grouped=True, wecom_sent=False, size=1)["data"]
    assert unsent["total"] == 2 and len(unsent["list"]) == 1
    sent = core.list_vulnerabilities(**args, grouped=True, wecom_sent=True)["data"]
    assert sent["total"] == 1 and sent["list"][0]["cve"] == code
    response = core.export_monitor(**args, wecom_sent=True, severity="高危", q=code)
    book = load_workbook(BytesIO(response.body))
    summary, detail, raw = book.worksheets
    assert summary.max_row == 2 and summary["F2"].value == "已推送"
    assert summary["C2"].data_type == "s"
    assert {row[3] for row in list(detail.values)[1:]} == {"A","B"}
    assert "".join(row[11] for row in list(raw.values)[1:] if row[3]) == payload
    assert raw["H5"].value == "无匹配采集快照"


def test_export_all_pages(monitor):
    from io import BytesIO
    from openpyxl import load_workbook

    with Session(monitor) as db:
        db.add_all(core.Vulnerability(key=str(i),title=str(i)) for i in range(505))
        db.commit()
    response = core.export_monitor(sort_by="first_seen", wecom_sent=False)
    book = load_workbook(BytesIO(response.body), read_only=True)
    assert [sum(1 for _ in sheet.rows) for sheet in book] == [506,506,506]
