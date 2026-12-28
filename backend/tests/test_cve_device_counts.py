from datetime import datetime, timedelta, timezone
import os
os.environ.setdefault("API_TOKEN", "test-only")

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app import core, cve_device_counts as counts, mde_query
from app.review import Review

NOW = datetime(2027, 1, 1, 0, 0, tzinfo=counts.BEIJING)
START = (NOW - timedelta(days=3)).astimezone(timezone.utc)


@pytest.fixture
def engine(monkeypatch):
    db = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    core.Base.metadata.create_all(db)
    monkeypatch.setattr(core, "engine", db)
    monkeypatch.setenv("API_TOKEN", "test-only")
    yield db
    db.dispose()


def add(db, number, seconds, severity="严重", hidden=False):
    row = core.Vulnerability(key=f"{number}-{seconds}", title="test", cve=f"CVE-2026-{number}",
                             first_seen=START + timedelta(seconds=seconds), severity=severity)
    db.add(row)
    db.flush()
    if hidden:
        db.add(Review(vulnerability_id=row.id, status="pending"))


def test_day_boundaries_order_visibility_and_cache(engine, monkeypatch):
    with Session(engine) as db, db.begin():
        add(db, 1000, 86399)
        add(db, 1001, 0)
        add(db, 1001, 5)
        add(db, 1002, 86400)
        add(db, 1003, 30, "高危")
        add(db, 1004, -1)
        add(db, 1004, 50)
        add(db, 1005, 60, hidden=True)
        add(db, 1006, 10)
    calls = []
    def hunting(query):
        assert "distinct DeviceId" in query and 'SensorHealthState =~ "Active"' in query
        assert "IdentityInfo" not in query and "TotalDevices" in query
        calls.append(query.split('"')[1])
        return {"rows": [{"TotalDevices": [0, 7, 42][len(calls)-1]}]}
    monkeypatch.setattr(mde_query, "_hunting_query", hunting)
    counts.enqueue_day(NOW)
    for _ in range(3):
        assert counts.process_one()
    counts.enqueue_day(NOW + timedelta(hours=15))
    assert not counts.process_one()
    for grouped in (True, False):
        data = core.list_vulnerabilities(grouped=grouped, sort_by="first_seen")["data"]["list"]
        values = {r["cve"]: r.get("affected_devices") for r in data}
        assert values["CVE-2026-1001"] == 0 and values["CVE-2026-1000"] == 42
        assert values["CVE-2026-1006"] == 7
        assert values["CVE-2026-1002"] is values["CVE-2026-1003"] is values["CVE-2026-1004"] is None
        assert "CVE-2026-1005" not in values
        parent = next(r for r in data if r["cve"] == "CVE-2026-1001")
        assert all(r["affected_devices"] == 0 for r in core.related_vulnerabilities(parent["id"])["data"])
    assert calls == ["CVE-2026-1001", "CVE-2026-1006", "CVE-2026-1000"]


def test_failure_retry_and_auth(engine, monkeypatch):
    with Session(engine) as db, db.begin():
        add(db, 1111, 3600)
        add(db, 2222, 3601)
    monkeypatch.setattr(mde_query, "_hunting_query", lambda q: {"rows":[]})
    counts.enqueue_day(NOW)
    assert counts.process_one()
    client = TestClient(core.app)
    path = "/api/v1/mde/device-counts/CVE-2026-1111/retry"
    assert client.post(path).status_code == 401
    client.headers["Authorization"] = "Bearer test-only"
    items = client.get("/api/v1/vulnerabilities?grouped=true&sort_by=first_seen").json()["data"]["list"]
    failed = next(r for r in items if r["cve"].endswith("1111"))
    assert failed["device_count_status"] == "failed" and failed["affected_devices"] is None
    assert client.post(path).status_code == 200
    assert client.post(path).status_code == 409
    monkeypatch.setattr(mde_query, "_hunting_query", lambda q: {"rows":[{"TotalDevices": 5}]})
    assert counts.process_one()
    with Session(engine) as db:
        assert db.get(counts.DeviceCount, "CVE-2026-1111").total == 5
    assert client.post(path).status_code == 409


def test_count_validates_input_and_does_not_request_details(monkeypatch):
    calls = []
    def hunting(q):
        calls.append(q)
        return {"rows":[{"TotalDevices":"8"}]} if len(calls) == 1 else {"rows":[]}
    monkeypatch.setattr(mde_query, "_hunting_query", hunting)
    with pytest.raises(HTTPException):
        mde_query.count_active_devices("invalid")
    assert not calls
    assert mde_query.cve_lookup(mde_query.CVELookupInput(cve="CVE-2026-1234"))["data"]["total"] == 8
    assert len(calls) == 2


def test_restart_recovers_only_expired_claims(engine, monkeypatch):
    with Session(engine) as db, db.begin():
        add(db, 1010, 1)
        add(db, 2020, 2)
    counts.enqueue_day(NOW)
    with Session(engine) as db, db.begin():
        row = db.get(counts.DeviceCount, "CVE-2026-1010")
        row.status = "running"
        row.updated_at = datetime.now(timezone.utc)
    calls = []
    monkeypatch.setattr(mde_query, "count_active_devices", lambda c: calls.append(c) or 0)
    assert not counts.process_one()
    with Session(engine) as db, db.begin():
        row = db.get(counts.DeviceCount, "CVE-2026-1010")
        row.updated_at = datetime.now(timezone.utc) - timedelta(minutes=11)
    assert counts.process_one()
    assert calls == ["CVE-2026-1010"]
    with Session(engine) as db, db.begin():
        db.scalar(select(core.Vulnerability).where(core.Vulnerability.cve == "CVE-2026-2020")).severity = "高危"
    assert counts.process_one()
    assert calls == ["CVE-2026-1010"]


def test_morning_schedule_and_query_spacing(monkeypatch):
    import threading

    class Clock(datetime):
        current = NOW.replace(hour=8, minute=29, second=59)

        @classmethod
        def now(cls, tz=None):
            return cls.current.astimezone(tz)

    stop = threading.Event()
    scheduled, queries, waits = [], [], []

    def advance(seconds):
        waits.append(seconds)
        Clock.current += timedelta(seconds=seconds)
        if len(waits) >= 3:
            stop.set()

    def process():
        if not scheduled:
            return False
        queries.append(Clock.current)
        Clock.current += timedelta(seconds=2)
        return True

    monkeypatch.setattr(counts, "datetime", Clock)
    monkeypatch.setattr(counts, "enqueue_day", scheduled.append)
    monkeypatch.setattr(counts, "process_one", process)
    monkeypatch.setattr(counts.wake_counts, "wait", advance)
    monkeypatch.setattr(stop, "wait", advance)
    counts.device_count_loop(stop)
    due = NOW.replace(hour=8, minute=30)
    assert scheduled == [due]
    assert waits == [1, 5, 5]
    assert queries == [due, due + timedelta(seconds=7)]
