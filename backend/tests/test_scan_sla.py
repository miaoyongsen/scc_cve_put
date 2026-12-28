from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app import scan_records as scans, vulnerability_management as vm
from app.scan_sla import ScanSLA, scan_limits


def database():
    return create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})


def test_migrate_rules_once():
    engine = database()
    vm.SLARule.__table__.create(engine)
    with Session(engine) as db, db.begin():
        db.add(vm.SLARule(severity="高危", duration_hours=48, enabled=False))
    ScanSLA.__table__.create(engine)
    with Session(engine) as db, db.begin():
        rows = db.scalars(select(ScanSLA)).all()
        assert {r.scan_type for r in rows} == {"内网", "外网"}
        assert all(r.duration_hours == 48 and not r.enabled for r in rows)
        db.delete(rows[0])
    ScanSLA.__table__.create(engine, checkfirst=True)
    with Session(engine) as db:
        assert len(db.scalars(select(ScanSLA)).all()) == 1
        assert db.scalar(select(vm.SLARule)).duration_hours == 48


def test_scope_and_record_deadlines(monkeypatch):
    engine = database()
    for module in (vm, scans):
        monkeypatch.setattr(module, "engine", engine)
    for model in (ScanSLA, scans.ScanRecord, scans.ScanHistory):
        model.__table__.create(engine)
    scans.init_scan_index()
    app = FastAPI()
    app.include_router(vm.router)
    app.include_router(scans.router)
    app.dependency_overrides[scans.auth] = lambda: None
    client = TestClient(app)
    url = "/api/v1/vulnerability-management/sla"
    records = "/api/v1/scan-records"
    with Session(engine) as db, db.begin():
        fields = {"Severity": "High", "通知日": "2026-12-31", "漏扫月份": "2026-12"}
        db.add(scans.ScanRecord(fields={**fields, "漏扫类型": "内网"}))
        db.add(scans.ScanHistory(fields={**fields, "Scan Date": "2026-12", "Severity": "高危"},
                                 scope="外网", month="2026-12", fingerprint="test"))

    def save(scope, hours, enabled=True):
        return client.put(url, json={"scan_type": scope, "severity": "高危",
                                     "duration_hours": hours, "enabled": enabled})

    def deadlines():
        return {r["漏扫类型"]: r["SLA截止时间"] for r in client.get(records).json()["items"]}

    assert save("其他", 1).status_code == 422
    assert save("内网", 48).is_success and save("外网", 12).is_success
    assert deadlines() == {"内网": "2027-01-02 00:00:00", "外网": "2026-12-31 12:00:00"}
    history = client.get(records + "/history", params={"scan_type": "外网"}).json()
    assert history["items"][0]["SLA时限"] == "12 小时"
    assert save("外网", 12, False).is_success
    assert deadlines() == {"内网": "2027-01-02 00:00:00", "外网": "—"}
    assert client.delete(url + "/高危", params={"scan_type": "内网"}).is_success
    assert deadlines() == {"内网": "—", "外网": "—"}
    rules = client.get(url, params={"scan_type": "外网"}).json()["data"]
    assert next(r for r in rules if r["severity"] == "高危")["duration_hours"] == 12


def test_notification_times():
    rules = {("内网", "严重"): 2}
    def deadline(notice):
        return scan_limits(rules, "内网", {"Severity": "CRITICAL", "通知日": notice})["SLA截止时间"]
    assert deadline("2026-12-28T15:30:00+00:00") == "2026-12-29 01:30:00"
    assert deadline("2026/12/1") == "2026-12-01 02:00:00"
    assert deadline("") == "缺少通知日"
    assert deadline("bad") == "请检查通知日"
