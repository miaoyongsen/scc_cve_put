from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app import scan_records as scans


@pytest.fixture
def client(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    monkeypatch.setattr(scans, "engine", engine)
    for model in (scans.ScanRecord, scans.ScanHistory):
        model.__table__.create(engine)
    scans.init_scan_index()
    app = FastAPI()
    app.include_router(scans.router)
    app.dependency_overrides[scans.auth] = lambda: None
    with TestClient(app, base_url="http://test/api/v1/scan-records/") as http:
        yield http
    engine.dispose()


def upload(client, rows, month="2026-12", scope="外网", history=False):
    data = "Scan Date,Finding Name,Affected Hosts,Port,CVE,Fix\n"
    data += "".join(month + "," + row + "\n" for row in rows)
    response = client.post("history/import" if history else "import",
                           files={"file": ("rows.csv", data.encode("utf-8-sig"))},
                           data={"scan_month": month, "scan_type": scope})
    assert response.status_code == 200, response.text
    return response.json()


def test_raw_cross_month_scope_and_multiple_codes(client):
    row = "Tomcat,APP.example.,443,CVE-2026-1000,keep"
    assert upload(client, [row, row])["duplicates"] == 1
    result = upload(client, ["Renamed,app.example,443,cve-2026-1000,replace",
                             "Tomcat,app.example,443,CVE-2026-1000 / CVE-2026-1001,new",
                             "Tomcat,app.example,80,CVE-2026-1000,port",
                             "Tomcat,192.0.2.1,443,CVE-2026-1000,ip"], "2027-01", "内网")
    assert (result["count"], result["duplicates"]) == (3, 1)
    items = client.get("").json()["items"]
    assert {r["Fix"] for r in items} == {"keep", "new", "port", "ip"}
    assert next(r for r in items if r["Fix"] == "new")["CVE"] == "CVE-2026-1001"


def test_history_name_fallback_and_cross_scope_preview(client):
    row = "Example  Finding,app.example,0,,keep"
    assert upload(client, [row], history=True)["count"] == 1
    repeat = "example finding,APP.example,,,replace"
    assert upload(client, [repeat], "2026-10", history=True)["skipped"] == 1
    result = upload(client, [repeat], "2026-10", "内网")
    assert len(result["dedup"]["groups"]["历史排除"]) == 1
    assert upload(client, ["other,app.example,,,new"], history=True)["count"] == 1
    with Session(scans.engine) as db:
        assert all(len(value) == 32 for value in db.scalars(select(scans.ScanHistory.fingerprint)))


def test_legacy_duplicates_survive_until_deleted(client):
    fields = {"Scan Date": "2026-01", "Finding Name": "Test", "Affected Hosts": "app.example",
              "CVE": "CVE-2026-1000", "Port": "443", "Fix": "keep"}
    with Session(scans.engine) as db, db.begin():
        for month in ("2026-01", "2026-02"):
            db.add(scans.ScanHistory(scope="内网", month=month, fields=fields,
                                     fingerprint=scans.legacy_history_fingerprint("内网", month, fields)))
    row = "Test,app.example,443,CVE-2026-1000,new"
    for size in (2, 1):
        assert upload(client, [row], history=True)["skipped"] == 1
        items = client.get("").json()["items"]
        assert len(items) == size and items[0]["Fix"] == "keep"
        assert client.delete("item/" + str(items[0]["ID"]), params={"revision": items[0]["revision"]}).is_success
    assert upload(client, [row], history=True)["count"] == 1


@pytest.mark.parametrize("history", [False, True])
def test_notice_defaults_to_beijing_import_date(client, monkeypatch, history):
    from datetime import datetime, timezone

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2027, 1, 1, 16, 30, tzinfo=timezone.utc).astimezone(tz)

    monkeypatch.setattr(scans, "datetime", Clock)
    upload(client, ["Test,one.example,443,,note"], history=history)
    data = ("Scan Date,Finding Name,Affected Hosts,Port,CVE,通知日\n"
            "2026-12,Test,two.example,443,,   \n"
            "2026-12,Test,three.example,443,,2026-12-01\n")
    response = client.post("history/import" if history else "import",
                           files={"file": ("scan.csv", data.encode("utf-8-sig"))},
                           data={"scan_month": "2026-12", "scan_type": "外网"})
    assert response.status_code == 200, response.text
    upload(client, ["Test,three.example,443,,note"], history=history)
    dates = {r["Affected Hosts"]: r["通知日"] for r in client.get("").json()["items"]}
    assert dates == {"one.example": "2027-01-02", "two.example": "2027-01-02",
                     "three.example": "2026-12-01"}
