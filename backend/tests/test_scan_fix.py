from datetime import datetime, timedelta, timezone
from io import BytesIO

from fastapi import FastAPI
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from app import scan_records as scans


def test_fix_dates_and_history(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    monkeypatch.setattr(scans, "engine", engine)
    for model in (scans.ScanRecord, scans.ScanHistory):
        model.__table__.create(engine)
    scans.init_scan_index()
    app = FastAPI()
    app.include_router(scans.router)
    app.dependency_overrides[scans.auth] = lambda: None
    client = TestClient(app)
    url = "/api/v1/scan-records"
    data = ("Scan Date,Finding Name,Affected Hosts,Port,CVE,通知日,Fix,Fix Date\n"
            "2026-12,Tomcat,test.example,443,CVE-2026-1234,2026-12-05,old,2026-12-08\n")
    for history in (False, True):
        content = data if history else data.replace("2026-12-08", "")
        response = client.post(url + ("/history" if history else "") + "/import",
                               files={"file": ("scan.csv", content.encode("utf-8-sig"))},
                               data={"scan_type": "外网", "scan_month": "2026-12"})
        assert response.status_code == 200, response.text
        row = next(r for r in client.get(url).json()["items"] if r["archived"] == history)
        assert row["通知日"] == "2026-12-05" and row["Fix"] == "old"
        assert not row["fix_history"]
        path = url + "/item/" + str(row["ID"]) + "/fix"
        revision = row["revision"]
        for value in ["a", "b", "c", "c", ""]:
            response = client.patch(path, json={"revision": revision, "content": value})
            assert response.status_code == 200, response.text
            result = response.json()
            revision = result["revision"]
            assert result["Fix Date"] == ("2026-12-08" if history else result["fix_history"][0]["time"])
            stamp = datetime.fromisoformat(result["fix_history"][0]["time"])
            assert abs((datetime.now(timezone(timedelta(hours=8))).replace(tzinfo=None) - stamp).total_seconds()) < 60
        assert [item["content"] for item in result["fix_history"]] == ["", "c", "b"]
        assert client.patch(path, json={"revision": row["revision"], "content": "stale"}).status_code == 409
        saved = next(r for r in client.get(url).json()["items"] if r["ID"] == row["ID"])
        assert saved["fix_history"] == result["fix_history"]
        assert saved["Fix"] == "" and saved["Fix Date"] == result["Fix Date"]
    book = load_workbook(BytesIO(client.get(url + "/export").content))
    header, values = list(book.active.values)
    assert header[-3:] == ("通知日", "Fix", "Fix Date")
    assert values[-3] == "2026-12-05" and values[-1]
