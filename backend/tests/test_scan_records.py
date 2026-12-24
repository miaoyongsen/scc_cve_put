from io import BytesIO

from fastapi.testclient import TestClient
from openpyxl import Workbook, load_workbook
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

from app import core, scan_records as scans


def test_scan_import_and_export(monkeypatch):
    db = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    scans.ScanRecord.__table__.create(db)
    monkeypatch.setattr(scans, "engine", db)
    monkeypatch.setenv("API_TOKEN", "scan-test")
    client = TestClient(core.app)
    url = "/api/v1/scan-records"
    assert client.get(url).status_code == 401
    client.headers["Authorization"] = "Bearer scan-test"
    book = Workbook()
    book.active.append(scans.HEADERS)
    fields = [str(i) for i in range(16)]
    fields[13] = "日志\n" + "x" * 16000
    fields[0] = "999"
    book.active.append(fields)
    book.active.append(["1000"])  # A source number alone is not a finding.
    second = book.create_sheet("报告")
    second.append(["Affected Hosts", "Finding Name", "Historical Appearances"])
    second.append(["server", "=literal", 3])
    second["B2"].data_type = "s"
    book.create_sheet("空白")
    buffer = BytesIO()
    book.save(buffer)

    def upload(name, month="2026-01", scope="内网"):
        return client.post(url + "/import", files={"file": ("test.xlsx", buffer.getvalue())},
                           data={"sheet_name": name, "scan_month": month, "scan_type": scope})

    for month, scope in [("", "内网"), ("2026-13", "外网"), ("2026-01", ""), ("2026-01", "其他")]:
        assert upload("", month, scope).status_code == 422
    assert upload("").json() == {"sheet": "Sheet", "count": 1}
    for name in ["sheet", "不存在", "空白"]:
        assert upload(name).status_code == 422
    assert client.get(url).json()["total"] == 1
    assert upload("报告", "2025-12", "外网").json()["count"] == 1
    page = client.get(url, params={"page_size": 1}).json()
    assert page["headers"][:3] == ["漏扫月份", "漏扫类型", "#"]
    assert page["items"][0]["漏扫月份"] == "2025-12"
    assert page["items"][0]["漏扫类型"] == "外网"
    assert page["total"] == 2
    assert page["items"][0]["#"] == 2
    assert client.get(url, params={"page_size": 1, "page": 2}).json()["items"][0]["#"] == 1
    assert page["items"][0]["Historical Appearance"] == "3"
    sheet = load_workbook(BytesIO(client.get(url + "/export").content)).active
    assert list(sheet.values)[:2] == [scans.DISPLAY_HEADERS, ("2026-01", "内网", 1) + tuple(fields[1:])]
    assert list(sheet.values)[2][:3] == ("2025-12", "外网", 2)
    assert sheet["H3"].data_type == "s" and sheet["H3"].value == "=literal"
