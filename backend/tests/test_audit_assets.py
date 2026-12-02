"""Independent audit assets and spreadsheet import coverage."""
import os
os.environ.setdefault("API_TOKEN","test-only")
from io import BytesIO
import asyncio
import pytest
from sqlalchemy import create_engine,select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from starlette.datastructures import UploadFile
from openpyxl import Workbook
from app import core,audit_assets as assets

@pytest.fixture
def database(monkeypatch):
    engine=create_engine("sqlite:///:memory:",connect_args={"check_same_thread":False},poolclass=StaticPool)
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(assets,"engine",engine)
    return engine

def test_asset_crud_and_overview_without_cve(database):
    created=assets.create_asset(assets.AssetInput(project="Swire Coca-Cola Limited",
        asset_name="园区管理平台",da_no="DA348",test_status="Received"))["data"]
    assert created["asset_name"]=="园区管理平台"
    assert assets.overview()["data"]["total"]==1
    assert assets.overview()["data"]["statuses"]["Received"]==1
    assert assets.list_assets(q="DA348")["data"]["total"]==1
    assets.update_asset(created["id"],assets.AssetInput(asset_name="园区管理平台",
        project="Swire Coca-Cola Limited",test_status="End"))
    assert assets.overview()["data"]["statuses"]["End"]==1
    assets.delete_asset(created["id"])
    assert assets.list_assets()["data"]["total"]==0
    with Session(database) as db:
        assert db.scalars(select(core.Vulnerability)).all()==[]

def test_import_asset_spreadsheet_and_validate_atomically(database):
    wb=Workbook()
    ws=wb.active
    ws.append(assets.HEADERS)
    ws.append(["Swire Coca-Cola","平台A","CN","P2025017-4","","/","Internal",
               "Web","Medium","","","Received","",""])
    buf=BytesIO();wb.save(buf)
    upload=UploadFile(file=BytesIO(buf.getvalue()),filename="assets.xlsx")
    result=asyncio.run(assets.import_assets(upload))
    assert result["data"]["imported"]==1
    assert assets.list_assets()["data"]["total"]==1
    wb2=Workbook();w2=wb2.active;w2.append(assets.HEADERS)
    w2.append(["example","","CN"]+[""]*11)
    buf2=BytesIO();wb2.save(buf2)
    result2=asyncio.run(assets.import_assets(
        UploadFile(file=BytesIO(buf2.getvalue()),filename="assets.xlsx")))
    assert result2["code"]==1
    assert assets.list_assets()["data"]["total"]==1

def test_existing_legacy_style_header_is_accepted():
    lines=[
        ["Assets Details"],
        ["Project","AssetName","Entity","DA No","Testing Type","Application URL","Network",
         "Application Type","Complexity","Start Date","End Date","Test Status","IT Owner","Business Owner"],
        ["Swire Coca-Cola","员工端","CN","P2025017-1","-","/","Internal","Web","Medium",
         "-","-","Received","-","-"]
    ]
    records,errors=assets.parse_rows(lines)
    assert len(records)==1 and not errors
    assert records[0]["da_no"]=="P2025017-1"
