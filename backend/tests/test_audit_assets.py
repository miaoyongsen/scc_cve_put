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

def test_bulk_delete_assets_only_removes_selected_assets(database):
    first=assets.create_asset(assets.AssetInput(asset_name="资产一"))["data"]
    second=assets.create_asset(assets.AssetInput(asset_name="资产二"))["data"]
    result=assets.bulk_delete_assets(assets.BulkAssetDeleteInput(ids=[first["id"],first["id"],second["id"]]))
    assert result["data"]["deleted"]==2
    assert result["data"]["selected"]==2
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

def test_asset_import_and_export_keep_excel_row_order(database):
    wb=Workbook()
    ws=wb.active
    ws.append(assets.HEADERS)
    ws.append(["Project","Asset first","CN","A-1","Pentest","/first","Internal","Web","Low","","","Received","IT1","BO1"])
    ws.append(["Project","Asset second","CN","A-2","Pentest","/second","External","Web","High","","","Start","IT2","BO2"])
    buf=BytesIO();wb.save(buf)
    result=asyncio.run(assets.import_assets(
        UploadFile(file=BytesIO(buf.getvalue()),filename="assets.xlsx")))
    assert result["data"]["imported"]==2
    listed=assets.list_assets(size=20)["data"]["list"]
    assert [r["asset_name"] for r in listed]==["Asset first","Asset second"]
    export=assets.export_assets()
    payload=export.body_iterator
    async def read_body():
        chunks=[]
        async for chunk in payload: chunks.append(chunk)
        return b"".join(chunks)
    exported=asyncio.run(read_body())
    from openpyxl import load_workbook
    book=load_workbook(BytesIO(exported),data_only=True)
    names=[book["Assets"].cell(row,2).value for row in (2,3)]
    assert names==["Asset first","Asset second"]

def test_exact_asset_detail_headers_and_time_aliases():
    expected=["Project","Asset Name","Entity","Asset Number","Test Type","Application URL",
              "Network","Application Type","Complexity","Start Time","End Time","Test Status",
              "IT Owner","Business Owner"]
    assert assets.HEADERS==expected
    rows=[expected,["Project","Asset","CN","DA1","Pentest","/","Internal","Web","Medium",
                    "2026-12-01","2026-12-02","Received","IT","Business"]]
    records,errors=assets.parse_rows(rows)
    assert not errors and len(records)==1
    assert records[0]["start_date"]=="2026-12-01"
    assert records[0]["end_date"]=="2026-12-02"
