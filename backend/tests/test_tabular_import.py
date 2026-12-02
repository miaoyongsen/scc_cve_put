"""Flexible audit spreadsheet ingestion; no SCC template required."""
from io import BytesIO
import asyncio
import pytest
from fastapi import HTTPException
from openpyxl import Workbook
from starlette.datastructures import UploadFile
from app import tabular_import as sheet
from app import vulnerability_management as vm
from app import audit_assets as assets

def workbook_bytes(headers,rows):
    wb=Workbook()
    ws=wb.active
    ws.append(headers)
    for row in rows:ws.append(row)
    output=BytesIO()
    wb.save(output)
    return output.getvalue()

def test_csv_vulnerability_arbitrary_column_order_and_aliases():
    raw=("备注,资产编号,漏洞名称,危害等级,项目,状态\n"
         "人工复测,DA695,SQL注入,High,Swire,Open\n").encode("utf-8-sig")
    rows,errors=vm.parse_import(raw,"audit.csv")
    assert not errors
    assert rows[0]["title"]=="SQL注入"
    assert rows[0]["severity"]=="高危"
    assert rows[0]["workflow_state"]=="待分配"
    assert rows[0]["da_no"]=="DA695"

def test_tsv_asset_chinese_headers():
    raw=("所属项目\t资产名称\t资产编号\t业务负责人\n"
         "Swire\t业务KPI提效助手\tDA695\t测试人员\n").encode("utf-8")
    rows,errors=assets.parse_rows(sheet.read_sheet_rows(raw,"assets.tsv"))
    assert not errors
    assert rows[0]["asset_name"]=="业务KPI提效助手"
    assert rows[0]["business_owner"]=="测试人员"

def test_xls_html_table_legacy_export():
    raw=b"<html><body><table><tr><th>Project</th><th>AssetName</th><th>DA No</th></tr><tr><td>Swire</td><td>Asset A</td><td>DA695</td></tr></table></body></html>"
    rows,errors=assets.parse_rows(sheet.read_sheet_rows(raw,"legacy.xls"))
    assert not errors and rows[0]["da_no"]=="DA695"

def test_xlsx_data_mislabeled_xls_is_parsed():
    raw=workbook_bytes(["Finding Name","Severity"],[["Missing Headers","Low"]])
    records,errors=vm.parse_import(raw,"misnamed.xls")
    assert not errors and records[0]["severity"]=="低危"

def test_xlsm_read_without_executing_macro():
    raw=workbook_bytes(["漏洞标题","等级"],[["Test","高危"]])
    parsed,errors=vm.parse_import(raw,"sheet.xlsm")
    assert not errors and parsed[0]["title"]=="Test"

def test_asset_header_needs_asset_name():
    with pytest.raises(HTTPException) as exc:
        assets.parse_rows([["Project","DA No"],["X","DA22"]])
    assert exc.value.status_code==422

def test_bad_file_fails_without_database_write():
    with pytest.raises(HTTPException) as exc:
        sheet.read_sheet_rows(b"not a workbook","assets.xlsx")
    assert exc.value.status_code==422
