"""Asset cache updates are manual, atomic and independent of live hunting."""
import os
import json
from io import BytesIO
from openpyxl import load_workbook
os.environ.setdefault("API_TOKEN", "test-only")
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app import core, mde_query as mde


@pytest.fixture
def database(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///" + str(tmp_path / "assets.db"))
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(mde, "engine", engine)
    yield engine
    engine.dispose()


def cached(page=1, size=50, keyword="", **filters):
    return mde.list_assets(page=page, page_size=size, keyword=keyword, **filters)["data"]


def result(rows):
    return {"schema": [{"name": field} for field in mde.ASSET_FIELDS], "rows": rows}


def test_configure_and_read_never_execute_kql(database, monkeypatch):
    def no_query(query):
        pytest.fail("Unexpected live MDE query")
    monkeypatch.setattr(mde, "_hunting_query", no_query)
    assert mde.get_asset_config()["data"]["query"] == ""
    assert cached()["updated_at"] is None
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo"))
    assert mde.get_asset_config()["data"]["query"] == "DeviceInfo"
    assert cached()["configured"] is True
    assert cached(keyword="SCCGD")["total"] == 0


def test_refresh_snapshot_search_pagination_and_reopen(database, monkeypatch):
    calls = []
    def run(query):
        calls.append(query)
        return result([
            {"DeviceId": "b", "DeviceName": "d002", "SensorHealthState": "Inactive"},
            {"DeviceId": "a", "DeviceName": "d001", "MachineGroup": "SCCGD", "SensorHealthState": "Active",
             "DeviceDynamicTags": "not displayed"},
            {"DeviceId": "a", "DeviceName": "d001", "MachineGroup": "SCCGD", "SensorHealthState": "Active"},
        ])
    monkeypatch.setattr(mde, "_hunting_query", run)
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo"))
    assert mde.refresh_assets()["data"]["total"] == 2
    first = cached(size=1)
    assert first["rows"][0]["DeviceId"] == "a"
    assert set(first["rows"][0]) == set(mde.ASSET_FIELDS) | {"AssetType"}
    assert cached(page=2, size=1)["rows"][0]["SensorHealthState"] == "Inactive"
    assert cached(keyword="sccgd")["filtered_total"] == 1
    assert cached()["updated_at"]
    mde.save_asset_config(mde.AssetQueryConfigIn(query="Different KQL"))
    assert cached()["total"] == 2
    assert calls == ["DeviceInfo"]


def test_failed_refresh_preserves_cache_and_valid_empty_replaces(database, monkeypatch):
    with pytest.raises(HTTPException) as exc:
        mde.refresh_assets()
    assert exc.value.status_code == 422
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo"))
    monkeypatch.setattr(mde, "_hunting_query", lambda _: result([{"DeviceId": "a"}]))
    mde.refresh_assets()
    before = cached()
    monkeypatch.setattr(mde, "_hunting_query", lambda _: {"schema": [], "rows": []})
    with pytest.raises(HTTPException):
        mde.refresh_assets()
    assert cached() == before
    monkeypatch.setattr(mde, "_hunting_query", lambda _: result([]))
    assert mde.refresh_assets()["data"]["total"] == 0
    assert cached()["rows"] == []


def test_concurrent_refresh_is_rejected(database):
    assert mde._asset_refresh_lock.acquire(blocking=False)
    try:
        with pytest.raises(HTTPException) as exc:
            mde.refresh_assets()
        assert exc.value.status_code == 409
    finally:
        mde._asset_refresh_lock.release()

def test_asset_rules_last_match_wins_and_reclassifies_cached_rows(database, monkeypatch):
    calls = []
    def run(query):
        calls.append(query)
        return result([
            {"DeviceId": "1", "DeviceName": "NB123.example.com"},
            {"DeviceId": "2", "DeviceName": "d001"},
            {"DeviceId": "3", "DeviceName": "unknown"},
        ])
    monkeypatch.setattr(mde, "_hunting_query", run)
    rules = [
        {"name": "PC", "pattern": "^[nd]"},
        {"name": "笔记本", "pattern": "^n"},
    ]
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=rules))
    mde.refresh_assets()
    types = {r["DeviceId"]: r["AssetType"] for r in cached()["rows"]}
    assert types == {"1": "笔记本", "2": "PC", "3": "未分类"}
    assert cached(keyword="笔记本")["filtered_total"] == 1
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=list(reversed(rules))))
    assert cached(keyword="PC")["filtered_total"] == 2
    assert calls == ["DeviceInfo"]
    assert mde.get_asset_config()["data"]["rules"] == [{**rule, "field": "DeviceName"} for rule in reversed(rules)]
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=[]))
    assert cached(keyword="未分类")["filtered_total"] == 3


def test_invalid_regex_preserves_saved_settings(database):
    rules = [{"name": "PC", "pattern": "^d"}]
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=rules))
    before = mde.get_asset_config()
    with pytest.raises(HTTPException) as exc:
        mde.save_asset_config(mde.AssetQueryConfigIn(query="new query", rules=[{"name": "invalid", "pattern": "["}]))
    assert exc.value.status_code == 422
    assert mde.get_asset_config() == before
    mde.save_asset_config(mde.AssetQueryConfigIn(query="new query"))
    assert mde.get_asset_config()["data"]["rules"] == [{**rule, "field": "DeviceName"} for rule in rules]

def test_classification_is_persisted_and_reads_never_match(database, monkeypatch):
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=[
        {"name": "笔记本", "pattern": "^n"}
    ]))
    monkeypatch.setattr(mde, "_hunting_query", lambda _: result([
        {"DeviceId": "a", "DeviceName": "n001"}
    ]))
    mde.refresh_assets()
    before = cached()["updated_at"]
    with Session(database) as db:
        assert json.loads(db.get(mde.MDEAssetCache, 1).rows_json)[0]["AssetType"] == "笔记本"
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=[
        {"name": "办公电脑", "pattern": "^n"}
    ]))
    with Session(database) as db:
        assert json.loads(db.get(mde.MDEAssetCache, 1).rows_json)[0]["AssetType"] == "办公电脑"
    def unexpected(*args):
        pytest.fail("A cached read must never compile or match regex")
    monkeypatch.setattr(mde, "_compile_asset_rules", unexpected)
    monkeypatch.setattr(mde, "_asset_type", unexpected)
    monkeypatch.setattr(mde, "_hunting_query", unexpected)
    assert cached(keyword="办公电脑")["filtered_total"] == 1
    assert cached(size=1)["rows"][0]["AssetType"] == "办公电脑"
    assert cached()["updated_at"] == before


def test_legacy_cache_is_classified_only_after_explicit_save(database, monkeypatch):
    with Session(database) as db:
        db.add(mde.MDEAssetCache(id=1, rows_json=json.dumps([
            {"DeviceId": "a", "DeviceName": "d001"}
        ]), updated_at="2026-12-22 12:00:00"))
        db.commit()
    def unexpected(*args):
        pytest.fail("Unexpected remote query or classification during read")
    monkeypatch.setattr(mde, "_hunting_query", unexpected)
    with monkeypatch.context() as patch:
        patch.setattr(mde, "_asset_type", unexpected)
        old = cached()
        assert old["classification_pending"] is True
        assert old["rows"][0]["AssetType"] == "未分类"
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=[
        {"name": "台式机", "pattern": "^d"}
    ]))
    assert cached()["classification_pending"] is False
    assert cached()["rows"][0]["AssetType"] == "台式机"
    assert cached()["updated_at"] == "2026-12-22 12:00:00"


def test_refresh_uses_rules_saved_while_mde_is_running(database, monkeypatch):
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=[
        {"name": "旧规则", "pattern": "^n"}
    ]))
    def run(query):
        mde.save_asset_config(mde.AssetQueryConfigIn(query=query, rules=[
            {"name": "新规则", "pattern": "^n"}
        ]))
        return result([{"DeviceId": "a", "DeviceName": "n001"}])
    monkeypatch.setattr(mde, "_hunting_query", run)
    mde.refresh_assets()
    assert cached()["rows"][0]["AssetType"] == "新规则"

def test_selected_columns_match_and_last_rule_wins(database, monkeypatch):
    rules = [
        {"name": "笔记本", "field": "DeviceName", "pattern": "^n"},
        {"name": "香港", "field": "MachineGroup", "pattern": "^SCCHK$"},
        {"name": "云资产", "field": "DeviceManualTags", "pattern": "^CN-Ali$"},
    ]
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=rules))
    calls = []
    def run(query):
        calls.append(query)
        return result([
            {"DeviceId": "1", "DeviceName": "n001", "MachineGroup": "scchk", "DeviceManualTags": '["CN-Ali","jumpserver"]'},
            {"DeviceId": "2", "DeviceName": "n002", "MachineGroup": "SCCHK"},
            {"DeviceId": "3", "DeviceName": "n003", "MachineGroup": "SCCGD"},
            {"DeviceId": "4", "DeviceName": "d004", "DeviceManualTags": ["CN-Ali"]},
            {"DeviceId": "5", "DeviceName": "CN-Ali"},
        ])
    monkeypatch.setattr(mde, "_hunting_query", run)
    mde.refresh_assets()
    assert {r["DeviceId"]:r["AssetType"] for r in cached()["rows"]} == {
        "1":"云资产", "2":"香港", "3":"笔记本", "4":"云资产", "5":"未分类"}
    assert mde.get_asset_config()["data"]["rules"] == rules
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=list(reversed(rules))))
    assert cached(keyword="笔记本")["filtered_total"] == 3
    assert calls == ["DeviceInfo"]


def test_legacy_rules_default_to_device_name_and_reject_invalid_field(database, monkeypatch):
    with Session(database) as db:
        db.add(mde.MDEAssetTypeRules(id=1, rules_json=json.dumps([{"name":"PC", "pattern":"^d"}])))
        db.commit()
    assert mde.get_asset_config()["data"]["rules"] == [{"name":"PC","pattern":"^d","field":"DeviceName"}]
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo"))
    monkeypatch.setattr(mde, "_hunting_query", lambda _: result([{"DeviceId":"a","DeviceName":"d001"}]))
    mde.refresh_assets()
    assert cached()["rows"][0]["AssetType"] == "PC"
    with pytest.raises(HTTPException) as exc:
        mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=[
            {"name":"bad", "pattern":".*", "field":"AssetType"}
        ]))
    assert exc.value.status_code == 422
    assert cached()["rows"][0]["AssetType"] == "PC"

def test_asset_filters_use_local_values_and_combine_before_pagination(database, monkeypatch):
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=[
        {"name":"PC","field":"DeviceName","pattern":"^d"},
        {"name":"服务器","field":"DeviceName","pattern":"^s"},
        {"name":"未命中规则","field":"DeviceName","pattern":"^never"},
    ]))
    monkeypatch.setattr(mde, "_hunting_query", lambda _: result([
        {"DeviceId":"1","DeviceName":"d001","MachineGroup":"SCCGD","LoginName":["Alice","Bob"],"SensorHealthState":"Active","LastSeen":"2026-12-22 10:00:00"},
        {"DeviceId":"2","DeviceName":"d002","MachineGroup":"SCCGD","LoginName":'["Bob"]',"SensorHealthState":"Inactive","LastSeen":"2026-12-22T13:00:00Z"},
        {"DeviceId":"3","DeviceName":"d003","MachineGroup":"SCCHK","LoginName":"Alice","SensorHealthState":"Active","LastSeen":"2026年12月22日 10:00:00"},
        {"DeviceId":"4","DeviceName":"s004","MachineGroup":"SCCGD","LoginName":"Bobby","SensorHealthState":"Active","LastSeen":None},
    ]))
    mde.refresh_assets()
    def unexpected(*args):
        pytest.fail("Filtering must not execute KQL or RE")
    monkeypatch.setattr(mde, "_hunting_query", unexpected)
    monkeypatch.setattr(mde, "_compile_asset_rules", unexpected)
    monkeypatch.setattr(mde, "_asset_type", unexpected)
    opts = mde.get_asset_filter_options()["data"]
    assert set(opts["asset_type"]) == {"PC","服务器","未命中规则"}
    assert set(opts["machine_group"]) == {"SCCGD","SCCHK"}
    assert "login_name" not in opts
    assert set(opts["sensor_health_state"]) == {"Active","Inactive"}
    assert cached(sensor_health_state="active")["filtered_total"] == 3
    assert cached(login_name="bob")["filtered_total"] == 2
    result_page = cached(size=1, asset_type="pc", machine_group="sccgd",
        login_name="bob", sensor_health_state="active",
        last_seen_start="2026-12-22 10:00:00", last_seen_end="2026-12-22 10:00:00")
    assert result_page["total"] == 4
    assert result_page["filtered_total"] == 1
    assert result_page["rows"][0]["DeviceId"] == "1"
    assert cached(last_seen_start="2026-12-22 10:00:00", last_seen_end="2026-12-22 13:00:00")["filtered_total"] == 3
    assert cached(asset_type="未命中规则")["filtered_total"] == 0
    with pytest.raises(HTTPException) as exc:
        cached(last_seen_start="2026-12-23 00:00:00", last_seen_end="2026-12-22 00:00:00")
    assert exc.value.status_code == 422

def test_export_all_filtered_rows_and_excel_text_safety(database, monkeypatch):
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=[
        {"name":"PC","field":"DeviceName","pattern":"^d"}
    ]))
    records = [
        {"DeviceId":str(i).zfill(5),"DeviceName":f"d{i:04d}","MachineGroup":"SCCGD",
         "LoginName":["Bob","Alice"],"SensorHealthState":"Active","LastSeen":"2026-12-22 10:00:00",
         "DeviceManualTags":["CN-Ali","jumpserver"],"AccountDisplayName":"=1+1",
         "Department":"含控制字符\x01"}
        for i in range(501)
    ]
    records += [{"DeviceId":"excluded","DeviceName":"d9999","MachineGroup":"SCCHK"}]
    monkeypatch.setattr(mde, "_hunting_query", lambda _: result(records))
    mde.refresh_assets()
    def unexpected(*args):
        pytest.fail("Export must not execute KQL or RE")
    monkeypatch.setattr(mde, "_hunting_query", unexpected)
    monkeypatch.setattr(mde, "_compile_asset_rules", unexpected)
    monkeypatch.setattr(mde, "_asset_type", unexpected)
    filters = dict(keyword="d", asset_type="PC", machine_group="SCCGD",
        login_name="Bob", sensor_health_state="Active",
        last_seen_start="2026-12-22 09:00:00", last_seen_end="2026-12-22 11:00:00")
    assert cached(size=20, **filters)["filtered_total"] == 501
    response = mde.export_assets(**filters)
    assert response.media_type == "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    assert ".xlsx" in response.headers["content-disposition"]
    book = load_workbook(BytesIO(response.body))
    sheet = book["资产梳理"]
    assert [cell.value for cell in sheet[1]] == [title for _, title, _ in mde.ASSET_EXPORT_COLUMNS]
    assert sheet.max_row == 502
    assert sheet.max_column == 16
    assert sheet.freeze_panes == "A2"
    assert sheet["C2"].value == "00000"
    assert sheet["E2"].value == "CN-Ali、jumpserver"
    assert sheet["I2"].value == "=1+1" and sheet["I2"].data_type == "s"
    assert sheet["J2"].value == "含控制字符"
    assert sheet["C502"].value == "00500"
    book.close()
    empty = load_workbook(BytesIO(mde.export_assets(machine_group="none").body))
    assert empty.active.max_row == 1
    empty.close()

def test_asset_type_and_group_multiselect_list_and_export(database, monkeypatch):
    mde.save_asset_config(mde.AssetQueryConfigIn(query="DeviceInfo", rules=[
        {"name":"PC","field":"DeviceName","pattern":"^d"},
        {"name":"服务器","field":"DeviceName","pattern":"^s"},
        {"name":"笔记本","field":"DeviceName","pattern":"^n"},
    ]))
    monkeypatch.setattr(mde, "_hunting_query", lambda _: result([
        {"DeviceId":"1","DeviceName":"d001","MachineGroup":"SCCGD","SensorHealthState":"Active"},
        {"DeviceId":"2","DeviceName":"s002","MachineGroup":"SCCHK","SensorHealthState":"Active"},
        {"DeviceId":"3","DeviceName":"d003","MachineGroup":"SCTW","SensorHealthState":"Active"},
        {"DeviceId":"4","DeviceName":"n004","MachineGroup":"SCCGD","SensorHealthState":"Active"},
        {"DeviceId":"5","DeviceName":"s005","MachineGroup":"SCCGD","SensorHealthState":"Inactive"},
    ]))
    mde.refresh_assets()
    def unexpected(*args):
        pytest.fail("Multi-select must not execute KQL or RE")
    monkeypatch.setattr(mde, "_hunting_query", unexpected)
    monkeypatch.setattr(mde, "_compile_asset_rules", unexpected)
    monkeypatch.setattr(mde, "_asset_type", unexpected)
    filters = dict(asset_type=["pc","服务器"], machine_group=["sccgd","SCCHK"], sensor_health_state="Active")
    assert {row["DeviceId"] for row in cached(**filters)["rows"]} == {"1","2"}
    assert cached(asset_type=[], machine_group=[])["filtered_total"] == 5
    assert cached(asset_type="PC", machine_group="SCCGD")["filtered_total"] == 1
    params = [
        ("asset_type","PC"), ("asset_type","服务器"),
        ("machine_group","SCCGD"), ("machine_group","SCCHK"),
        ("sensor_health_state","Active"),
    ]
    app = FastAPI()
    app.include_router(mde.router)
    app.dependency_overrides[core.auth] = lambda: None
    with TestClient(app) as client:
        assert client.get("/api/v1/mde/assets").json()["data"]["filtered_total"] == 5
        assert client.get("/api/v1/mde/assets", params={"asset_type":"PC"}).json()["data"]["filtered_total"] == 2
        response = client.get("/api/v1/mde/assets", params=params)
        assert response.status_code == 200, response.text
        assert response.json()["data"]["filtered_total"] == 2
        response = client.get("/api/v1/mde/assets/export", params=params)
        assert response.status_code == 200, response.text
        book = load_workbook(BytesIO(response.content))
        assert {row[2] for row in list(book.active.values)[1:]} == {"1","2"}
        book.close()
