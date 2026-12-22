"""Asset cache updates are manual, atomic and independent of live hunting."""
import os
os.environ.setdefault("API_TOKEN", "test-only")
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from app import core, mde_query as mde


@pytest.fixture
def database(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///" + str(tmp_path / "assets.db"))
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(mde, "engine", engine)
    yield engine
    engine.dispose()


def cached(page=1, size=50, keyword=""):
    return mde.list_assets(page=page, page_size=size, keyword=keyword)["data"]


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
    assert set(first["rows"][0]) == set(mde.ASSET_FIELDS)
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
