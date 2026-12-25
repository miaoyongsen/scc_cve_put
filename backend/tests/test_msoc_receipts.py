from types import SimpleNamespace

from fastapi.testclient import TestClient

from app import core, msoc_monitor


def test_receipt_endpoint(tmp_path, monkeypatch):
    monkeypatch.setenv("API_TOKEN", "test-only")
    monkeypatch.delenv("MSOC_LOG_DIR", raising=False)
    config = SimpleNamespace(db_path=str(tmp_path / "data" / "webhook.db"))
    monkeypatch.setattr(msoc_monitor, "_config", lambda: config)
    logs = tmp_path / "logs"
    logs.mkdir()
    url = "/api/v1/msoc/receipt-logs"
    client = TestClient(core.app)
    assert client.get(url).status_code == 401
    client.headers.update({"Authorization": "Bearer test-only"})
    assert client.get(url).status_code == 404
    assert client.get(url, params={"backup": 6}).status_code == 422
    assert client.get(url, params={"limit": 1001}).status_code == 422
    path = logs / "msoc.log"
    path.write_text("", encoding="utf-8")
    assert client.get(url).json()["data"]["lines"] == []
    lines = ["WARNING 接收失败 request_id=ABC"] + ["INFO 收到请求"] * 6000
    lines += ["ERROR 入库失败 ticket=300-123", "INFO 入库成功 id=2"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert client.get(url, params={"limit": 2}).json()["data"]["lines"] == lines[-2:][::-1]
    assert client.get(url, params={"failed": True}).json()["data"]["lines"] == [lines[-2], lines[0]]
    assert client.get(url, params={"q": "abc"}).json()["data"]["lines"] == [lines[0]]
    path.rename(logs / "msoc.log.1")
    path.symlink_to(logs / "msoc.log.1")
    assert client.get(url).status_code == 400
    assert len(client.get(url, params={"backup": 1}).json()["data"]["lines"]) == 100


def test_receipt_body_detail_is_authenticated_and_path_safe(tmp_path, monkeypatch):
    monkeypatch.setenv("API_TOKEN", "test-only")
    monkeypatch.delenv("MSOC_LOG_DIR", raising=False)
    config = SimpleNamespace(db_path=str(tmp_path / "data" / "webhook.db"))
    monkeypatch.setattr(msoc_monitor, "_config", lambda: config)
    payload_dir = tmp_path / "logs" / "msoc_payloads"
    payload_dir.mkdir(parents=True)
    request_id = "a" * 32
    raw = '{"logdata":"first\\nsecond","extra":"中文"}'
    (payload_dir / (request_id + ".body")).write_text(raw, encoding="utf-8")
    url = "/api/v1/msoc/receipt-logs/" + request_id + "/body"
    client = TestClient(core.app)
    assert client.get(url).status_code == 401
    client.headers.update({"Authorization": "Bearer test-only"})
    result = client.get(url)
    assert result.status_code == 200
    assert result.json()["data"]["body"] == raw
    assert client.get("/api/v1/msoc/receipt-logs/" + "x" * 32 + "/body").status_code == 422
    assert client.get("/api/v1/msoc/receipt-logs/" + "b" * 32 + "/body").status_code == 404
    (payload_dir / ("b" * 32 + ".body")).symlink_to(payload_dir / (request_id + ".body"))
    assert client.get("/api/v1/msoc/receipt-logs/" + "b" * 32 + "/body").status_code == 400
