import io
import json
import urllib.request
from urllib.error import HTTPError

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app import core, ai_config as ai, legacy_notify, review_ai


@pytest.fixture(autouse=True)
def audit_db(tmp_path, monkeypatch):
    engine = create_engine("sqlite:///" + str(tmp_path / "audit.db"))
    core.Base.metadata.create_all(engine)
    for module in (core, ai, review_ai):
        monkeypatch.setattr(module, "engine", engine)
    with Session(engine) as db:
        db.add(ai.AISettings(id=1, enabled=True, api_key="test-secret"))
        db.commit()
    monkeypatch.setattr(legacy_notify, "format_wecom", lambda item: "original")
    yield
    engine.dispose()


def response(content):
    return io.BytesIO(json.dumps({"choices": [{"message": {"content": content}}]}).encode())


@pytest.mark.parametrize("failure,reason", [
    (TimeoutError("test-secret"), "超时"),
    (HTTPError("url", 429, "test-secret", {}, None), "HTTP 429"),
    (b"invalid", "JSON"),
    (b"{}", "缺少"),
    (None, "空内容"),
    ("   ", "空内容"),
])
def test_wecom_failure_retry_and_cache(monkeypatch, failure, reason):
    item = {"cve": "CVE-2026-12345", "from": "feed"}

    def request(*args, **kwargs):
        assert ai.analysis_results()["data"][0]["status"] == "running"
        if isinstance(failure, Exception):
            raise failure
        return io.BytesIO(failure) if isinstance(failure, bytes) else response(failure)

    monkeypatch.setattr(urllib.request, "urlopen", request)
    assert legacy_notify.format_wecom_with_ai(item) == "original"
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: response("analysis"))
    for _ in range(2):
        assert "analysis" in legacy_notify.format_wecom_with_ai(item)
    ai.record_ai_call("other", cve="CVE-2026-11111")
    rows = ai.analysis_results(limit=2, cve="cve-2026-12345")["data"]
    assert [r["status"] for r in rows] == ["success", "failed"]
    assert reason in rows[1]["error"]
    assert "test-secret" not in str(rows)
    assert rows[0]["created_at"].utcoffset().total_seconds() == 0


def test_empty_connection_test(monkeypatch):
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **kw: response(""))
    with pytest.raises(ai.HTTPException):
        ai.test_connection()
    row, = ai.analysis_results()["data"]
    assert row["status"] == "failed" and "空内容" in row["error"]


def test_partial_batch_logged_even_for_deleted_reviews(monkeypatch):
    records = [{"id": i, "cve_id": f"CVE-2026-1234{i}", "title": "test"} for i in (1, 2)]
    code = records[0]["cve_id"]
    monkeypatch.setattr(review_ai, "_official_nvd_grade", lambda c: None)
    monkeypatch.setattr(review_ai.time, "sleep", lambda t: None)
    monkeypatch.setattr(review_ai, "_chat", lambda *a: {code: {"cve_id": code, "severity": "无法判断"}})
    review_ai._work("batch", records, {}, "deepseek-chat", "test")
    rows = ai.analysis_results()["data"]
    assert len(rows) == 2
    by_code = {r["cve"]: r for r in rows}
    assert by_code[code]["status"] == "unknown"
    assert by_code[records[1]["cve_id"]]["status"] == "failed"
    assert "未返回" in by_code[records[1]["cve_id"]]["error"]
