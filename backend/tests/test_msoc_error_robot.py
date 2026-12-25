"""MSOC error robot regression tests; never contact real webhooks."""
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from app import msoc_monitor as msoc

NORMAL = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=normal-secret"
ERROR = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=error-secret"


def setup_robot(monkeypatch, enabled=True):
    config = SimpleNamespace(wecom_webhook=NORMAL, error_webhook=ERROR,
                             error_enabled=enabled)
    calls = []
    monkeypatch.setattr(msoc, "_config", lambda: config)
    monkeypatch.setattr(msoc, "_send_markdown", lambda hook, body: calls.append((hook, body)))
    return config, calls


def test_error_robot_uses_independent_webhook_and_reports_every_failure(monkeypatch):
    _, calls = setup_robot(monkeypatch)
    msoc._notify_error("failed: " + NORMAL)
    msoc._notify_error("another issue")
    msoc._notify_error("failed: " + NORMAL)
    assert len(calls) == 3
    assert calls[0][1].split('**异常**：')[1] == calls[2][1].split('**异常**：')[1]
    assert all(hook == ERROR for hook, _ in calls)
    assert "normal-secret" not in calls[0][1]
    assert "已隐藏" in calls[0][1]


def test_disabled_robot_and_failed_notification_do_not_block_future_alerts(monkeypatch):
    config, calls = setup_robot(monkeypatch, enabled=False)
    msoc._notify_error("failure")
    assert not calls
    config.error_enabled = True

    def fail(hook, body):
        raise RuntimeError("error robot unavailable")

    monkeypatch.setattr(msoc, "_send_markdown", fail)
    msoc._notify_error("failure")
    assert not calls
    monkeypatch.setattr(msoc, "_send_markdown", lambda hook, body: calls.append((hook, body)))
    msoc._notify_error("failure")
    assert len(calls) == 1 and calls[0][0] == ERROR


def test_normal_test_failure_notifies_error_robot(monkeypatch):
    _, calls = setup_robot(monkeypatch)
    def send(hook, body):
        if hook == NORMAL:
            raise RuntimeError("normal unavailable")
        calls.append((hook, body))
    monkeypatch.setattr(msoc, "_send_markdown", send)
    with pytest.raises(HTTPException) as error:
        msoc.test_normal_push()
    assert error.value.status_code == 502
    assert len(calls) == 1 and calls[0][0] == ERROR
    assert "正常推送测试失败" in calls[0][1]


def test_manual_poll_failure_notifies_even_if_status_cannot_be_saved(monkeypatch):
    _, calls = setup_robot(monkeypatch)
    def fail(*args, **kwargs):
        raise RuntimeError("poll failed")
    monkeypatch.setattr(msoc, "poll_once", fail)
    monkeypatch.setattr(msoc, "_save_status", fail)
    monkeypatch.setattr(msoc, "_state", {})
    with pytest.raises(HTTPException) as error:
        msoc.manual_poll()
    assert error.value.status_code == 502
    assert len(calls) == 1 and calls[0][0] == ERROR


def test_manual_push_missing_webhook_notifies_error_robot(monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool

    config, calls = setup_robot(monkeypatch)
    config.wecom_webhook = ""
    config.db_path = "source.db"
    local = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                          poolclass=StaticPool)
    msoc.Base.metadata.create_all(local)
    monkeypatch.setattr(msoc, "engine", local)
    monkeypatch.setattr(msoc, "_canonical_db_path", lambda path: path)
    with Session(local) as db:
        db.add(msoc.MSOCDelivery(source_db="source.db", source_month="202612",
                               source_id=1, content='{"logdata":"title: example"}',
                               received_at="", sent=False, attempt_count=0))
        db.commit()
    with pytest.raises(HTTPException) as error:
        msoc.manually_push_log("202612", 1)
    assert error.value.status_code == 422
    assert len(calls) == 1 and calls[0][0] == ERROR
    assert "手动推送失败" in calls[0][1]
    local.dispose()


def test_manual_log_send_failure_preserves_unsent_state_and_alerts(monkeypatch):
    from sqlalchemy import create_engine, select
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool

    config, calls = setup_robot(monkeypatch)
    config.db_path = "source.db"
    local = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                          poolclass=StaticPool)
    msoc.Base.metadata.create_all(local)
    monkeypatch.setattr(msoc, "engine", local)
    monkeypatch.setattr(msoc, "_canonical_db_path", lambda path: path)
    with Session(local) as db:
        db.add(msoc.MSOCDelivery(source_db="source.db", source_month="202612",
                               source_id=1, content='{"logdata":"title: example"}',
                               received_at="", sent=False, attempt_count=0))
        db.commit()

    def send(hook, body):
        if hook == NORMAL:
            raise RuntimeError("normal robot failed")
        calls.append((hook, body))
    monkeypatch.setattr(msoc, "_send_markdown", send)
    with pytest.raises(HTTPException) as error:
        msoc.manually_push_log("202612", 1)
    assert error.value.status_code == 502
    assert len(calls) == 1 and calls[0][0] == ERROR
    with Session(local) as db:
        assert not db.get(msoc.MSOCDelivery, 1).sent
        assert db.scalar(select(msoc.MSOCManualPush)).status == "失败"
    local.dispose()


def test_mixed_schemas_route_to_separate_robots_and_keep_original_content(monkeypatch):
    import json
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool

    config, calls = setup_robot(monkeypatch)
    config.db_path = "source.db"
    local = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False},
                          poolclass=StaticPool)
    msoc.Base.metadata.create_all(local)
    monkeypatch.setattr(msoc, "engine", local)
    monkeypatch.setattr(msoc, "_save_status", lambda **kw: None)
    monkeypatch.setattr(msoc, "_canonical_db_path", lambda path: path)
    payloads = [
        {"logdata": "title: auto"},
        {"disposal": "处理", "priority": "High", "cause": "Active",
         "ticket_identifier": "T-99", "escalation": "人工事件", "ticket_url": "https://example.org/ticket"},
        {"wrong": "测试" * 100},
        {"wrong": "测试" * 100},
    ]
    rows = []
    with Session(local) as db:
        for i, payload in enumerate(payloads, 1):
            raw = json.dumps(payload, ensure_ascii=False)
            db.add(msoc.MSOCDelivery(source_db="source.db", source_month="202612",
                                   source_id=i, content=raw, received_at="", sent=False, attempt_count=0))
            rows.append({"id": i, "content": raw})
        db.commit()
    assert msoc._send_deliveries(rows, NORMAL) == 4
    assert len(calls) == 4
    normal = [body for hook, body in calls if hook == NORMAL]
    abnormal = [body for hook, body in calls if hook == ERROR]
    assert len(normal) == 2 and len(abnormal) == 2
    assert all(body.startswith("## MSOC告警提醒") for body in normal)
    assert all("AI 自动升级" not in body and "人工升级" not in body for body in normal)
    assert all(body.endswith(rows[2]["content"][:100]) for body in abnormal)
    with Session(local) as db:
        for row in rows:
            stored = db.get(msoc.MSOCDelivery, row["id"])
            assert stored.sent and stored.attempt_count == 1 and stored.content == row["content"]
    # Replaying a saved invalid log must still route only to the error robot.
    calls.clear()
    assert msoc.manually_push_log("202612", 3)["data"]["success"]
    assert len(calls) == 1 and calls[0][0] == ERROR
    local.dispose()
