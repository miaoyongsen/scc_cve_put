import json
import os
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

os.environ.setdefault("API_TOKEN", "test-only")
from app import core, msoc_monitor as monitor
from app.msoc_log_format import log_summary


def test_description_ips_and_close_type():
    prefix = "4;Escalated;300-216638;On-Prem log interruption;;"
    closed = log_summary(json.dumps({"logdata": prefix + "2026-12-30 11:02"}))
    assert closed == dict(ticket="300-216638", severity="低危", log_type="关闭",
                          body="On-Prem log interruption", involved_ips=[])
    body = ("设备172.30.17.77:22;重复172.30.17.77 127.0.0.1 8.8.8.8 "
            "172.15.1.1 172.32.1.1 10.0.0.256 192.168.1.1/24 " + "x" * 3000 +
            " 10.0.0.1 172.16.0.1 172.31.255.254")
    alert = log_summary(json.dumps({"logdata": prefix + body}))
    assert alert["body"] == body and alert["log_type"] == "告警"
    assert alert["involved_ips"] == ["172.30.17.77", "192.168.1.1", "10.0.0.1",
                                     "172.16.0.1", "172.31.255.254"]


def test_ip_edit_clear_and_restore(monkeypatch):
    engine = create_engine("sqlite://")
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(monitor, "engine", engine)
    monkeypatch.setattr(monitor, "_config", lambda: SimpleNamespace(db_path="/source.db"))
    raw = json.dumps(dict(ticket_identifier="T-1", priority="High", cause="Active",
                          escalation="test", ticket_url="http://10.0.0.2", disposal="设备10.0.0.1"))
    with Session(engine) as db:
        db.add(monitor.MSOCDelivery(source_db="/source.db", source_month="202612",
                                    source_id=23, content=raw, sent=True))
        db.commit()
    def read():
        return monitor.list_logs("202612", 1, 30, "", "all")["data"]["list"][0]
    assert read()["ticket"] == "T-1" and read()["severity"] == "高危"
    assert read()["involved_ips"] == ["10.0.0.1"]
    with pytest.raises(ValueError):
        monitor.MSOCIPInput(ips=["10.0.0.999"])
    with pytest.raises(monitor.HTTPException):
        monitor.edit_log_ips("202611", 1, monitor.MSOCIPInput(ips=[]))
    for ips, expected in [(["10.1.2.3"] * 2, ["10.1.2.3"]), ([], []), (None, ["10.0.0.1"])]:
        monitor.edit_log_ips("202612", 1, monitor.MSOCIPInput(ips=ips))
        row = read()
        assert row["involved_ips"] == expected
        assert row["content"] == raw and row["sent"]
