"""Durable FIFO and per-round CVE cap (no real webhook calls)."""
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from app import core, notification_digest as digest, notifications
from app import bulk_delayed_push as bulk
from datetime import timedelta


@pytest.fixture
def db(monkeypatch,tmp_path):
    engine=create_engine("sqlite:///"+str(tmp_path/"queue.db"))
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(core,"engine",engine)
    monkeypatch.setattr(bulk,"engine",engine)
    monkeypatch.setattr(digest,"add_approved_reviews_to_digest",lambda d:0)
    monkeypatch.setattr(digest,"current",lambda:{"wecom_enabled":True,"wecom_webhook":"test"})
    monkeypatch.setattr(digest,"log_run",lambda *a,**kw:None)
    monkeypatch.setattr(bulk,"log_run",lambda *a,**kw:None)
    monkeypatch.setattr(digest,"send_wecom_markdown",lambda *a,**kw:True)
    return engine


def seed(db,start,end):
    items=[]
    with Session(db) as session:
        for n in range(start,end):
            code=f"CVE-2026-{10000+n}"
            item={"key":code,"cve":code,"title":code,"severity":"高危","content_type":"vulnerability"}
            session.add(core.Vulnerability(**item))
            items.append(item)
        session.commit()
    return items


def run(items=(),cves=True):
    token=digest.begin_digest(include_pending_cves=cves,include_pending_articles=False)
    try:
        for item in items:
            assert digest.queue_message(item,item["cve"])
        return digest.flush_digest()
    finally:
        digest.end_digest(token)


def test_fifo_across_rounds_and_new_arrivals(db):
    first=seed(db,0,75)
    result=run(first)
    assert result["notifications"]==30
    assert result["deferred_cves"]==45
    assert [p["cve"] for p in result["pushed"]]==[i["cve"] for i in first[:30]]
    with Session(db) as s:
        assert len(s.scalars(select(core.CVEDigestQueue)).all())==45
    pending=core.list_vulnerabilities(q=first[30]["cve"],grouped=True,sort_by="first_seen")["data"]["list"][0]
    assert pending["pending_push"] and not pending["wecom_sent"]
    # A new context and database engine simulate a process restart.
    db.dispose()
    assert run(cves=False)["notifications"]==0
    later=seed(db,75,80)
    second=run(later)
    assert [p["cve"] for p in second["pushed"]]==[i["cve"] for i in first[30:60]]
    assert second["deferred_cves"]==20
    third=run()
    assert [p["cve"] for p in third["pushed"]]==[i["cve"] for i in first[60:]+later]
    assert third["notifications"]==20
    assert run()["notifications"]==0


def test_failed_and_downgraded_entries(db,monkeypatch):
    items=seed(db,0,32)
    monkeypatch.setattr(digest,"send_wecom_markdown",lambda *a,**kw:False)
    assert run(items)["notifications"]==0
    with Session(db) as s:
        s.scalar(select(core.Vulnerability).where(core.Vulnerability.key==items[0]["key"])).severity="低危"
        s.commit()
    monkeypatch.setattr(digest,"send_wecom_markdown",lambda *a,**kw:True)
    result=run()
    assert result["notifications"]==30
    assert result["pushed"][0]["cve"]==items[1]["cve"]
    assert run()["notifications"]==1


def test_delayed_bulk_overflow_waits_until_later_round(db,monkeypatch):
    items=seed(db,0,35)
    now=bulk.utcnow()
    with Session(db) as s:
        for v in s.scalars(select(core.Vulnerability).order_by(core.Vulnerability.id)):
            s.add(bulk.DelayedBulkPush(vulnerability_id=v.id,cve=v.cve,status="queued",created_at=now,due_at=now))
        s.commit()
    monkeypatch.setattr("app.collection_config.interval_minutes",lambda:60)
    monkeypatch.setattr("app.push_config.current",lambda:{"wecom_enabled":True,"wecom_webhook":"test"})
    monkeypatch.setattr("app.legacy_notify.format_wecom_with_ai",lambda item:item["cve"])
    monkeypatch.setattr(bulk,"send_wecom_markdown",lambda *a,**kw:True)
    bulk._stop.clear()
    bulk.process_due()
    bulk.process_due()  # short worker poll must not send the overflow
    with Session(db) as s:
        tasks=s.scalars(select(bulk.DelayedBulkPush).order_by(bulk.DelayedBulkPush.id)).all()
        assert [t.status for t in tasks]==["sent"]*30+["queued"]*5
        assert all(t.due_at>now+timedelta(minutes=59) for t in tasks[30:])
        for t in tasks[30:]:
            t.due_at=now
        s.commit()
    bulk.process_due()
    with Session(db) as s:
        assert all(t.status=="sent" for t in s.scalars(select(bulk.DelayedBulkPush)))


def test_delayed_push_coalesces_staggered_requests_without_sending_early(db,monkeypatch):
    items=seed(db,0,4)
    start=bulk.utcnow()
    monkeypatch.setattr(bulk,"utcnow",lambda:now)
    monkeypatch.setattr("app.push_config.current",lambda:{"wecom_enabled":True,"wecom_webhook":"test"})
    monkeypatch.setattr("app.legacy_notify.format_wecom_with_ai",lambda item:item["cve"]+" 研判"*80)
    sent=[]
    monkeypatch.setattr(bulk,"send_wecom_markdown",lambda body,url=None:sent.append(body) or True)
    bulk._stop.clear()
    for vid,seconds in enumerate((0,18,600,610),1):
        now=start+timedelta(seconds=seconds)
        bulk.schedule_bulk_push(bulk.BulkPushRequest(ids=[vid]))
    for seconds in (0,10,20,60,590):
        now=start+bulk.DELAY+timedelta(seconds=seconds)
        bulk.process_due()
        assert not sent
    now=start+bulk.DELAY+timedelta(seconds=600)
    bulk.process_due()
    assert len(sent)==1 and "情报数量**：3 条" in sent[0]
    assert all(sent[0].count(item["cve"])==1 for item in items[:3])
    assert items[3]["cve"] not in sent[0]
    now=start+bulk.DELAY+timedelta(seconds=610)
    bulk.process_due()
    bulk.process_due()
    assert len(sent)==2 and items[3]["cve"] in sent[1]
