import os
os.environ.setdefault("API_TOKEN", "test-only")
import pytest
from sqlalchemy import create_engine, event, select, func
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from app import core, articles, notifications, worker, notification_digest, manual_cve_push

@pytest.fixture
def db_engine(monkeypatch):
    bind = create_engine("sqlite:///:memory:", connect_args={"check_same_thread":False}, poolclass=StaticPool)
    @event.listens_for(bind, "connect")
    def functions(connection, _):
        connection.create_function("disclosure_timestamp", 1, core._disclosure_timestamp)
    core.Base.metadata.create_all(bind)
    monkeypatch.setattr(core, "engine", bind)
    monkeypatch.setattr(articles, "engine", bind)
    monkeypatch.setattr(manual_cve_push, "engine", bind)
    return bind

def test_legacy_copy_and_cve_isolation(db_engine):
    code = "CVE-2026-12345"
    with Session(db_engine) as db:
        db.add(core.Vulnerability(key="legacy-article", title="Legacy", cve=code, severity="高危",
            content_type="article", references='["https://example.com/legacy"]', wecom_sent=True))
        db.commit()
    with db_engine.connect() as conn:
        old = conn.execute(select(core.Vulnerability.__table__)).all()
    articles.migrate_legacy_articles(db_engine)
    articles.migrate_legacy_articles(db_engine)
    with Session(db_engine) as db:
        assert db.scalar(select(func.count()).select_from(core.Article)) == 1
        assert db.scalar(select(func.count()).select_from(core.Vulnerability)) == 0
        assert db.get(core.Vulnerability, old[0].id) is None
        assert db.scalar(select(core.Article.wecom_sent)) is True
        assert worker.upsert(db, {"key":"cve","title":"CVE","cve":code,"severity":"高危"},True)
        assert db.scalar(select(func.count()).select_from(core.Vulnerability)) == 1
        assert db.connection().execute(select(core.Vulnerability.__table__).where(
            core.Vulnerability.__table__.c.key=="legacy-article")).all() == old

def test_article_url_and_confirmed_delivery_are_independent(db_engine):
    item={"title":"Article","references":["https://example.com/article"],
          "from":"source","cve":"CVE-2026-12345","severity":"未知","disclosure":"2026-12-21T11:00:00+08:00"}
    key, created, sent = articles.save_article(item)
    assert created and not sent
    assert articles.save_article({**item,"from":"second source"}) == (key,False,False)
    articles.record_article_error([{**item,"key":key,"content_type":"article"}],"failed")
    assert articles.list_articles(status="unsent")["data"]["list"][0]["last_error"] == "failed"
    notifications.mark_wecom_delivered([{**item,"key":key,"content_type":"article"}])
    row=articles.list_articles(status="sent")["data"]["list"][0]
    assert row["wecom_sent_at"] and not row["last_error"]
    assert articles.save_article(item) == (key,False,True)
    with Session(db_engine) as db:
        assert db.scalar(select(func.count()).select_from(core.Vulnerability)) == 0
        assert db.scalar(select(func.count()).select_from(core.Article)) == 1

def test_manual_cve_raw_lookup_excludes_articles(db_engine):
    with Session(db_engine) as db:
        db.add(core.RawCollectionItem(run_id=1, content_type="article",title="Article",
            cve="CVE-2026-12345",severity="高危"))
        db.commit()
        assert manual_cve_push._matching_raw_rows(db,"CVE-2026-12345")==[]

def test_article_digest_deduplicates_by_key(db_engine):
    token=notification_digest.begin_digest()
    try:
        item={"key":"article-key","content_type":"article","cve":"CVE-2026-12345"}
        assert notification_digest.queue_message(item,"A")
        assert notification_digest.queue_message(item,"B")
        assert len(notification_digest._active_digest.get()["article"]) == 1
        assert notification_digest.queue_message({**item,"key":"another"},"C")
        assert len(notification_digest._active_digest.get()["article"]) == 2
    finally:
        notification_digest.end_digest(token)

def test_article_only_digest_does_not_flush_cves(db_engine, monkeypatch):
    monkeypatch.setattr(notification_digest,"add_approved_reviews_to_digest",
        lambda digest: pytest.fail("article-only run touched CVE approvals"))
    monkeypatch.setattr(notification_digest,"current",lambda: {"wecom_enabled":False})
    token=notification_digest.begin_digest(include_pending_cves=False)
    try:
        assert notification_digest.flush_digest()["notifications"]==0
    finally:
        notification_digest.end_digest(token)


def test_missing_url_is_allowed_only_for_article():
    from app.crawler import validate_item, run_script
    import json
    for missing in ({}, {"url": None}, {"url": ""}, {"url": "  "}):
        item={"title":"No link",**missing}
        assert validate_item(item,0,"article")["url"] == ""
        with pytest.raises(ValueError):
            validate_item(item,0,"vulnerability")
    with pytest.raises(ValueError):
        validate_item({"title":"Bad link","url":"javascript:alert(1)"},0,"article")
    payload={"version":"1.0","items":[{"title":"Missing"}, {"title":"Normal","url":"https://example.com"}]}
    code="print("+repr(json.dumps(payload))+")"
    assert run_script(code,content_type="article")["count"]==2


def test_url_less_crawler_records_pending_even_without_date(db_engine, monkeypatch):
    import json
    from app import crawler, legacy_notify
    monkeypatch.setattr(crawler,"engine",db_engine)
    monkeypatch.setattr(legacy_notify,"send_vulnerability",lambda *a,**kw: pytest.fail("unconfirmed article sent"))
    with Session(db_engine) as db:
        script=crawler.CrawlerScript(name="news",content_type="article",
            code="print("+repr(json.dumps({"version":"1.0","items":[{"title":"Missing","description":"Original text"}]}))+")")
        db.add(script)
        db.commit()
        script_id=script.id
    rid=core.begin_run("测试")
    token=core._active_run.set(rid)
    try:
        result=crawler._collect_script(script_id)["data"]
        assert result["inserted"]==1
        assert result["notifications"]==0
        assert result["events"][0]["status"]=="文章待确认"
        assert crawler._collect_script(script_id)["data"]["inserted"]==0
    finally:
        core._active_run.reset(token)
    row=articles.list_articles(status="pending")["data"]["list"][0]
    assert row["title"]=="Missing" and row["source"]=="news"
    assert row["url"]=="" and row["description"]=="Original text"
    assert row["confirmation_status"]=="pending"


def test_confirmation_is_durable_and_only_next_article_digest_sends(db_engine,monkeypatch):
    from app import push_config, legacy_notify
    from fastapi import HTTPException
    config={"wecom_enabled":True,"wecom_webhook":"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=test",
        "article_template":"## {title}\\n> **来源**：{source}\\n> [查看原文]({url})"}
    monkeypatch.setattr(notification_digest,"current",lambda:config)
    monkeypatch.setattr(push_config,"current",lambda:config)
    sent=[]
    monkeypatch.setattr(notification_digest,"send_wecom_markdown",lambda body,url=None: sent.append(body) or True)
    item={"title":"Missing","description":"Original article","from":"source","references":[],"content_type":"article"}
    key,created,delivered=articles.save_article(item)
    assert created and not delivered
    assert articles.save_article(item)==(key,False,False)
    assert articles.save_article({**item,"from":"different source"})[1] is True
    row=next(r for r in articles.list_articles(status="pending")["data"]["list"] if r["source"]=="source")
    pending_id=row["id"]
    assert legacy_notify.send_vulnerability({**item,"key":key})=={}
    token=notification_digest.begin_digest(include_pending_cves=False)
    try:
        assert articles.confirm_article(pending_id)["data"]["confirmation_status"]=="queued"
        assert articles.confirm_article(pending_id)["data"]["confirmation_status"]=="queued"
        assert notification_digest.flush_digest()["notifications"]==0
    finally:
        notification_digest.end_digest(token)
    token=notification_digest.begin_digest(include_pending_cves=False,include_pending_articles=False)
    try:
        assert notification_digest.flush_digest()["notifications"]==0
    finally:
        notification_digest.end_digest(token)
    assert not sent
    # Subsequent source refreshes cannot replace content that was manually approved.
    assert articles.save_article({**item,"description":"Changed"})==(key,False,False)
    # The approved article remains queued even if the source returns no items and delivery fails.
    monkeypatch.setattr(notification_digest,"send_wecom_markdown",lambda *a,**kw:False)
    token=notification_digest.begin_digest(include_pending_cves=False)
    try:
        assert notification_digest.flush_digest()["notifications"]==0
    finally:
        notification_digest.end_digest(token)
    assert articles.list_articles(status="queued")["data"]["total"]==1
    monkeypatch.setattr(notification_digest,"send_wecom_markdown",lambda body,url=None: sent.append(body) or True)
    token=notification_digest.begin_digest(include_pending_cves=False)
    try:
        assert notification_digest.flush_digest()["notifications"]==1
        assert notification_digest.flush_digest()["notifications"]==0
    finally:
        notification_digest.end_digest(token)
    assert len(sent)==1 and "Original article" in sent[0] and "未提供链接" in sent[0] and "[查看原文](-)" not in sent[0]
    assert articles.list_articles(status="sent")["data"]["total"]==1
    assert articles.save_article(item)==(key,False,True)
    assert articles.list_articles(status="queued")["data"]["total"]==0
    assert articles.list_articles(status="pending")["data"]["total"]==1
    with pytest.raises(HTTPException):
        articles.confirm_article(pending_id)


def test_confirmation_schema_upgrade_keeps_sent_articles_unchanged():
    bind=create_engine("sqlite:///:memory:")
    with bind.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE security_articles (id INTEGER PRIMARY KEY,url TEXT,wecom_sent BOOLEAN)")
        conn.exec_driver_sql("INSERT INTO security_articles VALUES (1,'',0),(2,'',1),(3,'https://example.org',0)")
    articles.ensure_article_confirmation_columns(bind)
    articles.ensure_article_confirmation_columns(bind)
    with bind.connect() as conn:
        assert conn.exec_driver_sql("SELECT confirmation_status FROM security_articles ORDER BY id").scalars().all()==["pending","",""]
