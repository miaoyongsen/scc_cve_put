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
