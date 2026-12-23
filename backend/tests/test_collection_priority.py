"""Cross-adapter source priorities and backwards-compatible CRUD."""
import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app import core, settings, crawler, collector, notification_digest


@pytest.fixture
def local_db(monkeypatch,tmp_path):
    db=create_engine("sqlite:///"+str(tmp_path/"priority.db"))
    core.Base.metadata.create_all(db)
    for module in (core,settings,crawler,collector):
        monkeypatch.setattr(module,"engine",db)
    monkeypatch.setattr(core,"begin_run",lambda *args:123)
    monkeypatch.setattr(core,"finish_run",lambda *args:None)
    monkeypatch.setattr(notification_digest,"flush_digest",
        lambda:{"notifications":0,"errors":[],"pushed":[]})
    return db


def test_priority_crud_and_validation(local_db):
    for n in (0,101,2.5):
        with pytest.raises(ValidationError):
            settings.SourceInput(name="RSS",priority=n)
        with pytest.raises(ValidationError):
            crawler.ScriptInput(name="Python",code="pass",priority=n)
    src=settings.add_source(settings.SourceInput(name="RSS",priority=100))["data"]
    script=crawler.create_script(crawler.ScriptInput(name="Python",code="pass",priority=1))["data"]
    assert src["priority"]==100 and script["priority"]==1
    assert settings.edit_source(src["id"],settings.SourceInput(name="RSS updated"))["data"]["priority"]==100
    assert crawler.update_script(script["id"],crawler.ScriptInput(name="Python",code="print(1)"))["data"]["priority"]==1
    assert settings.edit_source(src["id"],settings.SourceInput(name="RSS updated",priority=20))["data"]["priority"]==20
    assert crawler.update_script(script["id"],crawler.ScriptInput(name="Python",code="pass",priority=30))["data"]["priority"]==30
    assert settings.add_source(settings.SourceInput(name="Default RSS"))["data"]["priority"]==50
    assert crawler.create_script(crawler.ScriptInput(name="Default Python",code="pass"))["data"]["priority"]==50


def test_actual_mixed_collection_order(local_db,monkeypatch):
    with Session(local_db) as db:
        db.add_all([
            settings.IntelSource(name="VulDB",adapter="rss",notes="vuldb",enabled=True,priority=100),
            settings.IntelSource(name="RSS default",adapter="rss",notes="rss-default",enabled=True,priority=50),
            settings.IntelSource(name="Disabled",adapter="rss",notes="disabled",enabled=False,priority=1),
            settings.IntelSource(name="RSS mid",adapter="rss",notes="rss-mid",enabled=True,priority=20),
            crawler.CrawlerScript(name="Python default",code="pass",priority=50),
            crawler.CrawlerScript(name="Python first",code="pass",priority=1),
            crawler.CrawlerScript(name="Article",code="pass",content_type="article",priority=10),
        ])
        db.commit()
    trace=[]
    def fake_feed(url,*args,**kwargs):
        trace.append(url)
        return []
    def fake_python(ident):
        with Session(local_db) as db:
            trace.append(db.get(crawler.CrawlerScript,ident).name)
        return {"data":{"count":0,"inserted":0}}
    monkeypatch.setattr(collector,"read_feed",fake_feed)
    monkeypatch.setattr(crawler,"_collect_script",fake_python)
    progress=[]
    result=collector.collect_configured_sources(progress=lambda s:progress.append(s["sources"]),mode="vulnerability")
    assert trace==["Python first","rss-mid","rss-default","Python default","vuldb"]
    assert result["sources"]==5
    assert [d["priority"] for d in result["details"]]==[1,20,50,50,100]
    assert progress==sorted(progress)
    trace.clear()
    result=collector.collect_configured_sources(mode="article")
    assert trace==["Article"]
    trace.clear()
    collector.collect_configured_sources(mode="all")
    assert trace==["Python first","Article","rss-mid","rss-default","Python default","vuldb"]
    trace.clear()
    crawler.collect_all_scripts()
    assert trace==["Python first","Article","Python default"]
