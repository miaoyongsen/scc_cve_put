"""Persistent whitelist misses prevent VulDB review noise without network enrichment."""
import json
from datetime import datetime, timezone
import pytest
from sqlalchemy import create_engine, select, func
from sqlalchemy.orm import Session
from app import (core, collector, crawler, collection_config, settings, review,
                 extra_cve_review, notification_digest, legacy_notify)
from app.filtered_cve_history import (
    HISTORY_OUTCOME, is_vuldb_url, lookup_history, remember_unmatched,
)

A="CVE-2026-158147"
B="CVE-2026-76567"
C="CVE-2026-154319"
D="CVE-2026-125555"
F="CVE-2026-125557"


def finding(cve,title,severity="高危",description="",url=None):
    return {"key":"feed:"+cve,"title":title,"cve":cve,"severity":severity,
            "description":description,"url":url or "https://example.org/"+cve,
            "references":[],"disclosure":datetime.now(timezone.utc).isoformat()}


@pytest.fixture
def local_db(monkeypatch,tmp_path):
    engine=create_engine("sqlite:///"+str(tmp_path/"history.db"))
    core.Base.metadata.create_all(engine)
    for mod in (core,collector,crawler,collection_config,settings,review,extra_cve_review):
        monkeypatch.setattr(mod,"engine",engine)
    with Session(engine) as db:
        db.add(collection_config.CollectionConfig(id=1,whitelist="*node*,PHP,Java",lookback_hours=24))
        db.commit()
    monkeypatch.setattr(notification_digest,"flush_digest",
        lambda:{"notifications":0,"errors":[],"pushed":[]})
    def no_network(*args,**kwargs):
        pytest.fail("This fixture must not make any network requests")
    monkeypatch.setattr(collector,"nvd_severity",no_network)
    monkeypatch.setattr(collector,"send_vulnerability",no_network)
    monkeypatch.setattr(legacy_notify,"send_vulnerability",no_network)
    return engine


def test_history_only_valid_primary_cve_with_title_and_grade(local_db):
    keywords=["php","*node*"]
    valid=finding(A,"WAYOS WS-9-A2 path traversal",description="PHP is mentioned in body")
    assert remember_unmatched(local_db,valid,keywords)
    assert not remember_unmatched(local_db,{**valid,"cve":A.lower(),"title":"Different title"},keywords)
    assert lookup_history(local_db,A.lower())["title"]==valid["title"]
    for entry in (finding(B,B),finding(B,B+", "+C),finding(B,"  -  "),
                  finding(B,"WordPress plugin",severity="未知"),
                  finding(B,"PHP vulnerability"),finding(B,"node server"),
                  finding("","WordPress plugin"),finding("CVE-2026-1","WordPress plugin")):
        assert not remember_unmatched(local_db,entry,keywords)
    assert not remember_unmatched(local_db,finding(B,"WordPress plugin"),[])
    assert lookup_history(local_db,B) is None
    assert lookup_history(local_db,C) is None
    assert is_vuldb_url("https://VULDB.com/zh/rss/cve")
    assert is_vuldb_url("https://www.vuldb.com/cve")
    assert not is_vuldb_url("https://notvuldb.com/cve")
    assert not is_vuldb_url("https://vuldb.com.example.org/")


def test_mixed_collection_seeds_history_before_vuldb_and_preserves_review(local_db,monkeypatch):
    with Session(local_db) as db:
        db.add_all([
            settings.IntelSource(name="Renamed feed",adapter="rss",notes="https://vuldb.com/zh/rss/cve",enabled=True,priority=100),
            settings.IntelSource(name="RSS original",adapter="rss",notes="https://example.org/rss",enabled=True,priority=20),
            crawler.CrawlerScript(name="Python original",code="pass",priority=1),
        ])
        # An existing review must be preserved, not deleted or changed by filtering.
        old=core.Vulnerability(key="previous-review",cve=A,title="Existing review",severity="未知")
        db.add(old);db.flush()
        db.add(review.Review(vulnerability_id=old.id,status="pending"))
        # Existing raw collection history is not automatically backfilled.
        db.add(core.RawCollectionItem(run_id=999,cve=F,title="Old unrelated product",severity="高危",outcome="过滤：keyword"))
        db.commit()

    def feed(url,*args,**kwargs):
        if is_vuldb_url(url):
            return [
                finding(A,A,"未知","node network description",url="https://vuldb.com/cve/"+A),
                finding(B,B,"未知","PHP file description",url="https://vuldb.com/cve/"+B),
                finding(C,C,"未知","ABC 1.2.3 is affected. The node application also mentions "+A+". PHP is incidental.",url="https://vuldb.com/cve/"+C),
                finding(D,D,"未知","Unrelated router. A file is affected. PHP is incidental.",url="https://vuldb.com/cve/"+D),
            ]
        return [finding(B,"WordPress URL Shortify SQL injection",description="PHP code mentioned")]
    def script(*args,**kwargs):
        items=[finding(A,"WAYOS router traversal",description="node is incidental")]
        return {"items":items,"count":len(items),"stderr":""}
    monkeypatch.setattr(collector,"read_feed",feed)
    monkeypatch.setattr(crawler,"run_script",script)

    summary=collector.collect_configured_sources(mode="vulnerability")
    assert not summary["errors"]
    assert [x["name"] for x in summary["details"]]==["Python original","RSS original","Renamed feed"]
    assert [x["history_added"] for x in summary["details"]]==[1,1,0]
    assert summary["details"][-1]["filtered_history"]==2
    assert summary["review_count"]==1
    assert lookup_history(local_db,F) is None
    with Session(local_db) as db:
        assert {x.cve for x in db.scalars(select(core.FilteredCVEHistory))}=={A,B}
        records=db.scalars(select(core.RawCollectionItem).where(core.RawCollectionItem.outcome==HISTORY_OUTCOME)).all()
        assert {x.cve for x in records}=={A,B}
        assert all("标题：" in x.reason for x in records)
        assert {x.cve for x in db.scalars(select(core.Vulnerability))}=={A,C}
        assert db.scalar(select(func.count()).select_from(review.Review))==2
        assert db.scalar(select(core.Vulnerability).where(core.Vulnerability.cve==A)).key=="previous-review"
        assert db.scalar(select(func.count()).select_from(core.RunRecord).where(core.RunRecord.status==HISTORY_OUTCOME))==1


def test_whitelist_change_no_backfill_or_reclassification(local_db,monkeypatch):
    assert remember_unmatched(local_db,finding(A,"WAYOS path traversal"),["php"])
    before=lookup_history(local_db,A)
    with Session(local_db) as db:
        db.add(core.RawCollectionItem(run_id=999,cve=B,title="WAYOS old title",severity="高危",outcome="过滤：keyword"))
        db.commit()
    monkeypatch.setattr("app.scheduler.wakeup",lambda:None)
    collection_config.set_collection(collection_config.CollectionInput(whitelist="WAYOS"))
    assert lookup_history(local_db,A)==before
    assert lookup_history(local_db,B) is None
    assert not remember_unmatched(local_db,finding(B,"WAYOS new title"),["wayos"])
    assert remember_unmatched(local_db,finding(C,"WordPress URL Shortify"),["wayos"])


def test_python_vuldb_does_not_seed_history(local_db,monkeypatch):
    assert remember_unmatched(local_db,finding(A,"WAYOS router"),["php"])
    with Session(local_db) as db:
        x=crawler.CrawlerScript(name="Python VulDB",code="pass")
        db.add(x);db.flush();ident=x.id
        db.commit()
    item=finding(A,A,"未知","PHP",url="https://vuldb.com/cve/"+A)
    monkeypatch.setattr(crawler,"run_script",lambda *a,**k:{"items":[item],"count":1,"stderr":""})
    result=crawler.collect_script(ident)["data"]
    assert result["filtered_history"]==1 and result["review_count"]==0
    assert result["history_added"]==0
    with Session(local_db) as db:
        assert db.scalar(select(func.count()).select_from(core.Vulnerability))==0


def test_article_ignores_cve_history(local_db,monkeypatch):
    assert remember_unmatched(local_db,finding(A,"WAYOS router"),["php"])
    with Session(local_db) as db:
        x=crawler.CrawlerScript(name="Article",code="pass",content_type="article")
        db.add(x);db.flush();ident=x.id
        db.commit()
    # A missing publication date is skipped through the existing article path,
    # not the CVE history path, even if the article URL is a VulDB URL.
    item={**finding(A,"VulDB article","高危",url="https://vuldb.com/cve/"+A),"disclosure":""}
    monkeypatch.setattr(crawler,"run_script",lambda *a,**k:{"items":[item],"count":1,"stderr":""})
    result=crawler.collect_script(ident)["data"]
    assert result["filtered"]==1
    assert result["filtered_history"]==0 and result["history_added"]==0
    assert result["events"][0]["status"]=="时间缺失，跳过"


def test_history_lookup_fails_open_when_table_unavailable(local_db):
    with local_db.begin() as conn:
        core.FilteredCVEHistory.__table__.drop(conn)
    assert lookup_history(local_db,A) is None
    assert not remember_unmatched(local_db,finding(A,"Unrelated product"),["php"])


@pytest.mark.parametrize("body,expected",[
    ("PHP", ["PHP"]),
    ("版本 1.2.3 受影响。涉及 Java。另有 PHP。", ["Java"]),
    ("ABC 1.2.3 is affected. See index.php. Java is incidental.", []),
    ("One! Two? PHP", []),
    ("", []),
])
def test_vuldb_keyword_scope(body,expected):
    from app.eligibility import matching_keywords, evaluate
    item=finding(A,"PHP in title",description=body)
    config={"keywords":["php","java"],"severities":{"高危"},"hours":0}
    assert matching_keywords(item,["PHP","Java"],vuldb=True)==expected
    assert evaluate(item,config,vuldb=True)[2]==(None if expected else "keyword")
    assert evaluate(item,config)[0]=="direct"
    assert item["description"]==body


def test_python_vuldb_two_sentences(local_db,monkeypatch):
    with Session(local_db) as db:
        script=crawler.CrawlerScript(name="Feed",code="pass")
        db.add(script);db.flush();ident=script.id
        db.commit()
    items=[finding(A,"PHP","未知","ABC. Router. PHP.",url="https://vuldb.com/cve/"+A),
           finding(B,"Router","未知","ABC 1.2.3. PHP affected. Java too.",url="https://vuldb.com/cve/"+B)]
    monkeypatch.setattr(crawler,"run_script",lambda *a,**k:{"items":items,"count":2,"stderr":""})
    result=crawler.collect_script(ident)["data"]
    assert result["review_count"]==1 and result["history_added"]==0
    assert lookup_history(local_db,A) is None
    with Session(local_db) as db:
        record=db.scalars(select(core.Vulnerability)).one()
        assert record.cve==B
        assert json.loads(record.matched_keywords)==["PHP"]
        assert record.description=="ABC 1.2.3. PHP affected. Java too."
