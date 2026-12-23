"""Regression: verified AI grades survive unknown-source refreshes and upgrades."""
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app import core, review, review_ai
from app.worker import upsert


@pytest.fixture
def db(monkeypatch,tmp_path):
    engine=create_engine("sqlite:///"+str(tmp_path/"review-grade.db"))
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(core,"engine",engine)
    monkeypatch.setattr(review,"engine",engine)
    monkeypatch.setattr(review_ai,"engine",engine)
    return engine


def make(db,n,grade="未知",status="pending",result_grade="高危",
         reason="NVD 官方 CVSS 8.1",result_cve=None,manual=False):
    code=f"CVE-2026-{10000+n}"
    with Session(db) as s:
        vuln=core.Vulnerability(key=code,title=code,cve=code,severity=grade)
        s.add(vuln);s.flush()
        ident=vuln.id
        s.add(review.Review(vulnerability_id=ident,status=status,manual_fields=manual))
        if result_grade:
            s.add(review_ai.ReviewAIResult(vulnerability_id=ident,cve=result_cve or code,
                severity=result_grade,verification=reason,
                evidence_url="https://nvd.nist.gov/vuln/detail/"+(result_cve or code)))
        s.commit()
    return ident,code


def state(db,ident):
    with Session(db) as s:
        v=s.get(core.Vulnerability,ident)
        r=s.scalar(select(review.Review).where(review.Review.vulnerability_id==ident))
        return (v.severity,r.status,v.wecom_sent)


def test_repair_old_records_without_changing_review_or_delivery(db):
    pending,_=make(db,1)
    queued,_=make(db,2,status="queued",result_grade="严重",reason="NVD 官方 CVSS 9.8")
    known,_=make(db,3,grade="中危",manual=True)
    wrong_cve,_=make(db,4,result_cve="CVE-2026-99999")
    unverified,_=make(db,5,reason="模型推测")
    wrong_grade,_=make(db,6,result_grade="严重")
    rejected,_=make(db,7,status="rejected")
    unavailable,_=make(db,8,result_grade="无法判断")
    assert review_ai.repair_verified_review_severities()==2
    assert state(db,pending)==("高危","pending",False)
    assert state(db,queued)==("严重","queued",False)
    assert state(db,known)==("中危","pending",False)
    for ident in (wrong_cve,unverified,wrong_grade,unavailable):
        assert state(db,ident)==("未知","pending",False)
    assert state(db,rejected)==("未知","rejected",False)
    assert review_ai.repair_verified_review_severities()==0


def test_source_refresh_preserves_verified_grade_but_not_stale_cve(db):
    ident,code=make(db,10,grade="高危")
    item={"key":code,"cve":code,"title":code,"severity":"未知"}
    with Session(db) as s:
        assert upsert(s,item,True) is False
    assert state(db,ident)==("高危","pending",False)
    # A real newly acquired severity is still accepted by normal source logic.
    with Session(db) as s:
        upsert(s,{**item,"severity":"严重"},True)
        upsert(s,item,True)
    assert state(db,ident)==("严重","pending",False)
    # A different CVE must not inherit the cached grade.
    with Session(db) as s:
        upsert(s,{**item,"cve":"CVE-2026-77777"},True)
    assert state(db,ident)==("未知","pending",False)


def test_ai_worker_fills_real_grade_and_later_collection_does_not_erase(db,monkeypatch):
    ident,code=make(db,20,result_grade=None)
    official={"severity":"高危","url":"https://nvd.nist.gov/vuln/detail/"+code,
              "verification":"NVD 官方 CVSS 8.1","last_updated":""}
    monkeypatch.setattr(review_ai,"_official_nvd_grade",lambda c:official)
    monkeypatch.setattr(review_ai,"_chat",lambda *a:{})
    monkeypatch.setattr(review_ai,"record_ai_call",lambda *a,**kw:None)
    review_ai._work("grade-test",[{"id":ident,"cve_id":code,"title":code}],{},"deepseek-chat","test")
    assert state(db,ident)==("高危","pending",False)
    with Session(db) as s:
        upsert(s,{"key":code,"cve":code,"title":code,"severity":"未知"},True)
    assert state(db,ident)==("高危","pending",False)
    assert review.approve(ident)["data"]["status"]=="queued"
    assert state(db,ident)==("高危","queued",False)
