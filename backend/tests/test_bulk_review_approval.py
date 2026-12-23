"""Batch approval queues only eligible pending reviews, without sending WeCom."""
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session
from fastapi import HTTPException
from app import core, review, notifications


@pytest.fixture
def db(monkeypatch,tmp_path):
    engine=create_engine("sqlite:///"+str(tmp_path/"review.db"))
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(core,"engine",engine)
    monkeypatch.setattr(review,"engine",engine)
    monkeypatch.setattr(review,"log_run",lambda *args:None)
    def no_send(*args,**kwargs):
        pytest.fail("Approval must not send WeCom")
    monkeypatch.setattr(notifications,"send_wecom_markdown",no_send)
    return engine


def test_mixed_batch_and_single_approval(db):
    with Session(db) as s:
        cases=[
            ("CVE-2026-10001","严重","pending"),
            ("CVE-2026-10002","高危","pending"),
            ("CVE-2026-10003","未知","pending"),
            ("","高危","pending"),
            ("CVE-2026-10004","中危","pending"),
            ("CVE-2026-10005","高危","rejected"),
            ("CVE-2026-10006","高危","pending"),
            ("CVE-2026-10007","高危","pending"),
        ]
        ids=[]
        for n,(code,level,status) in enumerate(cases):
            v=core.Vulnerability(key=f"review-{n}",title=f"Review {n}",cve=code,severity=level)
            s.add(v);s.flush()
            s.add(review.Review(vulnerability_id=v.id,status=status))
            ids.append(v.id)
        s.add(core.Vulnerability(key="historic",title="Historical delivery",
            cve="CVE-2026-10006",severity="高危",wecom_sent=True))
        s.commit()
    result=review.bulk_approve(review.BulkApproveInput(ids=ids[:-1]+[ids[0],99999]))["data"]
    assert result["queued"]==2
    assert result["duplicates"]==1
    assert {x["id"] for x in result["skipped"]}==set(ids[2:6]+[99999])
    assert {x["id"]:x["status"] for x in result["updated"]}=={ids[0]:"queued",ids[1]:"queued",ids[6]:"approved"}
    assert all(x["reviewed_at"] for x in result["updated"])
    with Session(db) as s:
        states={r.vulnerability_id:r.status for r in s.scalars(select(review.Review))}
        assert [states[i] for i in ids]==["queued","queued","pending","pending","pending","rejected","approved","pending"]
        assert not s.get(core.Vulnerability,ids[0]).wecom_sent
    assert review.approve(ids[-1])["data"]["status"]=="queued"
    with pytest.raises(HTTPException) as exc:
        review.approve(ids[2])
    assert exc.value.status_code==422
    assert review.bulk_approve(review.BulkApproveInput(ids=ids[:2]))["data"]["queued"]==0


def test_reject_returns_row_patch(db):
    with Session(db) as s:
        v=core.Vulnerability(key="reject",title="Reject",severity="高危")
        s.add(v);s.flush()
        ident=v.id
        s.add(review.Review(vulnerability_id=ident,status="pending"))
        s.commit()
    data=review.reject(ident)["data"]
    assert data["id"]==ident and data["status"]=="rejected" and data["reviewed_at"]
