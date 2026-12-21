"""The monitoring queue loads only the requested page, with global filters."""
import os
os.environ.setdefault("API_TOKEN","test-only")

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from app import core, review, review_ai


@pytest.fixture
def review_db(monkeypatch):
    engine=create_engine("sqlite:///:memory:",poolclass=StaticPool)
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(review,"engine",engine)
    return engine


def test_review_page_defaults_and_global_filters(review_db):
    with Session(review_db) as db:
        for n in range(47):
            vuln=core.Vulnerability(key=f"review-{n}",title=f"Product {n}",
                cve=f"CVE-2026-{12345+n}", source="Test", severity="未知")
            db.add(vuln)
            db.flush()
            db.add(review.Review(vulnerability_id=vuln.id,
                status="pending" if n<43 else "recorded",matched_keyword="Apache"))
            if n in (0,40,41):
                db.add(review_ai.ReviewAIResult(vulnerability_id=vuln.id,
                    severity="高危",evidence_url="https://example.org/test"))
        legacy=core.Vulnerability(key="legacy",title="Legacy",content_type="article")
        db.add(legacy)
        db.flush()
        db.add(review.Review(vulnerability_id=legacy.id,status="pending"))
        db.commit()

    statements=[]
    @event.listens_for(review_db,"before_cursor_execute")
    def capture(conn,cursor,statement,params,context,executemany):
        statements.append(statement)
    first=review.review_page()["data"]
    assert first["size"]==20 and first["total"]==40
    assert len(first["list"])==20 and first["page"]==1
    assert all(r["review_status"]=="pending" and r["ai_result"] is None for r in first["list"])
    assert first["counts"]=={"pending":43,"queued":0,"recorded":4,"rejected":0}
    assert len(statements)==3
    assert any("LIMIT" in stmt.upper() for stmt in statements)
    second=review.review_page(page=2)["data"]
    assert len(second["list"])==20
    assert not ({r["id"] for r in first["list"]} & {r["id"] for r in second["list"]})
    assert review.review_page(page=999)["data"]["page"]==2

    analyzed=review.review_page(ai_status="analyzed",ai_severity="高危")["data"]
    assert analyzed["total"]==3
    assert all(r["ai_result"]["severity"]=="高危" for r in analyzed["list"])
    assert review.review_page(status="recorded",ai_status="all")["data"]["total"]==4
    assert review.review_page(status="all",ai_status="all")["data"]["total"]==47
    assert review.review_page(q="product 1")["data"]["total"]==11
    assert review.review_page(q="Apache")["data"]["total"]==40
    assert review.review_page(q="%")["data"]["total"]==0
    assert review.review_counts()["data"]==first["counts"]
