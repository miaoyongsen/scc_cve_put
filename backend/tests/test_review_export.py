import os
from io import BytesIO

os.environ.setdefault("API_TOKEN", "test-only")
from openpyxl import load_workbook
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from app import core, review
from app.review_ai import ReviewAIResult


def test_review_export_matches_page_filters(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    core.Base.metadata.create_all(engine)
    monkeypatch.setattr(review, "engine", engine)
    with Session(engine) as db:
        for i in range(505):
            v = core.Vulnerability(key=str(i), title="Test", severity="高危",
                                   cve="CVE-2026-12345", source="Test")
            db.add(v)
            db.flush()
            db.add(review.Review(vulnerability_id=v.id, matched_keyword="PHP_100%",
                                 status="pending" if i < 503 else "rejected"))
            if i >= 502:
                db.add(ReviewAIResult(vulnerability_id=v.id, severity="严重", verification="verified"))
            if i >= 501:
                db.add(core.RawCollectionItem(run_id=i, payload='{"key":"%d"}' % i))
        db.commit()

    book = load_workbook(BytesIO(review.export_reviews().body), read_only=True)
    assert sum(1 for _ in book["人工审核"].rows) == 503
    filters = dict(status="pending", severity="高危", q="php_100%",
                   ai_status="analyzed", ai_severity="严重")
    page = review.review_page(**filters)["data"]
    assert page["total"] == 1
    book = load_workbook(BytesIO(review.export_reviews(**filters).body))
    summary, detail, raw = book.worksheets
    assert [s.max_row for s in book] == [2, 2, 2]
    assert summary["B2"].value == detail["B2"].value == raw["B2"].value == page["list"][0]["id"]
    assert summary["I2"].value == "严重" and raw["D2"].value == 502
    filters["status"] = "rejected"
    assert load_workbook(BytesIO(review.export_reviews(**filters).body)).worksheets[0].max_row == 3
    filters["ai_severity"] = "低危"
    assert [s.max_row for s in load_workbook(BytesIO(review.export_reviews(**filters).body))] == [1,1,1]
