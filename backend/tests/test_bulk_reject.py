from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import core, collector, crawler, review
from test_filtered_cve_history import A, B, finding, local_db


def test_bulk_reject_is_atomic_and_record_scoped(local_db, monkeypatch):
    app = FastAPI()
    app.include_router(review.router)
    app.dependency_overrides[review.auth] = lambda: True
    client = TestClient(app)
    url = "/api/v1/reviews/bulk-reject"
    with Session(local_db) as db:
        script = crawler.CrawlerScript(name="Feed", code="pass")
        db.add(script)
        db.flush()
        ident = script.id
        db.commit()
    monkeypatch.setattr(collector, "nvd_severity", lambda cve: "未知")
    items = [finding(cve, "PHP", "未知") for cve in (A, B)]
    monkeypatch.setattr(crawler, "run_script", lambda *a, **k: {
        "items": items, "count": len(items), "stderr": ""})
    crawler.collect_script(ident)

    def statuses():
        with Session(local_db) as db:
            return dict(db.execute(select(review.Review.vulnerability_id,
                                          review.Review.status)).all())

    first, second = sorted(statuses())
    for ids in ([], list(range(501))):
        assert client.post(url, json={"ids": ids}).status_code == 422
    assert client.post(url, json={"ids": [first, 99999]}).status_code == 409
    assert statuses()[first] == "pending"
    result = client.post(url, json={"ids": [first, first, second]}).json()["data"]
    assert result["rejected"] == 2
    assert all(row["reviewed_at"] for row in result["items"])
    assert statuses() == {first: "rejected", second: "rejected"}

    items.append(finding(A, "PHP", "未知", url="https://other.example.org/" + A))
    crawler.collect_script(ident)
    third = max(statuses())
    assert statuses() == {first: "rejected", second: "rejected", third: "pending"}
    assert client.post(url, json={"ids": [first, third]}).status_code == 409
    assert statuses()[third] == "pending"
    assert client.post(f"/api/v1/reviews/{third}/reject").json()["data"]["status"] == "rejected"
    with Session(local_db) as db:
        assert not any(db.scalars(select(core.Vulnerability.wecom_sent)))
