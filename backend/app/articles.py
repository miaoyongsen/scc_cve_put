"""Article storage and delivery state, independent of CVE records."""
import hashlib
import json
from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import select, func, or_
from sqlalchemy.orm import Session
from .core import Article, Vulnerability, auth, engine

router = APIRouter(prefix="/api/v1/articles", dependencies=[Depends(auth)])


def _references(raw):
    try:
        value = json.loads(raw or "[]")
        return value if isinstance(value, list) else []
    except (ValueError, TypeError):
        return []


def migrate_legacy_articles(bind=engine):
    """Idempotent copy; the legacy CVE table remains byte-for-byte unchanged."""
    old = Vulnerability.__table__
    new = Article.__table__
    with bind.begin() as conn:
        # Core table queries deliberately bypass the CVE-only ORM scope.
        rows = conn.execute(select(old).where(
            old.c.content_type.in_(("article", "article_review")),
            ~old.c.id.in_(select(new.c.legacy_vulnerability_id).where(
                new.c.legacy_vulnerability_id.is_not(None)))
        )).mappings()
        for row in rows:
            if conn.scalar(select(new.c.id).where(new.c.key == row["key"])) is not None:
                continue
            refs = _references(row["references"])
            values = dict(key=row["key"], legacy_vulnerability_id=row["id"],
                title=row["title"], url=str(refs[0]) if refs else "",
                description=row["description"] or "", source=row["from"] or "",
                disclosure=row["disclosure"] or "", cve=row["cve"] or "",
                severity=row["severity"] or "", solutions=row["solutions"] or "",
                references=row["references"] or "[]", tags=row["tags"] or "[]",
                wecom_sent=row["wecom_sent"], wecom_sent_at=row["wecom_sent_at"],
                first_seen=row["first_seen"], last_seen=row["last_seen"], last_error="")
            statement = new.insert().values(**values)
            if bind.dialect.name == "sqlite":
                statement = statement.prefix_with("OR IGNORE")
            conn.execute(statement)
            if conn.scalar(select(new.c.id).where(new.c.legacy_vulnerability_id == row["id"])) is None:
                raise RuntimeError("Failed to copy legacy article " + str(row["id"]))


migrate_legacy_articles()


def save_article(item):
    """One URL is one article regardless of CVE, severity, or crawler source."""
    url = item["references"][0]
    now = datetime.now(timezone.utc)
    with Session(engine) as db:
        # Preserve migrated historical rows, including confirmed delivery state.
        existing = db.scalars(select(Article).where(Article.url == url)
            .order_by(Article.wecom_sent.desc().nullslast(), Article.id.asc())).first()
        created = existing is None
        if created:
            existing = Article(key="article:" + hashlib.sha256(url.encode()).hexdigest(),
                url=url, title=item["title"], first_seen=now)
            db.add(existing)
        for name in ("title", "description", "disclosure", "cve", "severity", "solutions"):
            setattr(existing, name, item.get(name) or "")
        existing.source = item.get("from") or item.get("source") or ""
        existing.references = json.dumps(item.get("references") or [], ensure_ascii=False)
        existing.tags = json.dumps(item.get("tags") or [], ensure_ascii=False)
        existing.last_seen = now
        db.commit()
        return existing.key, created, existing.wecom_sent is True


def article_delivered(db, key):
    return db.scalar(select(Article.wecom_sent).where(Article.key == key)) is True


def record_article_error(items, message):
    with Session(engine) as db:
        for item in items:
            if item.get("content_type") not in ("article", "article_review"):
                continue
            row = db.scalar(select(Article).where(Article.key == item.get("key")))
            if row is not None and not row.wecom_sent:
                row.last_error = str(message)[:2000]
        db.commit()


def article_dict(row):
    return {name: getattr(row, name) for name in (
        "id", "title", "url", "source", "description", "solutions", "disclosure",
        "first_seen", "last_seen", "wecom_sent", "wecom_sent_at", "last_error"
    )}


@router.get("")
def list_articles(page: int = 1, size: int = 20, q: str = "", status: str = ""):
    page, size = max(1, page), min(100, max(1, size))
    with Session(engine) as db:
        stmt = select(Article)
        if q.strip():
            term = q.strip()
            stmt = stmt.where(or_(Article.title.contains(term), Article.source.contains(term),
                Article.url.contains(term)))
        if status == "sent":
            stmt = stmt.where(Article.wecom_sent.is_(True))
        elif status == "unsent":
            stmt = stmt.where(Article.wecom_sent.is_(False))
        elif status == "unknown":
            stmt = stmt.where(Article.wecom_sent.is_(None))
        total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        ordering = func.disclosure_timestamp(Article.disclosure) if engine.dialect.name == "sqlite" else Article.disclosure
        rows = db.scalars(stmt.order_by(ordering.desc().nullslast(), Article.id.desc())
            .offset((page - 1) * size).limit(size)).all()
        return {"code": 0, "data": {"list": [article_dict(row) for row in rows],
            "total": total, "page": page, "size": size}}
