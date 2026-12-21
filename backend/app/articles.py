"""Article storage and delivery state, independent of CVE records."""
import hashlib
import json
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, func, or_, inspect, text, update
from sqlalchemy.orm import Session
from .core import Article, Vulnerability, auth, engine

router = APIRouter(prefix="/api/v1/articles", dependencies=[Depends(auth)])


def _references(raw):
    try:
        value = json.loads(raw or "[]")
        return value if isinstance(value, list) else []
    except (ValueError, TypeError):
        return []


def ensure_article_confirmation_columns(bind):
    """Upgrade only the new article table; legacy CVE storage is unchanged."""
    cols = {col["name"] for col in inspect(bind).get_columns("security_articles")}
    with bind.begin() as conn:
        if "confirmation_status" not in cols:
            conn.execute(text("ALTER TABLE security_articles ADD COLUMN confirmation_status VARCHAR(20) NOT NULL DEFAULT ''"))
        if "confirmed_at" not in cols:
            conn.execute(text("ALTER TABLE security_articles ADD COLUMN confirmed_at DATETIME"))
        conn.execute(update(Article.__table__).where(
            Article.__table__.c.url == "",
            Article.__table__.c.wecom_sent.is_not(True),
            Article.__table__.c.confirmation_status == ""
        ).values(confirmation_status="pending"))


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
            url = str(refs[0] or "").strip() if refs else ""
            values = dict(key=row["key"], legacy_vulnerability_id=row["id"],
                title=row["title"], url=url,
                description=row["description"] or "", source=row["from"] or "",
                disclosure=row["disclosure"] or "", cve=row["cve"] or "",
                severity=row["severity"] or "", solutions=row["solutions"] or "",
                references=row["references"] or "[]", tags=row["tags"] or "[]",
                wecom_sent=row["wecom_sent"], wecom_sent_at=row["wecom_sent_at"],
                first_seen=row["first_seen"], last_seen=row["last_seen"], last_error="",
                confirmation_status="pending" if not url and row["wecom_sent"] is not True else "")
            statement = new.insert().values(**values)
            if bind.dialect.name == "sqlite":
                statement = statement.prefix_with("OR IGNORE")
            conn.execute(statement)
            if conn.scalar(select(new.c.id).where(new.c.legacy_vulnerability_id == row["id"])) is None:
                raise RuntimeError("Failed to copy legacy article " + str(row["id"]))


ensure_article_confirmation_columns(engine)
migrate_legacy_articles()


def save_article(item):
    """URL identity for ordinary articles; source + title for articles without URL."""
    refs = item.get("references") or []
    url = str(item.get("url") or (refs[0] if refs else "") or "").strip()
    source = str(item.get("from") or item.get("source") or "").strip()
    title = str(item["title"]).strip()
    identity = url if url else json.dumps([source,title],ensure_ascii=False,separators=(",",":"))
    key = ("article:" if url else "article-no-url:") + hashlib.sha256(identity.encode()).hexdigest()
    now = datetime.now(timezone.utc)
    with Session(engine) as db:
        # Preserve migrated historical rows, including confirmed delivery state.
        match = Article.url == url if url else (
            (Article.url == "") & (Article.source == source) & (Article.title == title))
        existing = db.scalars(select(Article).where(match)
            .order_by(Article.wecom_sent.desc().nullslast(), Article.id.asc())).first()
        created = existing is None
        if existing is not None and not url and (existing.wecom_sent is True or existing.confirmation_status=="queued"):
            # Preserve the exact content already approved by the operator.
            existing.last_seen = now
            db.commit()
            return existing.key, False, existing.wecom_sent is True
        if created:
            existing = Article(key=key, url=url, title=title, first_seen=now,
                confirmation_status="" if url else "pending")
            db.add(existing)
        for name in ("title", "description", "disclosure", "cve", "severity", "solutions"):
            setattr(existing, name, item.get(name) or "")
        if not url and existing.wecom_sent is not True and not existing.confirmation_status:
            existing.confirmation_status = "pending"
        existing.title = title
        existing.source = source
        existing.references = json.dumps([url] if url else [], ensure_ascii=False)
        existing.tags = json.dumps(item.get("tags") or [], ensure_ascii=False)
        existing.last_seen = now
        db.commit()
        return existing.key, created, existing.wecom_sent is True


def article_delivered(db, key):
    return db.scalar(select(Article.wecom_sent).where(Article.key == key)) is True


def article_confirmation_status(key):
    with Session(engine) as db:
        return db.scalar(select(Article.confirmation_status).where(Article.key == key)) or ""


def article_delivery_allowed(db, item, cutoff=None):
    """Final gate: URL-less articles must have a durable explicit confirmation."""
    row = db.scalar(select(Article).where(Article.key == item.get("key")))
    if row is None:
        # Legacy/test callers may send a normal link; never allow an untracked URL-less article.
        refs = item.get("references") or []
        return bool(item.get("url") or (refs[0] if refs else ""))
    if row.wecom_sent is True:
        return False
    if row.url:
        return True
    if row.confirmation_status != "queued" or row.confirmed_at is None:
        return False
    if cutoff is None:
        return True
    approved = row.confirmed_at
    if approved.tzinfo is None:
        approved = approved.replace(tzinfo=timezone.utc)
    return approved <= cutoff


def pending_article_entries(cutoff):
    """Durable approvals do not depend on the original crawler still returning the article."""
    from .legacy_notify import format_wecom
    entries = []
    with Session(engine) as db:
        rows = db.scalars(select(Article).where(
            Article.url == "", Article.confirmation_status == "queued",
            Article.wecom_sent.is_not(True), Article.confirmed_at <= cutoff
        ).order_by(Article.confirmed_at, Article.id)).all()
        for row in rows:
            item = {"key": row.key, "title": row.title, "description": row.description,
                "solutions": row.solutions, "disclosure": row.disclosure, "cve": row.cve,
                "severity": row.severity, "from": row.source, "url": "", "references": [],
                "content_type": "article"}
            entries.append((item, format_wecom(item)))
    return entries


@router.post("/{article_id}/confirm")
def confirm_article(article_id: int):
    """Record explicit approval; never send in the HTTP request."""
    with Session(engine) as db:
        row = db.get(Article, article_id)
        if row is None:
            raise HTTPException(404, "文章不存在")
        if row.wecom_sent is True or row.url:
            raise HTTPException(409, "该文章无需确认推送")
        if row.confirmation_status == "queued":
            return {"code": 0, "data": {"id": article_id, "confirmation_status": "queued"}}
        changed = db.execute(update(Article).where(
            Article.id == article_id, Article.url == "",
            Article.wecom_sent.is_not(True), Article.confirmation_status == "pending"
        ).values(confirmation_status="queued", confirmed_at=datetime.now(timezone.utc),last_error="")).rowcount
        db.commit()
        if not changed:
            # A concurrent click may have queued it already.
            live=db.get(Article,article_id)
            if live is None or live.confirmation_status != "queued" or live.wecom_sent:
                raise HTTPException(409, "文章状态已变化，请刷新")
        return {"code": 0, "data": {"id": article_id, "confirmation_status": "queued"}}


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
        "first_seen", "last_seen", "wecom_sent", "wecom_sent_at", "last_error",
        "confirmation_status", "confirmed_at"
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
        elif status in ("pending","queued"):
            stmt = stmt.where(Article.wecom_sent.is_not(True),Article.confirmation_status==status)
        elif status == "unsent":
            stmt = stmt.where(Article.wecom_sent.is_(False),Article.confirmation_status=="")
        elif status == "unknown":
            stmt = stmt.where(Article.wecom_sent.is_(None),Article.confirmation_status=="")
        total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        ordering = func.disclosure_timestamp(Article.disclosure) if engine.dialect.name == "sqlite" else Article.disclosure
        rows = db.scalars(stmt.order_by(ordering.desc().nullslast(), Article.id.desc())
            .offset((page - 1) * size).limit(size)).all()
        return {"code": 0, "data": {"list": [article_dict(row) for row in rows],
            "total": total, "page": page, "size": size}}
