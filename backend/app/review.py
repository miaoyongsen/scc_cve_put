"""Manual review only for unknown-severity CVE intelligence."""
from datetime import datetime, timezone
import re
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Integer, String, DateTime, ForeignKey, Boolean, select, delete, update, or_, func, inspect, text
from sqlalchemy.orm import Mapped, mapped_column, Session
from .core import Base, engine, auth, Vulnerability, RunRecord, serialize, log_run

class Review(Base):
    __tablename__="vulnerability_reviews"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    vulnerability_id: Mapped[int]=mapped_column(Integer,ForeignKey("vulnerabilities.id"),unique=True,index=True)
    status: Mapped[str]=mapped_column(String(20),default="pending",nullable=False)
    matched_keyword: Mapped[str]=mapped_column(String(200),default="")
    manual_fields: Mapped[bool]=mapped_column(Boolean,default=False,nullable=False)
    reviewed_at: Mapped[Optional[datetime]]=mapped_column(DateTime(timezone=True),nullable=True)

Base.metadata.create_all(engine)
if "manual_fields" not in {col["name"] for col in inspect(engine).get_columns("vulnerability_reviews")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE vulnerability_reviews ADD COLUMN manual_fields BOOLEAN NOT NULL DEFAULT 0"))

def has_unknown_pending_review(db, cve):
    """Whether this CVE is awaiting review solely because its severity was unknown."""
    if not cve:
        return False
    return db.scalar(
        select(Review.id).join(Vulnerability, Review.vulnerability_id == Vulnerability.id)
        .where(Vulnerability.cve == cve, Review.status == "pending",
               Review.matched_keyword == "等级未知")
    ) is not None

def resolve_unknown_reviews(cve):
    """Close unknown-severity reviews only after a confirmed high/critical delivery."""
    if not cve:
        return 0
    with Session(engine) as db:
        rows = db.scalars(
            select(Review).join(Vulnerability, Review.vulnerability_id == Vulnerability.id)
            .where(Vulnerability.cve == cve, Review.status == "pending",
                   Review.matched_keyword == "等级未知")
        ).all()
        for row in rows:
            row.status = "approved"
            row.reviewed_at = datetime.now(timezone.utc)
            vuln = db.get(Vulnerability, row.vulnerability_id)
            if vuln:
                vuln.pushed = True
        db.commit()
        return len(rows)
router=APIRouter(prefix="/api/v1/reviews",dependencies=[Depends(auth)])

@router.get("")
def pending_reviews():
    with Session(engine) as db:
        records=db.scalars(select(Review).join(Vulnerability,Review.vulnerability_id==Vulnerability.id).where(Review.status.in_(("pending","queued","rejected","recorded"))).order_by(Review.id.desc())).all()
        return {"code":0,"data":[{**serialize(db.get(Vulnerability,r.vulnerability_id)),"matched_keyword":r.matched_keyword,"review_status":r.status,"reviewed_at":r.reviewed_at} for r in records],"message":"success"}


# Keep the original list endpoint for existing clients. The monitoring UI uses
# bounded, server-side queries rather than loading all review/AI history.
REVIEW_QUEUE_STATUSES=("pending","queued","recorded","rejected")


def _review_counts(db):
    rows=db.execute(select(Review.status,func.count(Review.id))
        .join(Vulnerability,Review.vulnerability_id==Vulnerability.id)
        .where(Review.status.in_(REVIEW_QUEUE_STATUSES),
               Vulnerability.content_type=="vulnerability")
        .group_by(Review.status)).all()
    counts={status:0 for status in REVIEW_QUEUE_STATUSES}
    counts.update(dict(rows))
    return counts


@router.get("/counts")
def review_counts():
    with Session(engine) as db:
        return {"code":0,"data":_review_counts(db),"message":"success"}


def _review_query(status, ai_status, severity, ai_severity, q):
    from .review_ai import ReviewAIResult
    if status not in (*REVIEW_QUEUE_STATUSES,"all"):
        raise HTTPException(422,"Invalid review status")
    if ai_status not in ("all","analyzed","not_analyzed"):
        raise HTTPException(422,"Invalid AI status")
    if severity not in ("all","未知","严重","高危","中危","低危"):
        raise HTTPException(422,"Invalid severity")
    if ai_severity not in ("all","严重","高危","中危","低危","无危害","无法判断"):
        raise HTTPException(422,"Invalid AI severity")
    filters=[Review.status.in_(REVIEW_QUEUE_STATUSES),
             Vulnerability.content_type=="vulnerability"]
    if status!="all":filters.append(Review.status==status)
    if ai_status=="analyzed":filters.append(ReviewAIResult.id.is_not(None))
    elif ai_status=="not_analyzed":filters.append(ReviewAIResult.id.is_(None))
    if severity=="未知":
        filters.append(or_(Vulnerability.severity.in_(("","未知")),Vulnerability.severity.is_(None)))
    elif severity!="all":filters.append(Vulnerability.severity==severity)
    if ai_severity!="all":filters.append(ReviewAIResult.severity==ai_severity)
    if q.strip():
        term=q.strip().lower()
        # Review.matched_keyword is the review reason. The displayed tags are a JSON array.
        tags = func.json_each(func.coalesce(func.nullif(Vulnerability.matched_keywords, ""), "[]")).table_valued("value")
        keyword_match = (select(1).select_from(tags)
                         .where(func.lower(tags.c.value).contains(term, autoescape=True)).exists())
        columns = (Vulnerability.title, Vulnerability.cve, Review.matched_keyword, Vulnerability.source)
        filters.append(or_(keyword_match, *(func.lower(column).contains(term, autoescape=True)
                                            for column in columns)))

    def query(*columns):
        return (select(*columns).select_from(Review)
            .join(Vulnerability,Review.vulnerability_id==Vulnerability.id)
            .outerjoin(ReviewAIResult,ReviewAIResult.vulnerability_id==Vulnerability.id)
            .where(*filters))

    return query


@router.get("/export.xlsx")
def export_reviews(status:str="pending", ai_status:str="not_analyzed",
                   severity:str="all", ai_severity:str="all", q:str=""):
    from .core import RawCollectionItem
    from .review_ai import ReviewAIResult
    from .monitor_export import workbook_response

    query = _review_query(status, ai_status, severity, ai_severity, q)
    statement = query(Review, Vulnerability, ReviewAIResult).order_by(Review.id.desc())
    with Session(engine) as db:
        if engine.dialect.name == "sqlite":
            db.execute(text("BEGIN"))

        def records():
            for review, vuln, ai in db.execute(statement.execution_options(yield_per=200)):
                row = serialize(vuln)
                row.update(review_id=review.id, review_status=review.status,
                           reviewed_at=review.reviewed_at, matched_keyword=review.matched_keyword,
                           manual_fields=review.manual_fields,
                           ai_result=({column.name: getattr(ai, column.name)
                                       for column in ReviewAIResult.__table__.columns} if ai else None))
                yield row, [row]

        def snapshots():
            statement = select(RawCollectionItem).where(
                RawCollectionItem.content_type=="vulnerability"
            ).order_by(RawCollectionItem.id)
            yield from db.scalars(statement.execution_options(yield_per=200))

        return workbook_response(records(), snapshots(), reviews=True)


@router.get("/page")
def review_page(page:int=1,size:int=20,status:str="pending",
                ai_status:str="not_analyzed",severity:str="all",
                ai_severity:str="all",q:str=""):
    from .review_ai import ReviewAIResult
    import json
    page=max(page,1)
    size=min(max(size,1),500)
    query = _review_query(status, ai_status, severity, ai_severity, q)
    with Session(engine) as db:
        total=db.scalar(query(func.count(Review.id))) or 0
        page=min(page,max(1,(total+size-1)//size))
        # Only fields used by the queue, not raw descriptions or unrelated AI data.
        rows=db.execute(query(
            Vulnerability.id,Vulnerability.title,Vulnerability.cve,Vulnerability.severity,
            Vulnerability.source,Vulnerability.first_seen,Vulnerability.matched_keywords,
            Review.status,Review.matched_keyword,Review.reviewed_at,
            ReviewAIResult.id.label("ai_id"),ReviewAIResult.severity.label("ai_grade"),
            ReviewAIResult.evidence_url,ReviewAIResult.verification,ReviewAIResult.last_updated
        ).order_by(Review.id.desc()).offset((page-1)*size).limit(size)).all()
        items=[]
        for row in rows:
            items.append({"id":row.id,"title":row.title,"cve":row.cve,"severity":row.severity,
                "from":row.source,"first_seen":row.first_seen,
                "matched_keywords":json.loads(row.matched_keywords or "[]"),
                "review_status":row.status,"matched_keyword":row.matched_keyword,
                "reviewed_at":row.reviewed_at,
                "ai_result":({"severity":row.ai_grade,"evidence_url":row.evidence_url,
                    "verification":row.verification,"last_updated":row.last_updated or ""}
                    if row.ai_id is not None else None)})
        return {"code":0,"data":{"list":items,"total":total,"page":page,"size":size,
            "counts":_review_counts(db)},"message":"success"}


class PendingDeleteInput(BaseModel):
    ids: list[int] = Field(..., min_items=1, max_items=500)


def _delete_pending_records(ids: list[int]):
    """Permanently delete selected pending items and every source of each selected CVE.

    The operation is transactional. An item without CVE deletes only its own
    vulnerability. Collection-run summary history is intentionally preserved.
    """
    from .crawler import CrawlerFinding
    from .ai_config import AIAnalysis
    import hashlib
    unique_ids=set(ids)
    with Session(engine) as db:
        selected=db.scalars(
            select(Vulnerability).join(Review,Review.vulnerability_id==Vulnerability.id)
            .where(Vulnerability.id.in_(unique_ids),Review.status=="pending")
        ).all()
        if len(selected)!=len(unique_ids):
            raise HTTPException(409,"所选记录含已处理或不存在的待审核项目，请刷新后重试")
        cves={row.cve.strip().upper() for row in selected if row.cve and row.cve.strip()}
        conditions=[Vulnerability.id.in_(unique_ids)]
        if cves:
            conditions.append(Vulnerability.cve.in_(cves))
        affected=db.scalars(select(Vulnerability).where(or_(*conditions))).all()
        affected_ids=[row.id for row in affected]
        affected_keys={row.key for row in affected}
        affected_urls=set()
        for row in affected:
            try:
                import json
                affected_urls.update(str(u) for u in json.loads(row.references or "[]") if u)
            except (TypeError,ValueError):
                pass

        # Delete raw crawler findings by both CVE and exact source-key matching;
        # without a CVE, do not broaden the deletion to unrelated records.
        raw_ids=[]
        for finding in db.scalars(select(CrawlerFinding)).all():
            fingerprint=hashlib.sha256(
                ("crawler:"+str(finding.script_id)+":"+finding.url).encode()
            ).hexdigest()
            if (finding.cve and finding.cve.strip().upper() in cves) or fingerprint in affected_keys:
                raw_ids.append(finding.id)
        if raw_ids:
            db.execute(delete(CrawlerFinding).where(CrawlerFinding.id.in_(raw_ids)))

        # Clear associated AI results and review records before the vulnerable rows.
        db.execute(delete(AIAnalysis).where(AIAnalysis.vuln_key.in_(affected_keys)))
        from .review_ai import ReviewAIResult
        db.execute(delete(ReviewAIResult).where(ReviewAIResult.vulnerability_id.in_(affected_ids)))
        deleted_reviews=db.execute(delete(Review).where(Review.vulnerability_id.in_(affected_ids))).rowcount
        # Keep run/collection audit history unchanged; these events describe past work.
        deleted_vulnerabilities=db.execute(
            delete(Vulnerability).where(Vulnerability.id.in_(affected_ids))
        ).rowcount
        db.commit()
        return {
            "selected":len(selected),
            "deleted_reviews":deleted_reviews,
            "deleted_vulnerabilities":deleted_vulnerabilities,
            "deleted_crawler_findings":len(raw_ids),
            "cves":sorted(cves),
        }


class BulkRecordInput(BaseModel):
    ids: list[int]=Field(...,min_length=1,max_length=500)


@router.post("/bulk-record")
def bulk_record_only(body: BulkRecordInput):
    """Archive selected pending reviews in vulnerability monitoring without delivery.

    'recorded' is distinct from 'approved' or 'queued'; final sender rejects
    these CVEs even when new RSS/Python sources are collected later.
    """
    ids=list(dict.fromkeys(body.ids))
    with Session(engine) as db:
        rows=db.execute(select(Review,Vulnerability)
            .join(Vulnerability,Review.vulnerability_id==Vulnerability.id)
            .where(Vulnerability.id.in_(ids))).all()
        if len(rows)!=len(ids) or any(review.status!="pending" for review,_ in rows):
            raise HTTPException(409,"选中内容含非待审核或不存在的记录，请刷新后重试")
        now=datetime.now(timezone.utc)
        for review,vuln in rows:
            review.status="recorded"
            review.reviewed_at=now
            # This is an archive-only operation: never claim a successful push.
            # Keep vuln.wecom_sent and vuln.pushed unchanged.
        db.commit()
        items=[serialize(vuln) for _,vuln in rows]
    for item in items:
        log_run(item,"review","仅记录不推送","人工批量记录至漏洞监控，禁止自动推送")
    return {"code":0,"data":{"recorded":len(items),"reviewed_at":now},"message":"已记录到漏洞监控，未发送"}


@router.post("/bulk-delete")
def bulk_delete_pending(body: PendingDeleteInput):
    return {"code":0,"data":_delete_pending_records(body.ids),"message":"deleted"}


@router.delete("/{vulnerability_id}")
def delete_pending(vulnerability_id:int):
    return {"code":0,"data":_delete_pending_records([vulnerability_id]),"message":"deleted"}


VALID_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
VALID_SEVERITIES = {"严重", "高危", "中危", "低危", "未知"}


class ReviewEditInput(BaseModel):
    cve: str = Field(default="", max_length=40)
    severity: str = Field(default="未知", max_length=20)


def _validate_review_fields(cve: str, severity: str, complete: bool = False):
    code=(cve or "").strip().upper()
    if code and not VALID_CVE.fullmatch(code):
        raise HTTPException(422, "CVE 编号格式错误，请使用 CVE-2026-12345 格式")
    if severity not in VALID_SEVERITIES:
        raise HTTPException(422, "危害等级不合法")
    if not complete and not (code or severity != "未知"):
        raise HTTPException(422, "请填写有效 CVE 编号或选择非未知危害等级，至少满足一项")
    if complete and (not code or severity not in ("严重","高危")):
        raise HTTPException(422, "确认推送必须有有效 CVE 编号，且危害等级只能为严重或高危")
    return code


def _check_cve_unique(db, cve: str, exclude_id: int):
    if cve:
        existing=db.scalar(select(Vulnerability.id).where(
            func.upper(Vulnerability.cve)==cve, Vulnerability.id!=exclude_id
        ).limit(1))
        if existing is not None:
            raise HTTPException(409, "CVE 已存在于数据库中，不能重复保存")


@router.patch("/{vulnerability_id}")
def edit_pending(vulnerability_id: int, body: ReviewEditInput):
    cve=_validate_review_fields(body.cve, body.severity)
    with Session(engine) as db:
        review=db.scalar(select(Review).where(Review.vulnerability_id==vulnerability_id))
        if not review or review.status!="pending":
            raise HTTPException(409, "该记录不是待审核状态，请刷新列表")
        vuln=db.get(Vulnerability,vulnerability_id)
        if not vuln:
            raise HTTPException(404, "漏洞记录不存在")
        # Preserve separate source records. Delivery deduplication is final-stage only.
        vuln.cve=cve
        vuln.severity=body.severity
        review.manual_fields=True
        db.commit()
        return {"code":0,"data":{"id":vuln.id,"cve":vuln.cve,
            "severity":vuln.severity,"ready":bool(cve and vuln.severity in ("严重","高危"))},
            "message":"saved"}


def confirm_queued_delivery(items):
    """Complete only reviews whose exact vulnerability records were delivered."""
    keys={str(item.get("key") or "") for item in items if item.get("key")}
    if not keys:
        return 0
    with Session(engine) as db:
        rows=db.scalars(
            select(Review).join(Vulnerability,Review.vulnerability_id==Vulnerability.id)
            .where(Review.status=="queued",Vulnerability.key.in_(keys),
                   Vulnerability.severity.in_(("严重","高危")))
        ).all()
        for review in rows:
            review.status="approved"
            review.reviewed_at=datetime.now(timezone.utc)
            vuln=db.get(Vulnerability,review.vulnerability_id)
            if vuln:
                vuln.pushed=True
        db.commit()
        return len(rows)


def _approve_pending(db, vulnerability_id, now):
    """Apply the same validation and delivery deduplication to both approve paths."""
    review=db.scalar(select(Review).where(Review.vulnerability_id==vulnerability_id))
    if not review or review.status!="pending":
        raise HTTPException(409,"该记录不是待审核状态")
    vuln=db.get(Vulnerability,vulnerability_id)
    if not vuln:
        raise HTTPException(404,"Vulnerability not found")
    _validate_review_fields(vuln.cve,vuln.severity,complete=True)
    from .notifications import already_delivered
    duplicate=already_delivered(db,vuln.cve)
    review.status="approved" if duplicate else "queued"
    review.reviewed_at=now
    return vuln, {"id":vulnerability_id,"status":review.status,
        "reviewed_at":now,"duplicate":duplicate}


def _log_approval(item, result):
    if result["duplicate"]:
        log_run(item,"review","重复跳过","重复 CVE，历史已推送")
    else:
        log_run(item,"review","等待合并推送","人工审核已确认，等待下一次正常采集合并推送")


class BulkApproveInput(BaseModel):
    ids: list[int]=Field(...,min_length=1,max_length=500)


@router.post("/bulk-approve")
def bulk_approve(body: BulkApproveInput):
    """Queue eligible selected reviews in one transaction, never send immediately."""
    from .notifications import cve_delivery_guard
    ids=list(dict.fromkeys(body.ids))
    results=[]
    skipped=[]
    with cve_delivery_guard(), Session(engine) as db:
        now=datetime.now(timezone.utc)
        for vulnerability_id in ids:
            try:
                vuln,result=_approve_pending(db,vulnerability_id,now)
                results.append((vuln,result))
            except HTTPException as exc:
                skipped.append({"id":vulnerability_id,"reason":exc.detail})
        db.commit()
        completed=[(serialize(vuln),result) for vuln,result in results]
    for item,result in completed:
        _log_approval(item,result)
    return {"code":0,"data":{"queued":sum(r["status"]=="queued" for _,r in completed),
        "duplicates":sum(r["duplicate"] for _,r in completed),
        "updated":[r for _,r in completed],"skipped":skipped},
        "message":"processed"}


@router.post("/{vulnerability_id}/approve")
def approve(vulnerability_id:int):
    """Confirm approval only; deliver on the next regular digest flush."""
    from .notifications import cve_delivery_guard
    with cve_delivery_guard(), Session(engine) as db:
        vuln,result=_approve_pending(db,vulnerability_id,datetime.now(timezone.utc))
        db.commit()
        item=serialize(vuln)
    _log_approval(item,result)
    return {"code":0,"message":"该 CVE 历史已推送，不再重复推送" if result["duplicate"] else "queued for next collection",
        "data":result}


class BulkRejectInput(BaseModel):
    ids: list[int] = Field(..., min_length=1, max_length=500)


def _reject_pending(ids):
    # Review decisions apply to the selected source records, not every matching CVE.
    ids = list(dict.fromkeys(ids))
    now = datetime.now(timezone.utc)
    with Session(engine) as db, db.begin():
        result = db.execute(update(Review).where(
            Review.vulnerability_id.in_(ids), Review.status == "pending"
        ).values(status="rejected", reviewed_at=now))
        if result.rowcount != len(ids):
            raise HTTPException(409, "选中内容含非待审核或不存在的记录，请刷新后重试")
    return [{"id": ident, "status": "rejected", "reviewed_at": now} for ident in ids]


@router.post("/bulk-reject")
def bulk_reject(body: BulkRejectInput):
    items = _reject_pending(body.ids)
    return {"code": 0, "message": "已忽略", "data": {"rejected": len(items), "items": items}}


@router.post("/{vulnerability_id}/reject")
def reject(vulnerability_id:int):
    return {"code": 0, "message": "rejected", "data": _reject_pending([vulnerability_id])[0]}
