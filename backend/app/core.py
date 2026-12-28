"""Python CVE API and persistence. Provider adapters are intentionally pending parity verification."""
import os
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Optional
from fastapi import FastAPI, Header, HTTPException, Depends
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pathlib import Path
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, Text, Boolean, DateTime, Integer, select, func, or_, event, case
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, Session, with_loader_criteria

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./cve.db")
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False, "timeout": 30}
    if DATABASE_URL.startswith("sqlite") else {},
)

if engine.dialect.name == "sqlite":
    @event.listens_for(engine, "connect")
    def _configure_sqlite_connection(dbapi_connection, connection_record):
        # Keep short write contention from becoming an immediate monitor failure.
        dbapi_connection.execute("PRAGMA busy_timeout=30000")


def _disclosure_timestamp(value):
    """Normalize RSS RFC2822 dates and ISO8601 dates for reliable sorting."""
    if not value:
        return None
    value = str(value).strip()
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            parsed = parsedate_to_datetime(value)
        except (ValueError, TypeError, IndexError, OverflowError):
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


if engine.dialect.name == "sqlite":
    @event.listens_for(engine, "connect")
    def _register_disclosure_timestamp(dbapi_connection, connection_record):
        dbapi_connection.create_function("disclosure_timestamp", 1, _disclosure_timestamp, deterministic=True)

    # WAL allows reads alongside writes; do not alter SCC_TT's source database.
    # Enabling WAL is idempotent and performed before application tables load.
    try:
        with engine.connect() as connection:
            mode = connection.exec_driver_sql("PRAGMA journal_mode=WAL").scalar()
            if str(mode).lower() != "wal":
                import logging
                logging.getLogger(__name__).warning(
                    "SQLite WAL was not enabled (journal_mode=%s)", mode
                )
    except Exception:
        # A concurrently busy DB must not prevent the API from starting.
        import logging
        logging.getLogger(__name__).exception(
            "Could not switch SQLite to WAL on startup; busy timeout remains enabled"
        )

class Base(DeclarativeBase): pass
class CVEDigestQueue(Base):
    """Durable FIFO for the next normal CVE digest, separate from articles."""
    __tablename__ = "cve_digest_queue"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    identity: Mapped[str] = mapped_column(String(340), unique=True, index=True)
    cve: Mapped[str] = mapped_column(String(40), default="", index=True)
    vuln_key: Mapped[str] = mapped_column(String(300), default="", index=True)
    item_json: Mapped[str] = mapped_column(Text)
    message: Mapped[str] = mapped_column(Text)
    approval: Mapped[bool] = mapped_column(Boolean, default=False)

class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(300), unique=True, index=True)
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="")
    cve: Mapped[str] = mapped_column(String(40), default="", index=True)
    disclosure: Mapped[str] = mapped_column(String(20), default="")
    solutions: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[str] = mapped_column(Text, default="[]")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    github_search: Mapped[str] = mapped_column(Text, default="[]")
    source: Mapped[str] = mapped_column("from", String(100), default="")
    reason: Mapped[str] = mapped_column(Text, default="[]")
    matched_keywords: Mapped[str] = mapped_column(Text, default="[]")
    pushed: Mapped[bool] = mapped_column(Boolean, default=False)
    # True only after the WeCom webhook confirms delivery; NULL for legacy rows.
    wecom_sent: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True, default=False)
    wecom_sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    content_type: Mapped[str] = mapped_column(String(30), default="vulnerability", nullable=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

# Archived article rows in the legacy table are intentionally kept unchanged.
# Apply the CVE-only scope centrally to ORM reads, updates and deletes.
@event.listens_for(Session, "do_orm_execute")
def _scope_cve_records(state):
    if state.is_select or state.is_update or state.is_delete:
        state.statement = state.statement.options(with_loader_criteria(
            Vulnerability, lambda cls: cls.content_type == "vulnerability",
            include_aliases=True,
        ))


class Article(Base):
    """Independent article records; CVE/severity are source metadata only."""
    __tablename__ = "security_articles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key: Mapped[str] = mapped_column(String(300), unique=True, index=True)
    legacy_vulnerability_id: Mapped[Optional[int]] = mapped_column(Integer, unique=True, nullable=True)
    title: Mapped[str] = mapped_column(String(500))
    url: Mapped[str] = mapped_column(Text, default="", index=True)
    description: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(100), default="", index=True)
    disclosure: Mapped[str] = mapped_column(Text, default="")
    cve: Mapped[str] = mapped_column(String(40), default="")
    severity: Mapped[str] = mapped_column(String(20), default="")
    solutions: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[str] = mapped_column(Text, default="[]")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    wecom_sent: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True, default=False)
    wecom_sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_error: Mapped[str] = mapped_column(Text, default="")
    confirmation_status: Mapped[str] = mapped_column(String(20), default="", nullable=False)
    confirmed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class RunRecord(Base):
    __tablename__="run_records"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    created_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
    source: Mapped[str]=mapped_column(String(120),default="")
    title: Mapped[str]=mapped_column(String(500),default="")
    cve: Mapped[str]=mapped_column(String(50),default="")
    tier: Mapped[str]=mapped_column(String(30),default="")
    status: Mapped[str]=mapped_column(String(30),default="")
    detail: Mapped[str]=mapped_column(Text,default="")
    url: Mapped[str]=mapped_column(Text,default="")
    run_id: Mapped[int]=mapped_column(Integer,nullable=True,index=True)

class FilteredCVEHistory(Base):
    """Persistent negative whitelist evidence; independent of rotating run logs."""
    __tablename__="filtered_cve_history"
    cve: Mapped[str]=mapped_column(String(50),primary_key=True)
    title: Mapped[str]=mapped_column(Text,nullable=False)
    severity: Mapped[str]=mapped_column(String(20),nullable=False)
    source: Mapped[str]=mapped_column(String(120),nullable=False)
    source_url: Mapped[str]=mapped_column(Text,default="")
    recorded_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))


class RawCollectionItem(Base):
    """One parsed upstream item before keyword, severity and time filters."""
    __tablename__="raw_collection_items"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    run_id: Mapped[int]=mapped_column(Integer,index=True,nullable=False)
    source: Mapped[str]=mapped_column(String(120),default="")
    source_type: Mapped[str]=mapped_column(String(20),default="")
    content_type: Mapped[str]=mapped_column(String(30),default="vulnerability")
    title: Mapped[str]=mapped_column(Text,default="")
    cve: Mapped[str]=mapped_column(Text,default="")
    severity: Mapped[str]=mapped_column(String(30),default="")
    original_severity: Mapped[str]=mapped_column(String(30),default="")
    disclosure: Mapped[str]=mapped_column(Text,default="")
    url: Mapped[str]=mapped_column(Text,default="")
    description: Mapped[str]=mapped_column(Text,default="")
    solutions: Mapped[str]=mapped_column(Text,default="")
    payload: Mapped[str]=mapped_column(Text,default="{}")
    outcome: Mapped[str]=mapped_column(String(80),default="未处理")
    reason: Mapped[str]=mapped_column(Text,default="")


class CollectionRun(Base):
    __tablename__="collection_runs"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    started_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))
    ended_at: Mapped[datetime]=mapped_column(DateTime(timezone=True),nullable=True)
    mode: Mapped[str]=mapped_column(String(30),default="")
    status: Mapped[str]=mapped_column(String(30),default="running")
    summary: Mapped[str]=mapped_column(Text,default="{}")

from contextvars import ContextVar
_active_run=ContextVar("collection_run_id",default=None)

def record_raw_item(item, source_type="", content_type="vulnerability", run_id=None):
    """Persist each parsed upstream result before any eligibility filters.

    A separate session makes these audit snapshots durable even when a source
    later fails, or the normal vulnerability upsert is rejected.
    """
    import json
    active_id=run_id if run_id is not None else _active_run.get()
    if active_id is None:
        return None
    refs=item.get("references") or []
    url=item.get("url") or (refs[0] if isinstance(refs,list) and refs else "")
    cve=item.get("cve") or ""
    original_severity=str(item.get("severity") or "未知")
    with Session(engine) as db:
        row=RawCollectionItem(
            run_id=active_id,
            source=str(item.get("from") or item.get("source") or "")[:120],
            source_type=source_type,
            content_type=content_type,
            title=str(item.get("title") or ""),
            cve=", ".join(map(str,cve)) if isinstance(cve,list) else str(cve),
            severity=original_severity,original_severity=original_severity,
            disclosure=str(item.get("disclosure") or ""),
            url=str(url or ""),
            description=str(item.get("description") or ""),
            solutions=str(item.get("solutions") or ""),
            payload=json.dumps(item,ensure_ascii=False,default=str),
        )
        db.add(row)
        db.commit()
        return row.id


def update_raw_item(record_id, *, severity=None, outcome=None, reason=None):
    if record_id is None:
        return
    with Session(engine) as db:
        row=db.get(RawCollectionItem,record_id)
        if row is None:
            return
        if severity is not None:row.severity=str(severity)
        if outcome is not None:row.outcome=str(outcome)[:80]
        if reason is not None:row.reason=str(reason)
        db.commit()


def begin_run(mode):
    with Session(engine) as db:
        row=CollectionRun(mode=mode)
        db.add(row);db.commit();db.refresh(row)
        return row.id

# Only independent Python crawler run histories are subject to the 20-run cap.
# RSS, combined RSS+Python and vulnerability/article scheduled collection runs
# are intentionally retained for audit and historical pagination.
CRAWLER_RUN_HISTORY_LIMIT=20
CRAWLER_RUN_MODES=("Python 爬虫","全部 Python 爬虫")


def prune_collection_run_history(keep=CRAWLER_RUN_HISTORY_LIMIT):
    """Remove oldest *standalone Python crawler* runs and their event records.

    Never delete RSS or unified collection runs. Do not delete vulnerability
    findings, crawler scripts, review data or independent event records.
    """
    from sqlalchemy import delete
    with Session(engine) as db:
        expired_ids=db.scalars(
            select(CollectionRun.id)
            .where(
                CollectionRun.ended_at.is_not(None),
                CollectionRun.status!="running",
                CollectionRun.mode.in_(CRAWLER_RUN_MODES),
            )
            .order_by(CollectionRun.id.desc())
            .offset(keep)
        ).all()
        count=0
        for pos in range(0,len(expired_ids),300):
            ids=expired_ids[pos:pos+300]
            db.execute(delete(RunRecord).where(RunRecord.run_id.in_(ids)))
            db.execute(delete(RawCollectionItem).where(RawCollectionItem.run_id.in_(ids)))
            count+=db.execute(delete(CollectionRun).where(CollectionRun.id.in_(ids))).rowcount or 0
        db.commit()
        return count


def finish_run(run_id,status,summary):
    import json
    import logging
    mode="采集任务"
    with Session(engine) as db:
        row=db.get(CollectionRun,run_id)
        if row:
            mode=row.mode
            row.ended_at=datetime.now(timezone.utc)
            row.status=status
            row.summary=json.dumps(summary,ensure_ascii=False,default=str)
            db.commit()
    try:
        prune_collection_run_history()
    except Exception:
        logging.getLogger(__name__).exception("Failed to prune old collection run history")
    logging.getLogger(__name__).info("collection_run_event %s",json.dumps({
        "event":"collection_run_finished","run_id":run_id,"status":status,
        "items":summary.get("items",0),"new":summary.get("new",0),
        "notifications":summary.get("notifications",0),
        "errors":len(summary.get("errors") or []),
        "sources":summary.get("sources",0)
    },ensure_ascii=False,default=str))
    if status in ("失败","部分失败"):
        try:
            from .error_alert import alert_run_errors
            alert_run_errors(mode,status,summary)
        except Exception:
            import logging
            logging.getLogger(__name__).exception("Error alert processing failed")

def log_run(item,tier,status,detail="",run_id=None):
    import logging
    try:
        refs=item.get("references") or []
        url=item.get("url") or (refs[0] if isinstance(refs,list) and refs else "")
        active_run_id=run_id if run_id is not None else _active_run.get()
        with Session(engine) as db:
            db.add(RunRecord(source=str(item.get("from") or item.get("source") or "")[:120],
                title=str(item.get("title") or "")[:500],cve=str(item.get("cve") or "")[:50],
                tier=tier,status=status,detail=str(detail)[:2000],url=str(url)[:2000],run_id=active_run_id))
            db.commit()
    except Exception:
        logging.getLogger(__name__).exception("Failed to save run history")

Base.metadata.create_all(engine)
from sqlalchemy import inspect, text
if "matched_keywords" not in {c["name"] for c in inspect(engine).get_columns("vulnerabilities")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN matched_keywords TEXT NOT NULL DEFAULT '[]'"))
if "wecom_sent_at" not in {c["name"] for c in inspect(engine).get_columns("vulnerabilities")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN wecom_sent_at DATETIME"))
if "wecom_sent" not in {c["name"] for c in inspect(engine).get_columns("vulnerabilities")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN wecom_sent BOOLEAN"))
if "run_id" not in {c["name"] for c in inspect(engine).get_columns("run_records")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE run_records ADD COLUMN run_id INTEGER"))
if "content_type" not in {c["name"] for c in inspect(engine).get_columns("vulnerabilities")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN content_type VARCHAR(30) NOT NULL DEFAULT 'vulnerability'"))
app = FastAPI(title="SCC CVE Push", version="0.1.0")

def auth(authorization: Optional[str] = Header(None)):
    expected = os.getenv("API_TOKEN")
    if not expected or authorization != "Bearer " + expected:
        raise HTTPException(401, "Unauthorized")

def serialize(v):
    import json
    return {**{k: getattr(v, k) for k in ("id","key","title","description","severity","cve","disclosure","solutions","pushed","wecom_sent","wecom_sent_at","content_type","first_seen","last_seen")}, "from":v.source, **{k:json.loads(getattr(v,k) or "[]") for k in ("references","tags","github_search","reason","matched_keywords")}}




@app.get("/api/v1/database/stats",dependencies=[Depends(auth)])
def database_stats():
    from .db_archive import stats
    return {"code":0,"data":stats()}

@app.post("/api/v1/database/archive",dependencies=[Depends(auth)])
def database_archive():
    from .db_archive import archive_logs
    return {"code":0,"data":archive_logs()}

def _run_metrics(db,run_ids):
    """Raw pre-filter snapshots give one auditable decision per source item."""
    if not run_ids:
        return {}
    rows=db.execute(select(RawCollectionItem.run_id,RawCollectionItem.outcome,func.count())
        .where(RawCollectionItem.run_id.in_(run_ids))
        .group_by(RawCollectionItem.run_id,RawCollectionItem.outcome)).all()
    result={}
    for rid,outcome,count in rows:
        m=result.setdefault(rid,{"collected":0,"filtered":0,"accepted":0,"unclassified":0,
            "filtered_reasons":{},"outcomes":{}})
        outcome=str(outcome or "未处理")
        m["collected"]+=count
        m["outcomes"][outcome]=m["outcomes"].get(outcome,0)+count
        is_filtered=(outcome.startswith("过滤") or outcome in (
            "时间缺失，跳过","超出24小时，跳过","发布时间异常，跳过","发布时间无效，跳过"))
        if is_filtered:
            m["filtered"]+=count
            m["filtered_reasons"][outcome]=m["filtered_reasons"].get(outcome,0)+count
        elif outcome=="未处理":
            m["unclassified"]+=count
        else:
            m["accepted"]+=count
    return result


def _summary_metrics(summary,metrics):
    """Fallback for older runs without raw snapshots; never invent a breakdown."""
    if metrics is not None:
        return metrics
    details=summary.get("details") or []
    total=summary.get("items")
    if total is None:
        total=sum(x.get("items",x.get("count",0)) or 0 for x in details)
    filtered=sum((x.get("filtered") if x.get("filtered") is not None else
        sum(x.get(k,0) or 0 for k in
            ("filtered_severity","filtered_date","filtered_keyword","filtered_rule","missing_date","filtered_history")))
        for x in details)
    return {"collected":total,"filtered":filtered,"accepted":max(0,total-filtered),
        "unclassified":0,"filtered_reasons":{},"outcomes":{},"historical_estimate":True}


@app.get("/api/v1/collection-runs",dependencies=[Depends(auth)])
def collection_runs(page:int=1,size:int=20):
    import json
    page=max(1,page);size=min(100,max(1,size))
    with Session(engine) as db:
        total=db.scalar(select(func.count()).select_from(CollectionRun))
        runs=db.scalars(select(CollectionRun).order_by(CollectionRun.id.desc()).offset((page-1)*size).limit(size)).all()
        ids=[row.id for row in runs]
        counts=_run_metrics(db,ids)
        entries=[]
        for r in runs:
            summary=json.loads(r.summary or "{}")
            metrics=_summary_metrics(summary,counts.get(r.id))
            # Avoid shipping hundreds of source events and duplicate titles in every list row.
            compact={k:v for k,v in summary.items() if k!="details"}
            compact["details"]=[{k:v for k,v in d.items() if k not in
                ("duplicates","pushed","pending","events","stderr")} for d in summary.get("details") or []]
            entries.append({"id":r.id,"started_at":r.started_at,"ended_at":r.ended_at,
                "mode":r.mode,"status":r.status,"summary":compact,
                "raw_count":metrics["collected"] if r.id in counts else 0,
                "metrics":metrics})
        return {"code":0,"data":{"total":total,"page":page,"list":entries}}


@app.get("/api/v1/collection-runs/{run_id}/raw.xlsx",dependencies=[Depends(auth)])
def download_collection_raw_xlsx(run_id:int):
    from .raw_export import build_raw_collection_xlsx
    from fastapi.responses import StreamingResponse
    import io
    with Session(engine) as db:
        run=db.get(CollectionRun,run_id)
        if run is None:
            raise HTTPException(404,"运行记录不存在")
        count=db.scalar(select(func.count()).select_from(RawCollectionItem).where(RawCollectionItem.run_id==run_id)) or 0
        if count==0:
            raise HTTPException(404,"本次运行没有保存原始采集数据（历史记录无法回溯）")
        raw_rows=db.scalars(select(RawCollectionItem).where(
            RawCollectionItem.run_id==run_id).order_by(RawCollectionItem.id)).all()
        result=build_raw_collection_xlsx(raw_rows,run_id,run.mode)
    return StreamingResponse(io.BytesIO(result),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition":f'attachment; filename="collection_raw_{run_id}.xlsx"',
                 "Cache-Control":"no-store"})


@app.get("/api/v1/collection-runs/{run_id}",dependencies=[Depends(auth)])
def collection_run_detail(run_id:int,item_page:int=1,item_size:int=20):
    import json
    item_page=max(1,item_page)
    item_size=min(100,max(1,item_size))
    with Session(engine) as db:
        r=db.get(CollectionRun,run_id)
        if not r:raise HTTPException(404,"运行记录不存在")
        summary=json.loads(r.summary or "{}")
        metrics=_summary_metrics(summary,_run_metrics(db,[run_id]).get(run_id))
        # Use the same event pagination for large RSS/Python runs, rather than
        # fetching every log row before opening the dialog.
        article_events=[event for source in summary.get("details") or []
            for event in source.get("events") or []]
        if article_events:
            query=select(RunRecord).where(RunRecord.run_id==run_id,RunRecord.tier!="article")
        else:
            query=select(RunRecord).where(RunRecord.run_id==run_id)
        log_count=db.scalar(select(func.count()).select_from(query.subquery())) or 0
        event_total=log_count+len(article_events)
        start=(item_page-1)*item_size
        stop=start+item_size
        log_offset=min(start,log_count)
        log_limit=max(0,min(stop,log_count)-log_offset)
        rows=(db.scalars(query.order_by(RunRecord.id).offset(log_offset).limit(log_limit)).all()
              if log_limit else [])
        items=[{"id":x.id,"source":x.source,"title":x.title,"cve":x.cve,
            "tier":x.tier,"status":x.status,"detail":x.detail,"url":x.url} for x in rows]
        if stop>log_count:
            items.extend(article_events[max(0,start-log_count):max(0,stop-log_count)])
        return {"code":0,"data":{"id":r.id,"started_at":r.started_at,"ended_at":r.ended_at,
            "mode":r.mode,"status":r.status,"summary":summary,"metrics":metrics,
            "items":items,"item_total":event_total,"item_page":item_page,"item_size":item_size}}

@app.get("/api/v1/run-records", dependencies=[Depends(auth)])
def list_run_records(page:int=1,size:int=30,tier:str="",status:str="",q:str=""):
    page=max(page,1);size=min(max(size,1),100)
    with Session(engine) as db:
        stmt=select(RunRecord)
        if tier:stmt=stmt.where(RunRecord.tier==tier)
        if status:stmt=stmt.where(RunRecord.status==status)
        if q:stmt=stmt.where(or_(RunRecord.title.contains(q),RunRecord.cve.contains(q),RunRecord.source.contains(q)))
        total=db.scalar(select(func.count()).select_from(stmt.subquery()))
        rows=db.scalars(stmt.order_by(RunRecord.id.desc()).offset((page-1)*size).limit(size)).all()
        return {"code":0,"data":{"total":total,"page":page,"size":size,"list":[{
            "id":x.id,"created_at":x.created_at,"source":x.source,"title":x.title,
            "cve":x.cve,"tier":x.tier,"status":x.status,"detail":x.detail,"url":x.url} for x in rows]}}

def visible_monitor_records():
    from .review import Review
    # Review workflow and monitoring are distinct:
    # - recorded: explicitly archived without a send
    # - approved: visible only when this exact record has confirmed WeCom delivery
    # Pending/queued/rejected and duplicate-only approvals are never monitoring rows.
    hidden_ids=select(Review.vulnerability_id).join(
        Vulnerability,Review.vulnerability_id==Vulnerability.id
    ).where(
        (Review.status!="recorded") &
        ((Review.status!="approved") | (Vulnerability.wecom_sent.is_not(True)))
    )
    return select(Vulnerability).where(Vulnerability.content_type=="vulnerability", ~Vulnerability.id.in_(hidden_ids))


def _monitor_query(severity, source, q, grouped, sort_by, sort_order, wecom_sent):
    sortable={"disclosure":Vulnerability.disclosure,"first_seen":Vulnerability.first_seen,"last_seen":Vulnerability.last_seen,"severity":Vulnerability.severity,"title":Vulnerability.title,"cve":Vulnerability.cve,"source":Vulnerability.source}
    sort_column=sortable.get(sort_by,Vulnerability.disclosure)
    sort_order="asc" if sort_order=="asc" else "desc"
    # SQLite stores disclosure as text; date/time ISO strings can be sorted chronologically.
    if sort_by=="disclosure":
        sort_column=(func.disclosure_timestamp(Vulnerability.disclosure)
                     if engine.dialect.name=="sqlite" else Vulnerability.disclosure)
    ordering=(sort_column.asc() if sort_order=="asc" else sort_column.desc()).nullslast()
    stmt=visible_monitor_records()
    visible = stmt
    group_key=case((Vulnerability.cve!="",func.upper(Vulnerability.cve)),else_=func.concat("ID-",Vulnerability.id)) if engine.dialect.name!="sqlite" else case((Vulnerability.cve!="",func.upper(Vulnerability.cve)),else_=("ID-" + func.cast(Vulnerability.id,String)))
    if wecom_sent is not None:
        if grouped:
            sent_groups = visible.with_only_columns(group_key).where(Vulnerability.wecom_sent.is_(True))
            delivered = group_key.in_(sent_groups)
        else:
            delivered = Vulnerability.wecom_sent.is_(True)
        stmt = stmt.where(delivered if wecom_sent else ~delivered)
    if severity:
        levels=[v for v in severity.split(",") if v in ("严重","高危","中危","低危","未知")]
        if levels:stmt=stmt.where(Vulnerability.severity.in_(levels))
    if source: stmt=stmt.where(Vulnerability.source==source)
    if q:
        like=f"%{q}%"
        stmt=stmt.where(or_(Vulnerability.title.like(like),Vulnerability.cve.like(like),Vulnerability.key.like(like)))
    if grouped:
        # Group across the entire filtered result, not merely the current page.
        # The earliest first_seen record is the parent; CVE-less items stay separate.
        ranked=select(
            Vulnerability.id.label("vid"),
            func.row_number().over(partition_by=group_key,order_by=(Vulnerability.first_seen.asc(),Vulnerability.id.asc())).label("rn"),
            func.count().over(partition_by=group_key).label("group_count"),
            func.sum(case(
                (Vulnerability.wecom_sent.is_(True), 1),else_=0
            )).over(partition_by=group_key).label("group_sent_count"),
            func.max(case((Vulnerability.wecom_sent.is_(True),Vulnerability.wecom_sent_at),else_=None)).over(partition_by=group_key).label("group_sent_at")
        )
        # Apply search filters to the grouping result, keeping all matching sources.
        ranked=ranked.where(*stmt._where_criteria).subquery()
        parents=select(Vulnerability,ranked.c.group_count,ranked.c.group_sent_count,ranked.c.group_sent_at).join(ranked,Vulnerability.id==ranked.c.vid).where(ranked.c.rn==1)
        return parents, ordering, visible, stmt
    return stmt, ordering, visible, stmt


def _monitor_groups(db, records, visible, stmt):
    # Merge recorded matches across visible source records for each CVE.
    # Never recompute from today's keyword configuration for old rows.
    import json
    group_matches={}
    cves=list({v.cve.upper() for v,_,_,_ in records if v.cve})
    for offset in range(0,len(cves),300):
        chunk=cves[offset:offset+300]
        siblings=db.execute(
            select(Vulnerability.cve,Vulnerability.matched_keywords)
            .where(func.upper(Vulnerability.cve).in_(chunk),*stmt._where_criteria)
            .order_by(Vulnerability.first_seen.asc(),Vulnerability.id.asc())
        ).all()
        for cve_value,keywords_json in siblings:
            matched=group_matches.setdefault(cve_value.upper(),[])
            for keyword in json.loads(keywords_json or "[]"):
                if keyword.casefold() not in {value.casefold() for value in matched}:
                    matched.append(keyword)
    # Group state must cover the SAME visible siblings as the expanded
    # /related endpoint. The page's severity/source/search filters only
    # select which CVE groups appear, not which sibling deliveries count.
    # Example: an old 'unknown' source was successfully delivered while
    # the currently filtered 'critical' source was not; show sent.
    group_totals={}
    for offset in range(0,len(cves),300):
        chunk=cves[offset:offset+300]
        grouped_counts=db.execute(
            select(
                func.upper(Vulnerability.cve),
                func.count(Vulnerability.id),
                func.sum(case((Vulnerability.wecom_sent.is_(True),1),else_=0)),
                func.max(case((Vulnerability.wecom_sent.is_(True),Vulnerability.wecom_sent_at),else_=None)),
            ).where(
                func.upper(Vulnerability.cve).in_(chunk),
                *visible._where_criteria,
            ).group_by(func.upper(Vulnerability.cve))
        ).all()
        for code,sibling_total,success_count,latest_sent in grouped_counts:
            group_totals[code]=(int(sibling_total),int(success_count or 0),latest_sent)
    # Queue membership is separate from confirmed delivery. The CVE group
    # is sent if any visible source record has confirmed delivery.
    from .bulk_delayed_push import DelayedBulkPush
    from .manual_cve_push import ManualCVEQueue
    group_cves={v.cve.upper() for v,_,_,_ in records if v.cve}
    pending_cves=set()
    pending_keys=set(db.scalars(select(CVEDigestQueue.vuln_key).where(
        CVEDigestQueue.vuln_key.in_([v.key for v,_,_,_ in records]))).all()) if records else set()
    if group_cves:
        pending_cves.update(db.scalars(select(CVEDigestQueue.cve).where(CVEDigestQueue.cve.in_(group_cves))).all())
        pending_cves.update(db.scalars(select(DelayedBulkPush.cve).where(
            DelayedBulkPush.cve.in_(group_cves),
            DelayedBulkPush.status.in_(("queued","sending")))).all())
        pending_cves.update(db.scalars(select(ManualCVEQueue.cve).where(
            ManualCVEQueue.cve.in_(group_cves),
            ManualCVEQueue.status=="queued")).all())
    output=[]
    for v,count,sent_count,sent_at in records:
        item=serialize(v)
        if v.cve:
            item["matched_keywords"]=group_matches.get(v.cve.upper(),item["matched_keywords"])
        # For CVEs include all visible source records, even if they
        # don't match the current page's severity/source filters.
        true_count,true_sent,true_last=group_totals.get(
            v.cve.upper(),(count,int(sent_count or 0),sent_at)
        ) if v.cve else (count,int(sent_count or 0),sent_at)
        item["group_count"]=true_count
        item["group_sent_count"]=true_sent
        pending=v.key in pending_keys or bool(v.cve and v.cve.upper() in pending_cves)
        item["pending_push"]=pending
        item["wecom_sent"]=true_sent>0
        item["delivery_status"]="已推送" if item["wecom_sent"] else "未推送"
        item["wecom_sent_at"]=true_last if item["wecom_sent"] else None
        output.append(item)
    return output


@app.get("/api/v1/vulnerabilities/export.xlsx", dependencies=[Depends(auth)])
def export_monitor(severity:str="", source:str="", q:str="", sort_by:str="disclosure",
                   sort_order:str="desc", wecom_sent:Optional[bool]=None):
    from .monitor_export import workbook_response
    parents, ordering, visible, matches = _monitor_query(
        severity, source, q, True, sort_by, sort_order, wecom_sent)
    with Session(engine) as db:
        if engine.dialect.name == "sqlite":
            db.execute(text("BEGIN"))
        def batches():
            query = parents.order_by(ordering, Vulnerability.id.desc()).execution_options(yield_per=300)
            for records in db.execute(query).partitions(300):
                groups = _monitor_groups(db, records, visible, matches)
                codes = {r["cve"].upper(): r["id"] for r in groups if r["cve"]}
                singles = [r["id"] for r in groups if not r["cve"]]
                details = visible.where(or_(func.upper(Vulnerability.cve).in_(codes),
                                            Vulnerability.id.in_(singles)))
                for_group = {}
                for row in db.scalars(details.order_by(Vulnerability.first_seen, Vulnerability.id)):
                    parent = codes[row.cve.upper()] if row.cve else row.id
                    for_group.setdefault(parent, []).append(serialize(row))
                for group in groups:
                    yield group, for_group[group["id"]]

        snapshots = select(RawCollectionItem).where(
            RawCollectionItem.content_type=="vulnerability"
        ).order_by(RawCollectionItem.id).execution_options(yield_per=200)
        return workbook_response(batches(), db.scalars(snapshots))


@app.get("/api/v1/vulnerabilities", dependencies=[Depends(auth)])
def list_vulnerabilities(page:int=1,size:int=20,severity:str="",source:str="",q:str="",grouped:bool=False,sort_by:str="disclosure",sort_order:str="desc",wecom_sent:Optional[bool]=None):
    page=max(page,1);size=min(max(size,1),500)
    stmt, ordering, visible, matches = _monitor_query(
        severity, source, q, grouped, sort_by, sort_order, wecom_sent)
    with Session(engine) as db:
        if grouped:
            parents = stmt
            total=db.scalar(select(func.count()).select_from(parents.subquery()))
            records=db.execute(parents.order_by(ordering,Vulnerability.id.desc()).offset((page-1)*size).limit(size)).all()
            output = _monitor_groups(db, records, visible, matches)
            attach_device_counts(db, output)
            return {"code":0,"data":{"list":output,"total":total,"page":page,"size":size},"message":"success"}
        total=db.scalar(select(func.count()).select_from(stmt.subquery()))
        rows=db.scalars(stmt.order_by(ordering,Vulnerability.id.desc()).offset((page-1)*size).limit(size)).all()
        from .bulk_delayed_push import DelayedBulkPush
        from .manual_cve_push import ManualCVEQueue
        ids=[v.id for v in rows]
        cves={v.cve.upper() for v in rows if v.cve}
        pending_ids=set(db.scalars(select(DelayedBulkPush.vulnerability_id).where(
            DelayedBulkPush.vulnerability_id.in_(ids),
            DelayedBulkPush.status.in_(("queued","sending")))).all()) if ids else set()
        manual_pending=set(db.scalars(select(ManualCVEQueue.cve).where(
            ManualCVEQueue.cve.in_(cves),ManualCVEQueue.status=="queued")).all()) if cves else set()
        digest_pending=set(db.scalars(select(CVEDigestQueue.cve).where(CVEDigestQueue.cve.in_(cves))).all()) if cves else set()
        digest_keys=set(db.scalars(select(CVEDigestQueue.vuln_key).where(
            CVEDigestQueue.vuln_key.in_([v.key for v in rows]))).all()) if rows else set()
        output=[]
        for row in rows:
            item=serialize(row)
            pending=row.key in digest_keys or row.id in pending_ids or bool(row.cve and row.cve.upper() in (manual_pending | digest_pending))
            item["pending_push"]=pending
            item["delivery_status"]="已推送" if row.wecom_sent is True else "未推送"
            output.append(item)
        attach_device_counts(db, output)
        return {"code":0,"data":{"list":output,"total":total,"page":page,"size":size},"message":"success"}

@app.get("/api/v1/vulnerabilities/{vuln_id}/related", dependencies=[Depends(auth)])
def related_vulnerabilities(vuln_id:int):
    with Session(engine) as db:
        parent=db.get(Vulnerability,vuln_id)
        if not parent:raise HTTPException(404,"Not found")
        from .review import Review
        hidden_ids=select(Review.vulnerability_id).join(
            Vulnerability,Review.vulnerability_id==Vulnerability.id
        ).where(
            (Review.status!="recorded") &
            ((Review.status!="approved") | (Vulnerability.wecom_sent.is_not(True)))
        )
        if db.scalar(select(Review.id).join(
            Vulnerability,Review.vulnerability_id==Vulnerability.id
        ).where(
            Review.vulnerability_id==vuln_id,
            (Review.status!="recorded") &
            ((Review.status!="approved") | (Vulnerability.wecom_sent.is_not(True)))
        )) is not None:
            raise HTTPException(404,"Not found")
        if not parent.cve:return {"code":0,"data":[],"message":"success"}
        rows=db.scalars(select(Vulnerability).where(
            func.upper(Vulnerability.cve)==parent.cve.upper(),
            Vulnerability.content_type=="vulnerability",
            ~Vulnerability.id.in_(hidden_ids)
        ).order_by(Vulnerability.first_seen.asc(),Vulnerability.id.asc())).all()
        output=[serialize(v) for v in rows]
        attach_device_counts(db, output)
        return {"code":0,"data":output,"message":"success"}

@app.post("/api/v1/vulnerabilities/enrich-severity", dependencies=[Depends(auth)])
def enrich_existing_severities():
    """Best-effort enrichment of up to eight historical unknown CVEs per request."""
    from .collector import nvd_severity
    import app.collector as collector
    collector._nvd_requests=0
    updated=0
    with Session(engine) as db:
        rows=db.scalars(select(Vulnerability).where(
            or_(Vulnerability.severity=="未知",Vulnerability.severity==""),
            Vulnerability.cve!=""
        ).order_by(Vulnerability.first_seen.asc()).limit(8)).all()
        for row in rows:
            level=nvd_severity(row.cve)
            if level!="未知":
                row.severity=level
                updated+=1
        db.commit()
    return {"code":0,"data":{"checked":len(rows),"updated":updated},"message":"completed"}

class BulkDeleteInput(BaseModel):
    # Each selected row represents one CVE group in the grouped UI.
    ids: list[int] = Field(..., min_items=1, max_items=500)


@app.post("/api/v1/vulnerabilities/bulk-delete", dependencies=[Depends(auth)])
def bulk_delete_vulnerabilities(body: BulkDeleteInput):
    """Remove every source row for selected CVEs, not only the displayed parent row.

    All associated review, AI and crawler finding rows are deleted in one
    transaction. CVE-less selections only remove their exact selected record.
    """
    import hashlib
    from sqlalchemy import delete
    from .review import Review
    from .crawler import CrawlerFinding
    from .ai_config import AIAnalysis

    def chunks(items, n=300):
        items=list(items)
        for pos in range(0,len(items),n):
            yield items[pos:pos+n]

    selected_ids=list(dict.fromkeys(body.ids))
    with Session(engine) as db:
        selected=[]
        for group in chunks(selected_ids):
            selected.extend(db.scalars(
                select(Vulnerability).where(Vulnerability.id.in_(group))
            ).all())
        if not selected:
            return {"code":0,"data":{"deleted":0,"selected":0,
                "deleted_reviews":0,"deleted_crawler_findings":0,
                "deleted_ai_results":0},"message":"deleted"}

        # CVE grouping uses a case-insensitive normalized CVE value.
        # Do not expand blank CVEs; they are independent list entries.
        cves={row.cve.strip().upper() for row in selected if row.cve and row.cve.strip()}
        affected={row.id:row for row in selected}
        for group in chunks(cves):
            for row in db.scalars(
                select(Vulnerability).where(func.upper(Vulnerability.cve).in_(group))
            ).all():
                affected[row.id]=row

        affected_ids=list(affected)
        keys={row.key for row in affected.values()}
        finding_ids=[]
        # Avoid the old N*all-findings scan. A source crawler finding must
        # match an affected source key, or the CVE of an affected group.
        for finding in db.scalars(select(CrawlerFinding)).all():
            fingerprint=hashlib.sha256(
                ("crawler:"+str(finding.script_id)+":"+finding.url).encode()
            ).hexdigest()
            if fingerprint in keys or (finding.cve and finding.cve.strip().upper() in cves):
                finding_ids.append(finding.id)

        finding_deleted=review_deleted=ai_deleted=vuln_deleted=0
        for group in chunks(finding_ids):
            finding_deleted+=db.execute(
                delete(CrawlerFinding).where(CrawlerFinding.id.in_(group))
            ).rowcount or 0
        for group in chunks(keys):
            ai_deleted+=db.execute(
                delete(AIAnalysis).where(AIAnalysis.vuln_key.in_(group))
            ).rowcount or 0
        from .review_ai import ReviewAIResult
        for group in chunks(affected_ids):
            db.execute(delete(ReviewAIResult).where(ReviewAIResult.vulnerability_id.in_(group)))
            review_deleted+=db.execute(
                delete(Review).where(Review.vulnerability_id.in_(group))
            ).rowcount or 0
            vuln_deleted+=db.execute(
                delete(Vulnerability).where(Vulnerability.id.in_(group))
            ).rowcount or 0
        db.commit()
        return {"code":0,"data":{"deleted":vuln_deleted,
            "selected":len(selected),"cve_groups":len(cves),
            "deleted_reviews":review_deleted,
            "deleted_crawler_findings":finding_deleted,
            "deleted_ai_results":ai_deleted},"message":"deleted"}


@app.get("/api/v1/vulnerabilities/{vuln_id}", dependencies=[Depends(auth)])
def get_vulnerability(vuln_id:int):
    with Session(engine) as db:
        v=db.get(Vulnerability,vuln_id)
        if not v: raise HTTPException(404,"Not found")
        return {"code":0,"data":serialize(v),"message":"success"}

@app.post("/api/v1/vulnerabilities/refresh", dependencies=[Depends(auth)])
def refresh():
    from .collector import collect_configured_sources
    return {"code":0,"data":collect_configured_sources(),"message":"completed"}

# Manual collection progress is kept in memory for this single-worker deployment.
import copy
import threading
import uuid
_collection_lock = threading.Lock()
_collection_jobs = {}

@app.post("/api/v1/vulnerabilities/refresh/start", dependencies=[Depends(auth)])
def start_refresh():
    with _collection_lock:
        if any(j["status"] == "running" for j in _collection_jobs.values()):
            raise HTTPException(409, "已有采集任务正在运行")
        job_id = uuid.uuid4().hex
        _collection_jobs.clear()
        _collection_jobs[job_id] = {"status": "running", "summary": {"details": [], "items": 0, "direct": 0, "review_count": 0, "new": 0, "errors": []}}
    def run():
        from .collector import collect_configured_sources
        def update(summary):
            with _collection_lock:
                _collection_jobs[job_id]["summary"] = copy.deepcopy(summary)
        try:
            result = collect_configured_sources(progress=update)
            with _collection_lock:
                _collection_jobs[job_id] = {"status": "done", "summary": result}
        except Exception as exc:
            with _collection_lock:
                _collection_jobs[job_id] = {"status": "error", "summary": _collection_jobs[job_id]["summary"], "error": str(exc)}
    threading.Thread(target=run, daemon=True).start()
    return {"code": 0, "data": {"job_id": job_id}}

@app.get("/api/v1/vulnerabilities/refresh/status/{job_id}", dependencies=[Depends(auth)])
def refresh_status(job_id: str):
    with _collection_lock:
        job = copy.deepcopy(_collection_jobs.get(job_id))
    if job is None:
        raise HTTPException(404, "采集任务不存在")
    return {"code": 0, "data": job}

# Editable intelligence source settings
from .settings import router as sources_router
app.include_router(sources_router)

from .credentials import router as credentials_router
app.include_router(credentials_router)

from .collection_config import router as collection_config_router
app.include_router(collection_config_router)

from .source_check import router as source_check_router
app.include_router(source_check_router)

from .review import router as review_router
app.include_router(review_router)

from .review_ai import router as review_ai_router
app.include_router(review_ai_router)

from .manual_cve_push import router as manual_cve_router
app.include_router(manual_cve_router)

from .bulk_delayed_push import router as bulk_delayed_push_router
app.include_router(bulk_delayed_push_router)

from .articles import router as articles_router
app.include_router(articles_router)

from .crawler import router as crawler_router
app.include_router(crawler_router)

from .push_config import router as push_config_router
app.include_router(push_config_router)

from .ai_config import router as ai_router
app.include_router(ai_router)

from .dashboard import router as dashboard_router
app.include_router(dashboard_router)

from .msoc_monitor import router as msoc_router
app.include_router(msoc_router)

from .mde_query import router as mde_router
app.include_router(mde_router)
from .cve_device_counts import attach_device_counts, router as device_count_router
app.include_router(device_count_router)

from .email_config import router as email_router
app.include_router(email_router)

from .mail_tasks import router as mail_router
app.include_router(mail_router)

from .vulnerability_management import router as vulnerability_management_router
app.include_router(vulnerability_management_router)

from .audit_assets import router as audit_assets_router
app.include_router(audit_assets_router)

from .scan_records import router as scan_records_router
app.include_router(scan_records_router)

from .waf_block import router as waf_router
app.include_router(waf_router)

from .waf_monitor import router as waf_monitor_router
app.include_router(waf_monitor_router)

@app.get("/api/v1/scheduler/status",dependencies=[Depends(auth)])
def get_scheduler_status():
    from .scheduler import scheduler_status
    return {"code":0,"data":scheduler_status()}

from .scheduler import lifespan
app.router.lifespan_context = lifespan

# Serve compiled Vue UI on the same port as the API.
UI_DIR = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if UI_DIR.is_dir() and (UI_DIR / "index.html").is_file():
    if (UI_DIR / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=str(UI_DIR / "assets")), name="ui-assets")

    @app.get("/", include_in_schema=False)
    @app.get("/{full_path:path}", include_in_schema=False)
    def frontend_index(full_path: str = ""):
        # Do not turn invalid API requests into HTML pages.
        if full_path.startswith(("api/", "docs", "redoc", "openapi.json")):
            raise HTTPException(404, "Not Found")
        requested = (UI_DIR / full_path).resolve()
        if requested.is_relative_to(UI_DIR.resolve()) and requested.is_file():
            return FileResponse(requested)
        return FileResponse(UI_DIR / "index.html")

