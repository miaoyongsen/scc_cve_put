"""Daily Beijing-time MDE counts, separate from collection and delivery."""
import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import DateTime, String, case, func, select, text, update
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.orm import Mapped, Session, mapped_column

from . import core, mde_query
from .core import Base, Vulnerability as V, auth, visible_monitor_records

router = APIRouter(prefix="/api/v1/mde", dependencies=[Depends(auth)])
log = logging.getLogger(__name__)
BEIJING = timezone(timedelta(hours=8))
wake_counts = threading.Event()


class DeviceCount(Base):
    __tablename__ = "cve_device_counts"
    cve: Mapped[str] = mapped_column(String(40), primary_key=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(12), index=True)
    total: Mapped[Optional[int]]
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


DeviceCount.__table__.create(core.engine, checkfirst=True)


def enqueue_day(now):
    midnight = now.astimezone(BEIJING).replace(hour=0, minute=0, second=0, microsecond=0)
    start = (midnight - timedelta(days=3)).astimezone(timezone.utc)
    end = start + timedelta(days=1)
    code = func.upper(func.trim(V.cve))
    first = func.min(V.first_seen)
    # Apply the time window AFTER grouping, so a later source cannot restart the clock.
    query = (visible_monitor_records().with_only_columns(code, first)
             .where(V.cve != "").group_by(code)
             .having(first >= start, first < end,
                     func.max(case((V.severity == "严重", 1), else_=0)) == 1))
    with Session(core.engine) as db, db.begin():
        rows = [dict(cve=cve, first_seen=seen, updated_at=now, status="queued")
                for cve, seen in db.execute(query) if mde_query.CVE_ID_PATTERN.fullmatch(cve)]
        if rows:
            db.execute(insert(DeviceCount).on_conflict_do_nothing(index_elements=["cve"]), rows)
    log.info("MDE device counts: %s, %d eligible CVEs", start.astimezone(BEIJING).date(), len(rows))


def still_critical(db, code):
    return db.scalar(visible_monitor_records().with_only_columns(V.id).where(
        func.upper(func.trim(V.cve)) == code, V.severity == "严重").limit(1)) is not None


def process_one():
    now = datetime.now(timezone.utc)
    with Session(core.engine) as db:
        if not db.scalar(select(DeviceCount.cve).where(DeviceCount.status.in_(("queued", "running"))).limit(1)):
            return False
    with Session(core.engine) as db, db.begin():
        # Serialize the claim across processes. Never hold a DB lock during Graph requests.
        db.execute(text("BEGIN IMMEDIATE"))
        running = db.scalar(select(DeviceCount).where(DeviceCount.status == "running"))
        if running:
            if running.updated_at.replace(tzinfo=timezone.utc) > now - timedelta(minutes=10):
                return False
            running.status = "queued"
        job = db.scalar(select(DeviceCount).where(DeviceCount.status == "queued")
                        .order_by(DeviceCount.first_seen, DeviceCount.cve).limit(1))
        if not job:
            return False
        code = job.cve
        if not still_critical(db, code):
            db.delete(job)
            return True
        job.status, job.updated_at = "running", now
    try:
        total = mde_query.count_active_devices(code)
        log.info("MDE device count completed for %s: %d", code, total)
    except Exception as exc:
        total = None
        log.warning("MDE device count failed for %s (%s, HTTP %s)", code,
                    type(exc).__name__, getattr(exc, "status_code", "-"))
    with Session(core.engine) as db, db.begin():
        db.execute(update(DeviceCount).where(DeviceCount.cve == code, DeviceCount.updated_at == now,
                                             DeviceCount.status == "running").values(
            status="failed" if total is None else "done", total=total, updated_at=datetime.now(timezone.utc)))
    return True


def device_count_loop(stop):
    scheduled = None
    while not stop.is_set():
        try:
            wake_counts.clear()
            now = datetime.now(BEIJING)
            run_at = now.replace(hour=8, minute=30, second=0, microsecond=0)
            if now >= run_at and now.date() != scheduled:
                enqueue_day(now)
                scheduled = now.date()
            if process_one():
                stop.wait(5)
                continue
            next_run = run_at if now < run_at else run_at + timedelta(days=1)
            wake_counts.wait(max(0, min(60, (next_run - datetime.now(BEIJING)).total_seconds())))
        except Exception:
            log.exception("MDE device count worker failed")
            stop.wait(30)


@router.post("/device-counts/{cve}/retry")
def retry_count(cve: str):
    code = cve.strip().upper()
    with Session(core.engine) as db, db.begin():
        if not still_critical(db, code):
            raise HTTPException(409, "仅可重试严重等级的监控记录")
        result = db.execute(update(DeviceCount).where(DeviceCount.cve == code,
                            DeviceCount.status == "failed").values(status="queued", updated_at=datetime.now(timezone.utc)))
        if not result.rowcount:
            raise HTTPException(409, "该记录当前无需重试，请刷新列表")
    wake_counts.set()
    return {"code": 0}


def attach_device_counts(db, items):
    codes = {item["cve"].strip().upper() for item in items if item.get("cve") and item["severity"] == "严重"}
    if not codes:
        return
    cached = {r.cve: r for r in db.scalars(select(DeviceCount).where(DeviceCount.cve.in_(codes)))}
    for item in items:
        row = cached.get((item.get("cve") or "").strip().upper())
        if row and item["severity"] == "严重":
            item["affected_devices"] = row.total
            item["device_count_status"] = row.status
