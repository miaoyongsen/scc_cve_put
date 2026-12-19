"""Persistent one-hour delayed manual bulk CVE delivery from vulnerability monitoring."""
import logging
import threading
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Integer, String, Text, DateTime, ForeignKey, select, func
from sqlalchemy.orm import Mapped, mapped_column, Session

from .core import Base, engine, auth, Vulnerability, log_run, serialize
from .notifications import delivery_allowed, delivery_cve, recorded_without_delivery, cve_delivery_guard, send_wecom_markdown, mark_wecom_delivered

log=logging.getLogger(__name__)
router=APIRouter(prefix="/api/v1/vulnerabilities/bulk-push", dependencies=[Depends(auth)])
_stop=threading.Event()
_wake=threading.Event()
_worker=None
_run_lock=threading.Lock()
DELAY=timedelta(hours=1)


def utcnow():
    # Store naive UTC in SQLite for stable comparisons across restarts.
    return datetime.now(timezone.utc).replace(tzinfo=None)


def as_utc(value):
    return value.isoformat(timespec="seconds")+"Z" if value else None


class DelayedBulkPush(Base):
    __tablename__="delayed_bulk_pushes"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    vulnerability_id:Mapped[int]=mapped_column(Integer,ForeignKey("vulnerabilities.id"),nullable=False,index=True)
    cve:Mapped[str]=mapped_column(String(40),default="",index=True)
    status:Mapped[str]=mapped_column(String(20),default="queued",index=True)
    created_at:Mapped[datetime]=mapped_column(DateTime,nullable=False)
    due_at:Mapped[datetime]=mapped_column(DateTime,nullable=False,index=True)
    sent_at:Mapped[datetime]=mapped_column(DateTime,nullable=True)
    error:Mapped[str]=mapped_column(Text,default="")


Base.metadata.create_all(engine)


class BulkPushRequest(BaseModel):
    ids:list[int]=Field(min_length=1,max_length=500)


@router.post("")
def schedule_bulk_push(body:BulkPushRequest):
    ids=list(dict.fromkeys(body.ids))
    import os
    from .push_config import current
    cfg=current()
    webhook=(cfg["wecom_webhook"] if cfg["wecom_enabled"] else "") or os.getenv("WECHAT_WEBHOOK_URL","").strip()
    if not webhook:
        raise HTTPException(422,"请先配置企业微信推送机器人")
    now=utcnow()
    due=now+DELAY
    scheduled=[]
    skipped=[]
    # Serialize enqueue against the local sender. No historical CVE dedup here:
    # this is a deliberate user-initiated resend, unlike automated notifications.
    with cve_delivery_guard():
        with Session(engine) as db:
            from .review import Review
            selected=db.scalars(select(Vulnerability).where(Vulnerability.id.in_(ids))).all()
            by_id={row.id:row for row in selected}
            existing=db.scalars(select(DelayedBulkPush).where(
                DelayedBulkPush.status.in_(("queued","sending"))
            )).all()
            queued_ids={row.vulnerability_id for row in existing}
            queued_cves={row.cve for row in existing if row.cve}
            seen_cves=set()
            for vid in ids:
                vuln=by_id.get(vid)
                if not vuln:
                    skipped.append({"id":vid,"reason":"记录不存在"})
                    continue
                review=db.scalar(select(Review).where(Review.vulnerability_id==vid))
                if review and review.status=="recorded":
                    skipped.append({"id":vid,"reason":"已记录·不推送，禁止发送"})
                    continue
                if review and review.status not in ("approved",):
                    skipped.append({"id":vid,"reason":"仍属于人工审核或待推送队列"})
                    continue
                item=serialize(vuln)
                if item.get("content_type") in ("article","article_review"):
                    skipped.append({"id":vid,"reason":"仅允许批量推送 CVE 漏洞情报"})
                    continue
                if not delivery_allowed(item,db):
                    skipped.append({"id":vid,"reason":"仅允许严重、高危"})
                    continue
                code=delivery_cve(item)
                if not code:
                    skipped.append({"id":vid,"reason":"缺少 CVE 编号"})
                    continue
                if recorded_without_delivery(db,code):
                    skipped.append({"id":vid,"reason":"该 CVE 已选择仅记录不推送"})
                    continue
                if vid in queued_ids or code in queued_cves or code in seen_cves:
                    skipped.append({"id":vid,"reason":"该 CVE 已加入延时推送队列"})
                    continue
                db.add(DelayedBulkPush(vulnerability_id=vid,cve=code,
                    status="queued",created_at=now,due_at=due))
                scheduled.append(vid)
                seen_cves.add(code)
            if not scheduled:
                raise HTTPException(422,detail={"message":"没有符合条件的漏洞","skipped":skipped[:30]})
            db.commit()
    _wake.set()
    return {"code":0,"data":{"scheduled":len(scheduled),"skipped":len(skipped),
        "due_at":as_utc(due),"ids":scheduled,"skipped_details":skipped[:30]}}


@router.get("/status")
def delayed_bulk_push_status():
    with Session(engine) as db:
        rows=db.scalars(select(DelayedBulkPush).order_by(DelayedBulkPush.id.desc()).limit(100)).all()
        pending=db.scalar(select(func.count(DelayedBulkPush.id)).where(
            DelayedBulkPush.status.in_(("queued","sending"))))
        return {"code":0,"data":{"pending":pending,"items":[{
            "id":r.id,"cve":r.cve,"status":r.status,
            "due_at":as_utc(r.due_at),"sent_at":as_utc(r.sent_at),
            "error":r.error} for r in rows]}}


def process_due():
    from .legacy_notify import format_wecom_with_ai
    from .push_config import current
    from .review import Review
    with _run_lock, cve_delivery_guard():
        # A sending task left behind by a process crash is marked interrupted,
        # not retried blindly: WeCom may already have received the message.
        with Session(engine) as db:
            stale=db.scalars(select(DelayedBulkPush).where(
                DelayedBulkPush.status=="sending")).all()
            for task in stale:
                task.status="interrupted"
                task.error="上次发送中断，发送结果不确定；为避免重复推送未自动重试"
            db.commit()
        while not _stop.is_set():
            with Session(engine) as db:
                task=db.scalar(select(DelayedBulkPush).where(
                    DelayedBulkPush.status=="queued",DelayedBulkPush.due_at<=utcnow()
                ).order_by(DelayedBulkPush.due_at,DelayedBulkPush.id).limit(1))
                if task is None:
                    return
                task.status="sending"
                task_id=task.id
                vuln=db.get(Vulnerability,task.vulnerability_id)
                # Fresh DB state, not the snapshot from the enqueue operation.
                review=db.scalar(select(Review).where(Review.vulnerability_id==task.vulnerability_id))
                item=serialize(vuln) if vuln else None
                allowed=bool(item and item.get("content_type") not in ("article","article_review")
                    and str(item.get("cve") or "").strip().upper()==task.cve
                    and delivery_allowed(item,db)
                    and not recorded_without_delivery(db,task.cve)
                    and (not review or review.status=="approved"))
                if not allowed:
                    task.status="skipped"
                    task.error="发送前复核失败：记录不存在、审核状态变化或等级不符合严重/高危"
                    db.commit()
                    continue
                db.commit()
            sent=False
            error=""
            try:
                cfg=current()
                import os
                webhook=(cfg["wecom_webhook"] if cfg["wecom_enabled"] else "") or os.getenv("WECHAT_WEBHOOK_URL","").strip()
                if not webhook:
                    raise RuntimeError("未配置企业微信机器人")
                message=format_wecom_with_ai(item)
                sent=bool(send_wecom_markdown(message,url=webhook))
                if not sent:
                    error="企业微信机器人未确认发送成功"
            except Exception as exc:
                error=str(exc)[:500]
                log.exception("Delayed CVE bulk push failed: %s",task_id)
            with Session(engine) as db:
                task=db.get(DelayedBulkPush,task_id)
                if sent:
                    # Confirm success only after a successful webhook response.
                    mark_wecom_delivered([item])
                    task.status="sent"
                    task.sent_at=utcnow()
                    task.error=""
                else:
                    task.status="failed"
                    task.error=error
                db.commit()
            log_run(item,"manual","推送成功" if sent else "推送失败",
                "延时批量推送（1小时后）" if sent else "延时批量推送："+error)


def _loop():
    while not _stop.is_set():
        try:
            process_due()
        except Exception:
            log.exception("Delayed bulk push worker error")
        _wake.wait(10)
        _wake.clear()


def start_worker():
    global _worker
    _stop.clear()
    _wake.clear()
    if _worker and _worker.is_alive():
        return
    _worker=threading.Thread(target=_loop,name="delayed-cve-bulk-push",daemon=True)
    _worker.start()


def stop_worker():
    _stop.set()
    _wake.set()
    if _worker:
        _worker.join(timeout=5)
