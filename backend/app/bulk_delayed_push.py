"""Persistent one-hour delayed manual bulk CVE delivery from vulnerability monitoring."""
import logging
import threading
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Integer, String, Text, DateTime, ForeignKey, select, func
from sqlalchemy.orm import Mapped, mapped_column, Session

from .core import Base, engine, auth, Vulnerability, log_run, serialize
from .notifications import delivery_allowed, delivery_cve, already_delivered, cve_delivery_guard, send_wecom_markdown, mark_wecom_delivered

log=logging.getLogger(__name__)
router=APIRouter(prefix="/api/v1/vulnerabilities/bulk-push", dependencies=[Depends(auth)])
_stop=threading.Event()
_wake=threading.Event()
_worker=None
_run_lock=threading.Lock()
DELAY=timedelta(hours=1)
MERGE_WINDOW=timedelta(seconds=60)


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
    # Serialize enqueue against the local sender and skip CVEs with a confirmed
    # historical WeCom delivery. Record-only CVEs remain eligible for compensation.
    with cve_delivery_guard():
        with Session(engine) as db:
            from .review import Review
            selected=db.scalars(select(Vulnerability).where(Vulnerability.id.in_(ids))).all()
            by_id={row.id:row for row in selected}
            existing=db.scalars(select(DelayedBulkPush).where(
                DelayedBulkPush.status.in_(("queued","sending"))
            )).all()
            queued_cves={row.cve for row in existing if row.cve}
            seen_cves=set()
            for vid in ids:
                chosen=by_id.get(vid)
                if not chosen:
                    skipped.append({"id":vid,"reason":"记录不存在"})
                    continue
                code=delivery_cve(serialize(chosen))
                if not code:
                    skipped.append({"id":vid,"reason":"缺少有效的 CVE 编号"})
                    continue
                if already_delivered(db,code):
                    skipped.append({"id":vid,"reason":"该 CVE 历史已成功推送，无需重复推送"})
                    continue
                if code in queued_cves or code in seen_cves:
                    skipped.append({"id":vid,"reason":"同一 CVE 已加入延时推送队列"})
                    continue
                # Monitoring displays one representative row per CVE. Its
                # severity/status may differ from eligible sibling records.
                siblings=db.scalars(select(Vulnerability).where(
                    func.upper(func.trim(Vulnerability.cve))==code
                ).order_by(Vulnerability.id)).all()
                candidates=sorted(siblings,key=lambda row:(row.id!=vid,row.id))
                target=None
                for vuln in candidates:
                    review=db.scalar(select(Review).where(Review.vulnerability_id==vuln.id))
                    # An explicit manual compensation overrides historical
                    # 'recorded / do not push' decisions for this task only.
                    # Keep pending/queued/rejected under review control.
                    if review and review.status not in ("approved","recorded"):
                        continue
                    item=serialize(vuln)
                    if item.get("content_type") in ("article","article_review"):
                        continue
                    if delivery_allowed(item,db):
                        target=vuln
                        break
                if target is None:
                    skipped.append({"id":vid,"reason":"该 CVE 无严重/高危且可补推的漏洞记录"})
                    continue
                db.add(DelayedBulkPush(vulnerability_id=target.id,cve=code,
                    status="queued",created_at=now,due_at=due))
                scheduled.append(vid)
                seen_cves.add(code)
            if not scheduled:
                raise HTTPException(422,detail={"message":"没有符合条件的漏洞，请查看每条跳过原因","skipped":skipped[:30]})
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


def _eligible_item(db, task):
    """Recheck the current record; record-only CVEs may still be compensated."""
    from .review import Review
    vuln=db.get(Vulnerability,task.vulnerability_id)
    review=db.scalar(select(Review).where(Review.vulnerability_id==task.vulnerability_id))
    item=serialize(vuln) if vuln else None
    if (item and delivery_cve(item)==task.cve and delivery_allowed(item,db)
            and (not review or review.status in ("approved","recorded"))):
        return item
    return None


def _skip_ineligible(task):
    task.status="skipped"
    task.error="发送前复核失败：记录不存在、审核状态变化或等级不符合严重/高危"


def _skip_already_delivered(db, task):
    """Close an unsent queue task if this CVE was successfully delivered elsewhere."""
    if not already_delivered(db,task.cve):
        return False
    task.status="skipped"
    task.error="该 CVE 历史已成功推送，跳过重复推送"
    return True


def process_due():
    import os
    from .legacy_notify import format_wecom_with_ai
    from .push_config import current
    from .notification_digest import build_digest_chunks, normalize_digest_body, MAX_CVES_PER_ROUND
    from .collection_config import interval_minutes
    with _run_lock, cve_delivery_guard():
        # Only tasks actually claimed for a webhook call are marked sending.
        # After a crash their delivery is uncertain; never retry them blindly.
        with Session(engine) as db:
            stale=db.scalars(select(DelayedBulkPush).where(
                DelayedBulkPush.status=="sending")).all()
            for task in stale:
                task.status="interrupted"
                task.error="上次发送中断，发送结果不确定；为避免重复推送未自动重试"
            db.commit()
        while not _stop.is_set():
            with Session(engine) as db:
                now=utcnow()
                tasks=db.scalars(select(DelayedBulkPush).where(
                    DelayedBulkPush.status=="queued",DelayedBulkPush.due_at<=now
                ).order_by(DelayedBulkPush.created_at,DelayedBulkPush.id)).all()
                if not tasks:
                    return
                # Wait for nearby deadlines across polls, anchored to the first
                # due task so later arrivals cannot extend the window.
                cutoff=min(task.due_at for task in tasks)+MERGE_WINDOW
                if now<cutoff and db.scalar(select(DelayedBulkPush.id).where(
                    DelayedBulkPush.status=="queued",
                    DelayedBulkPush.due_at>now,
                    DelayedBulkPush.due_at<=cutoff
                ).limit(1)) is not None:
                    return
                candidates=[]
                seen=set()
                for task in tasks:
                    if _skip_already_delivered(db,task):
                        continue
                    item=_eligible_item(db,task)
                    if item is None:
                        _skip_ineligible(task)
                    elif task.cve in seen:
                        task.status="skipped"
                        task.error="同批次重复 CVE"
                    else:
                        seen.add(task.cve)
                        candidates.append((task.id,item))
                # Overflow stays durable and cannot be picked up by the worker's
                # ten-second polling loop. Retry at the normal CVE interval.
                if len(candidates)>MAX_CVES_PER_ROUND:
                    next_due=utcnow()+timedelta(minutes=interval_minutes())
                    for task_id,_ in candidates[MAX_CVES_PER_ROUND:]:
                        db.get(DelayedBulkPush,task_id).due_at=next_due
                    candidates=candidates[:MAX_CVES_PER_ROUND]
                db.commit()

            # Render each complete template (including cached AI analysis) before
            # packing. Tasks remain queued until their own group is sent.
            entries=[]
            task_ids={}
            bodies={}
            for task_id,item in candidates:
                if _stop.is_set():
                    return
                try:
                    body="\n\n"+normalize_digest_body(format_wecom_with_ai(item))+"\n"
                except Exception as exc:
                    error=str(exc)[:500]
                    log.exception("Delayed CVE formatting failed: %s",task_id)
                    with Session(engine) as db:
                        task=db.get(DelayedBulkPush,task_id)
                        if task and task.status=="queued":
                            task.status="failed"
                            task.error=error
                        db.commit()
                    log_run(item,"manual","推送失败","延时批量推送："+error)
                    continue
                entries.append((item,body))
                task_ids[id(item)]=task_id
                bodies[id(item)]=body
            if not entries:
                return

            header="## SCC CVE 漏洞情报汇总\n> **推送时间**："+datetime.now().astimezone().strftime("%Y-%m-%d %H:%M")+"\n> **情报数量**："+str(len(entries))+" 条\n"
            chunks=build_digest_chunks(header,entries,[body for _,body in entries])
            for idx,(_,part_entries) in enumerate(chunks,1):
                if _stop.is_set():
                    return
                # Re-read historical delivery, severity and review state before each
                # group: AI formatting or earlier sends may have taken time.
                claimed=[]
                with Session(engine) as db:
                    for item in part_entries:
                        task=db.get(DelayedBulkPush,task_ids[id(item)])
                        if not task or task.status!="queued":
                            continue
                        if _skip_already_delivered(db,task):
                            continue
                        if _eligible_item(db,task) is None:
                            _skip_ineligible(task)
                            continue
                        task.status="sending"
                        claimed.append(item)
                    db.commit()
                if not claimed:
                    continue

                payload=header
                if len(chunks)>1:
                    payload+=f"> 第 {idx}/{len(chunks)} 部分\n"
                payload+="".join(bodies[id(item)] for item in claimed)
                sent=False
                error=""
                try:
                    cfg=current()
                    webhook=(cfg["wecom_webhook"] if cfg["wecom_enabled"] else "") or os.getenv("WECHAT_WEBHOOK_URL","").strip()
                    if not webhook:
                        raise RuntimeError("未配置企业微信机器人")
                    if len(claimed)>1 and len(payload.encode("utf-8"))>3720:
                        raise RuntimeError("分组消息超过单条安全上限")
                    sent=bool(send_wecom_markdown(payload,url=webhook))
                    if not sent:
                        error="企业微信机器人未确认发送成功"
                except Exception as exc:
                    error=str(exc)[:500]
                    log.exception("Delayed CVE bulk push failed: group %s/%s",idx,len(chunks))

                # Persist only the CVEs belonging to this confirmed group.
                # If a long individual CVE requires multiple segments, the
                # sender returns true only after every segment succeeds.
                if sent:
                    mark_wecom_delivered(claimed)
                with Session(engine) as db:
                    for item in claimed:
                        task=db.get(DelayedBulkPush,task_ids[id(item)])
                        if sent:
                            task.status="sent"
                            task.sent_at=utcnow()
                            task.error=""
                        else:
                            task.status="failed"
                            task.error=error
                    db.commit()
                for item in claimed:
                    log_run(item,"manual","推送成功" if sent else "推送失败",
                        "延时批量合并推送（1小时后）" if sent else "延时批量推送："+error)

            return  # one bounded sending round per worker invocation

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

