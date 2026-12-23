"""Per-collection notification digest, including deferred manual approvals."""
from contextvars import ContextVar
from datetime import datetime, timezone
import os
import json
import time
from .notifications import send_wecom_markdown
from .push_config import current
from .core import log_run

_active_digest=ContextVar("active_notification_digest",default=None)
MAX_CVES_PER_ROUND=30
MAX_MARKDOWN=3500  # Includes the digest header; safely below sender's 3720-byte limit.
# Reserve room for the "第 N/M 部分" header inserted after grouping.
DIGEST_PART_LABEL_BYTES=120

def _bytes(value):
    return len(value.encode("utf-8"))

def normalize_digest_body(message):
    """Normalize legacy escaped newlines while preserving template Markdown."""
    import re
    body=str(message or "")
    # Replace literal \n escapes left by older templates or digest code.
    body=re.sub(r"(?:\\)+n", "\n", body)
    return body.strip("\n")


def build_digest_chunks(header, entries, lines):
    """Pack complete vulnerability entries, never split between their fields.

    Each resulting message must fit in one call of send_wecom_markdown.
    Exception: an individual entry larger than the budget is emitted alone,
    and the shared sender handles that inherently oversized entry.
    """
    chunks=[]
    part=header
    part_entries=[]
    budget=MAX_MARKDOWN-DIGEST_PART_LABEL_BYTES
    for (item,_),line in zip(entries,lines):
        if part_entries and _bytes(part+line)>budget:
            chunks.append((part,list(part_entries)))
            part=header
            part_entries=[]
        part+=line
        part_entries.append(item)
        if _bytes(part)>budget:
            # This one entry cannot fit; keep it separate from other entries.
            chunks.append((part,list(part_entries)))
            part=header
            part_entries=[]
    if part_entries:
        chunks.append((part,part_entries))
    return chunks


def begin_digest(include_pending_cves=True,include_pending_articles=True):
    return _active_digest.set({"vulnerability":[],"article":[],"nvd_deadline":time.monotonic()+180,"include_pending_cves":include_pending_cves,
        "include_pending_articles":include_pending_articles,"started_at":datetime.now(timezone.utc)})

def end_digest(token):
    _active_digest.reset(token)

def queue_message(item,message):
    digest=_active_digest.get()
    if digest is None:return False
    kind="article" if item.get("content_type") in ("article","article_review") else "vulnerability"
    if kind=="vulnerability" and item.get("cve"):
        from sqlalchemy.orm import Session
        from .core import engine
        from .notifications import recorded_without_delivery
        with Session(engine) as db:
            if recorded_without_delivery(db,item["cve"]):
                return True  # handled without queuing or sending other channel messages
    if kind=="vulnerability" and item.get("cve"):
        if any(old.get("cve")==item["cve"] for old,_ in digest[kind]):
            return True
    if kind=="article" and any(old.get("key")==item.get("key") for old,_ in digest[kind]):
        return True
    digest[kind].append((dict(item),message))
    return True

def add_approved_reviews_to_digest(digest):
    """Include durable review approvals in the next collection's digest.

    Put manually reviewed entries first, replacing any automatic entry with
    the same CVE, so the reviewed record's delivery is tracked accurately.
    """
    from sqlalchemy import select
    from sqlalchemy.orm import Session
    from .core import engine, Vulnerability, serialize
    from .review import Review
    from .legacy_notify import format_wecom_with_ai
    from .notifications import delivery_allowed

    with Session(engine) as db:
        rows=db.execute(
            select(Vulnerability)
            .join(Review,Review.vulnerability_id==Vulnerability.id)
            .where(Review.status=="queued")
            .order_by(Review.id.asc())
        ).scalars().all()
        entries=[]
        reviewed_cves=set()
        for vuln in rows:
            item=serialize(vuln)
            if not delivery_allowed(item,db):
                # Do not close or mark as delivered; preserve this review for correction.
                continue
            cve=(item.get("cve") or "").upper()
            # Normal review save already enforces a unique CVE.
            if cve and cve in reviewed_cves:
                continue
            if cve:reviewed_cves.add(cve)
            entries.append((item,format_wecom_with_ai(item)))
    # Manually searched CVEs also join the next normal collection digest.
    # Their records are independent from vulnerability review state.
    from .manual_cve_push import pending_manual_entries
    manual_entries=pending_manual_entries()
    if manual_entries:
        # Queued manual items may have been created before the mandatory policy.
        manual_entries=[(item,msg) for item,msg in manual_entries if delivery_allowed(item)]
        manual_cves={(item.get("cve") or "").upper() for item,_ in manual_entries}
        entries=[(item,msg) for item,msg in entries if (item.get("cve") or "").upper() not in manual_cves]
        entries=manual_entries+entries
        reviewed_cves.update(manual_cves)
    if not entries:
        return 0
    remaining=[
        (item,msg) for item,msg in digest["vulnerability"]
        if (item.get("cve") or "").upper() not in reviewed_cves
    ]
    digest["approval_keys"]={item.get("key") for item,_ in entries}
    digest["vulnerability"]=entries+remaining
    return len(entries)


def _queue_identity(item):
    from .notifications import delivery_cve
    code=delivery_cve(item)
    return "cve:"+code if code else "key:"+str(item.get("key") or "")


def _persist_and_select_cves(entries, approval_keys):
    """Merge old and new entries in durable FIFO order; save before any send.

    Review/manual approvals must still be pending in their own source queue.
    Automatic entries must still exist with the same CVE at send time.
    """
    from sqlalchemy import select
    from sqlalchemy.orm import Session
    from .core import engine, CVEDigestQueue, Vulnerability
    from .notifications import delivery_cve, filter_delivered_entries
    from .review import Review

    fresh={}
    for item,msg in entries:
        fresh.setdefault(_queue_identity(item),(item,msg))
    ordered=[]
    with Session(engine) as db:
        for row in db.scalars(select(CVEDigestQueue).order_by(CVEDigestQueue.id)).all():
            pair=fresh.pop(row.identity,None)
            if pair is None:
                if row.approval:
                    db.delete(row)  # no longer pending in the original workflow
                    continue
                item=json.loads(row.item_json)
                vuln=db.scalar(select(Vulnerability).where(Vulnerability.key==row.vuln_key))
                if not vuln or (vuln.cve or "").strip().upper()!=(item.get("cve") or "").strip().upper():
                    db.delete(row)
                    continue
                review=db.scalar(select(Review).where(Review.vulnerability_id==vuln.id))
                if review and review.status!="queued" and not (
                    review.status=="pending" and review.matched_keyword=="等级未知"
                ):
                    db.delete(row)
                    continue
                pair=(item,row.message)
            else:
                item,msg=pair
                row.cve=delivery_cve(item)
                row.vuln_key=str(item.get("key") or "")
                row.item_json=json.dumps(item,ensure_ascii=False,default=str)
                row.message=msg
                row.approval=item.get("key") in approval_keys
            ordered.append(pair)
        for identity,(item,msg) in fresh.items():
            db.add(CVEDigestQueue(identity=identity,cve=delivery_cve(item),
                vuln_key=str(item.get("key") or ""),
                item_json=json.dumps(item,ensure_ascii=False,default=str),
                message=msg,approval=item.get("key") in approval_keys))
            ordered.append((item,msg))
        db.commit()

    # Same final severity, history and record-only checks as the original digest.
    eligible=filter_delivered_entries(ordered)
    kept={_queue_identity(item) for item,_ in eligible}
    discarded=[item for item,_ in ordered if _queue_identity(item) not in kept]
    _remove_digest_entries(discarded)
    return eligible


def _remove_digest_entries(items):
    if not items:
        return
    from sqlalchemy import delete
    from sqlalchemy.orm import Session
    from .core import engine, CVEDigestQueue
    identities=list({_queue_identity(item) for item in items})
    with Session(engine) as db:
        for offset in range(0,len(identities),300):
            db.execute(delete(CVEDigestQueue).where(
                CVEDigestQueue.identity.in_(identities[offset:offset+300])))
        db.commit()


def flush_digest():
    from .notifications import cve_delivery_guard
    with cve_delivery_guard():
        return _flush_digest_locked()


def _flush_digest_locked():
    digest=_active_digest.get()
    if digest is None:return {"notifications":0,"errors":[],"pushed":[]}
    if digest.get("include_pending_cves",True):
        add_approved_reviews_to_digest(digest)
    if digest.get("include_pending_articles",True):
        from .articles import pending_article_entries
        confirmed=pending_article_entries(digest["started_at"])
        confirmed_keys={item["key"] for item,_ in confirmed}
        digest["article"]=confirmed+[(item,msg) for item,msg in digest["article"]
            if item.get("key") not in confirmed_keys]
    config=current()
    # Match manual push behavior: DB-configured webhook first, then .env fallback.
    webhook=(config["wecom_webhook"] if config["wecom_enabled"] else "") or os.getenv("WECHAT_WEBHOOK_URL", "").strip()
    result={"notifications":0,"errors":[],"pushed":[]}
    for kind,label in (("vulnerability","漏洞情报"),("article","安全文章")):
        entries=digest[kind]
        if kind=="vulnerability":
            if not digest.get("include_pending_cves",True):
                continue
            entries=_persist_and_select_cves(entries,digest.get("approval_keys",set()))
            deferred=entries[MAX_CVES_PER_ROUND:]
            entries=entries[:MAX_CVES_PER_ROUND]
            result["deferred_cves"]=len(deferred)
            for item,_ in deferred:
                log_run(item,"direct","等待推送","本轮最多推送30条，顺延至下次推送")
        if kind=="article":
            from sqlalchemy.orm import Session
            from .core import engine
            from .articles import article_delivery_allowed
            with Session(engine) as db:
                entries=[(item,msg) for item,msg in entries if article_delivery_allowed(db,item,digest["started_at"])]
        if not entries:continue
        if not webhook:
            result["errors"].append(label+": 未启用或未配置企业微信机器人")
            for item,_ in entries:log_run(item,"article" if kind=="article" else "direct","推送未成功","无有效企业微信渠道")
            if kind=="article":
                from .articles import record_article_error
                record_article_error([item for item,_ in entries],"无有效企业微信渠道")
            continue
        header="## SCC CVE "+label+"汇总\n> **采集时间**："+datetime.now().astimezone().strftime("%Y-%m-%d %H:%M")+"\n> **情报数量**："+str(len(entries))+" 条\n"
        # The upstream formatter has already expanded the user-configured
        # Markdown template and appended the CVE's AI analysis (when enabled).
        # Do not rebuild a hard-coded card here: that would discard custom
        # fields, line breaks, links and other template content.
        # Use real newlines, not literal backslash-n sequences. The latter
        # appeared as "nn##" in WeCom and glued AI analysis to the next CVE.
        # Keep each saved template and its AI text intact. Separate entries
        # by blank lines only; avoid decorative horizontal rules.
        lines=[]
        for _, message in entries:
            body=normalize_digest_body(message)
            lines.append("\n\n"+body+"\n")

        # One UTF-8 budget at the digest layer avoids unintended double-splits.
        chunks=build_digest_chunks(header,entries,lines)

        for idx,(part,part_entries) in enumerate(chunks,1):
            payload=part if len(chunks)==1 else part.replace(
                header,header+f"> 第 {idx}/{len(chunks)} 部分\n",1
            )
            try:
                # Normal groups MUST fit exactly one WeCom message.
                # Standalone oversized entries may require multiple messages.
                if len(part_entries)>1 and _bytes(payload)>3720:
                    raise RuntimeError("分组消息超过单条安全上限，请检查分组逻辑")
                if not send_wecom_markdown(payload,url=webhook):
                    raise RuntimeError("机器人未确认发送成功")
                from .notifications import mark_wecom_delivered
                mark_wecom_delivered(part_entries)
                if kind=="vulnerability":
                    from .review import confirm_queued_delivery
                    from .manual_cve_push import confirm_manual_delivery
                    confirm_queued_delivery(part_entries)
                    confirm_manual_delivery(part_entries)
                    _remove_digest_entries(part_entries)
                result["notifications"]+=len(part_entries)
                result["pushed"].extend(
                    {"title":item.get("title"),"cve":item.get("cve"),
                     "from":item.get("from") or item.get("source"),"key":item.get("key"),"content_type":kind}
                    for item in part_entries
                )
                for item in part_entries:
                    log_run(item,"article" if kind=="article" else "direct","推送成功","合并推送")
                    if kind=="vulnerability" and item.get("severity") in ("高危","严重"):
                        from .review import resolve_unknown_reviews
                        resolve_unknown_reviews(item.get("cve"))
            except Exception as exc:
                result["errors"].append(label+f"（第 {idx}/{len(chunks)} 组）: "+str(exc)[:300])
                if kind=="article":
                    from .articles import record_article_error
                    record_article_error(part_entries,str(exc))
                for item in part_entries:
                    log_run(item,"article" if kind=="article" else "direct","推送失败",str(exc)[:500])
    return result

