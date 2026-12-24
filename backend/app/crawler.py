"""Independent crawler script editor, host Python subprocess execution and JSON v1 ingestion.
RSS code and configuration are intentionally untouched.
"""
import json
import hashlib
import re
import subprocess
import sys
from datetime import datetime, timezone, timedelta
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Integer, String, Text, DateTime, select, Boolean
from sqlalchemy.orm import Mapped, mapped_column, Session
from .core import Base, engine, auth

class CrawlerScript(Base):
    __tablename__="crawler_scripts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    code: Mapped[str] = mapped_column(Text)
    content_type: Mapped[str] = mapped_column(String(30),default="vulnerability",nullable=False)
    ai_enabled: Mapped[bool] = mapped_column(Boolean,default=False,nullable=False)
    priority: Mapped[int] = mapped_column(Integer,default=50,nullable=False,server_default="50")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda:datetime.now(timezone.utc))

class CrawlerFinding(Base):
    __tablename__="crawler_findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    script_id: Mapped[int] = mapped_column(Integer, index=True)
    url: Mapped[str] = mapped_column(Text)
    cve: Mapped[str] = mapped_column(String(40), index=True, default="")
    title: Mapped[str] = mapped_column(String(500))
    severity: Mapped[str] = mapped_column(String(20), default="未知")
    payload: Mapped[str] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda:datetime.now(timezone.utc))

Base.metadata.create_all(engine)
from sqlalchemy import inspect, text
if "content_type" not in {c["name"] for c in inspect(engine).get_columns("crawler_scripts")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE crawler_scripts ADD COLUMN content_type VARCHAR(30) NOT NULL DEFAULT 'vulnerability'"))
if "ai_enabled" not in {c["name"] for c in inspect(engine).get_columns("crawler_scripts")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE crawler_scripts ADD COLUMN ai_enabled BOOLEAN NOT NULL DEFAULT 0"))
if "priority" not in {c["name"] for c in inspect(engine).get_columns("crawler_scripts")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE crawler_scripts ADD COLUMN priority INTEGER NOT NULL DEFAULT 50"))
router=APIRouter(prefix="/api/v1/crawlers",dependencies=[Depends(auth)])
CVE=re.compile(r"^CVE-\d{4}-\d{4,}$",re.I)
LEVELS={"严重","高危","中危","低危","未知"}
class ScriptInput(BaseModel):
    name:str=Field(min_length=1,max_length=100)
    code:str=Field(min_length=1,max_length=100000)
    content_type:str=Field(default="vulnerability")
    ai_enabled:bool=False
    priority:int=Field(default=50,ge=1,le=100)

def dto(x):
    return {"id":x.id,"name":x.name,"code":x.code,"content_type":("article" if x.content_type=="article_review" else x.content_type),"ai_enabled":x.ai_enabled,"priority":x.priority,"updated_at":x.updated_at}

def validate_item(item,index,content_type="vulnerability"):
    if not isinstance(item,dict):raise ValueError(f"items[{index}] 必须为对象")
    title=item.get("title")
    url=item.get("url")
    if not isinstance(title,str) or not title.strip() or len(title)>500:
        raise ValueError(f"items[{index}].title 必须是非空字符串（最多500字）")
    from urllib.parse import urlparse
    article=content_type in ("article","article_review")
    if article and (url is None or (isinstance(url,str) and not url.strip())):
        url=""
    elif not isinstance(url,str) or len(url)>2000 or urlparse(url).scheme not in ("https","http") or not urlparse(url).hostname:
        raise ValueError(f"items[{index}].url 必须是有效 HTTP(S) 地址")
    cve=(item.get("cve") or "").upper()
    if not isinstance(cve,str) or (cve and not CVE.fullmatch(cve)):
        raise ValueError(f"items[{index}].cve 格式错误")
    severity=item.get("severity") or "未知"
    if severity not in LEVELS:raise ValueError(f"items[{index}].severity 不支持：{severity}")
    score=item.get("cvss_score")
    if score is not None and (type(score) not in (float,int) or not 0<=score<=10):
        raise ValueError(f"items[{index}].cvss_score 必须在0到10之间")
    for key in ("description","solutions","disclosure"):
        if key in item and not isinstance(item[key],str):raise ValueError(f"items[{index}].{key} 必须为字符串")
    # Keep publication-date parsing in the collection flow so a bad/missing
    # article date is recorded as an individual skip instead of aborting the script.
    if "tags" in item and (not isinstance(item["tags"],list) or not all(isinstance(t,str) for t in item["tags"])):
        raise ValueError(f"items[{index}].tags 必须为字符串数组")
    source=item.get("source")
    if source is not None and (not isinstance(source,str) or len(source.strip())>100):
        raise ValueError(f"items[{index}].source 必须为不超过100字的字符串")
    result={**item,"url":url,"cve":cve,"severity":severity}
    if len(json.dumps(result,ensure_ascii=False))>30000:raise ValueError(f"items[{index}] 超出大小限制")
    return result

def run_script(code, strict=True, content_type="vulnerability"):
    # Runs with the same OS permissions as the backend service; trusted admins only.
    command=[sys.executable,"-c",code]
    try:
        proc=subprocess.run(command,input="",text=True,capture_output=True,timeout=35)
    except FileNotFoundError:
        raise HTTPException(503,"服务器 Python 解释器不可用")
    except subprocess.TimeoutExpired:
        raise HTTPException(408,"爬虫执行超过35秒")
    if len(proc.stdout)>2_000_000 or len(proc.stderr)>100_000:
        raise HTTPException(422,"脚本输出超出大小限制")
    if not strict:
        # Preview is for debugging: arbitrary text, JSON, and failure messages are all valid output.
        return {"stdout":proc.stdout,"stderr":proc.stderr,"exit_code":proc.returncode}
    if proc.returncode:
        raise HTTPException(422,{"stdout":proc.stdout[-3000:],"stderr":proc.stderr[-3000:],"exit_code":proc.returncode})
    try:payload=json.loads(proc.stdout)
    except ValueError:raise HTTPException(422,"stdout 必须仅输出一个 JSON 对象；日志请写入 stderr")
    if not isinstance(payload,dict) or payload.get("version")!="1.0" or not isinstance(payload.get("items"),list):
        raise HTTPException(422,"输出必须为 {version:'1.0',items:[...]}")
    if len(payload["items"])>500:raise HTTPException(422,"单次最多500条")
    try:items=[validate_item(item,i,content_type) for i,item in enumerate(payload["items"])]
    except (ValueError,TypeError) as exc:raise HTTPException(422,str(exc))
    return {"items":items,"stderr":proc.stderr[-3000:],"count":len(items)}

@router.get("")
def list_scripts():
    with Session(engine) as db:
        return {"code":0,"data":[dto(x) for x in db.scalars(select(CrawlerScript).order_by(CrawlerScript.priority,CrawlerScript.id)).all()]}

@router.post("")
def create_script(body:ScriptInput):
    with Session(engine) as db:
        if db.scalar(select(CrawlerScript).where(CrawlerScript.name==body.name)):raise HTTPException(409,"名称已存在")
        x=CrawlerScript(name=body.name,code=body.code,content_type=("article" if body.content_type=="article_review" else body.content_type),ai_enabled=body.ai_enabled,priority=body.priority)
        db.add(x);db.commit();db.refresh(x)
        return {"code":0,"data":dto(x)}

@router.put("/{script_id}")
def update_script(script_id:int,body:ScriptInput):
    with Session(engine) as db:
        x=db.get(CrawlerScript,script_id)
        if not x:raise HTTPException(404,"脚本不存在")
        if db.scalar(select(CrawlerScript).where(CrawlerScript.name==body.name,CrawlerScript.id!=script_id)):raise HTTPException(409,"名称已存在")
        x.name=body.name;x.code=body.code;x.content_type=("article" if body.content_type=="article_review" else body.content_type);x.ai_enabled=body.ai_enabled;x.updated_at=datetime.now(timezone.utc)
        if "priority" in body.model_fields_set:x.priority=body.priority
        db.commit();return {"code":0,"data":dto(x)}

@router.delete("/{script_id}")
def delete_script(script_id:int):
    with Session(engine) as db:
        x=db.get(CrawlerScript,script_id)
        if not x:raise HTTPException(404,"脚本不存在")
        db.delete(x);db.commit()
    return {"code":0,"message":"deleted"}

@router.post("/{script_id}/test")
def test_script(script_id:int):
    with Session(engine) as db:
        x=db.get(CrawlerScript,script_id)
        if not x:raise HTTPException(404,"脚本不存在")
        code=x.code
    return {"code":0,"data":run_script(code,strict=False)}

@router.post("/{script_id}/collect")
def _collect_script(script_id:int):
    from .core import _active_run
    # Direct/manual collection must create a CollectionRun as well, so its
    # per-item records are visible in the same run-detail screen as scheduled jobs.
    if _active_run.get() is None:
        return collect_script(script_id)
    with Session(engine) as db:
        x=db.get(CrawlerScript,script_id)
        if not x:raise HTTPException(404,"脚本不存在")
        code=x.code
        script_name=x.name
        content_type=x.content_type
        ai_enabled=x.ai_enabled
    if content_type=="article_review":content_type="article"
    result=run_script(code,content_type=content_type)
    from .core import Vulnerability, log_run
    from .eligibility import evaluate, current_config
    from .filtered_cve_history import (is_vuldb_url, lookup_history, remember_unmatched,
        history_reason, HISTORY_OUTCOME)
    from .review import Review, has_unknown_pending_review, resolve_unknown_reviews
    from .worker import upsert
    from .legacy_notify import send_vulnerability
    run_id=_active_run.get()
    inserted=0
    direct=0
    review_count=0
    filtered=0
    filtered_history=0
    history_added=0
    notified=0
    notification_errors=[]
    duplicates=[]
    pushed=[]
    pending=[]
    events=[]
    collection_time=datetime.now().astimezone().isoformat(timespec="seconds")
    from .collection_config import article_lookback_hours
    article_window_hours=article_lookback_hours()
    for item_index,item in enumerate(result["items"]):
        source=(item.get("source") or "").strip() or script_name
        item={**item,"source":source}
        from .core import record_raw_item, update_raw_item
        raw_id=record_raw_item(item,source_type="Python",content_type=content_type,run_id=run_id)
        vuldb=content_type=="vulnerability" and is_vuldb_url(item.get("url"))
        if vuldb:
            hit=lookup_history(engine,item.get("cve"))
            if hit:
                filtered+=1
                filtered_history+=1
                update_raw_item(raw_id,outcome=HISTORY_OUTCOME,reason=history_reason(hit))
                continue
        if content_type=="vulnerability" and not vuldb and item.get("severity")=="未知" and item.get("cve"):
            from .collector import nvd_severity
            with Session(engine) as check_db:
                known=check_db.scalar(select(Vulnerability.id).where(Vulnerability.cve==item["cve"]))
            if not known:item["severity"]=nvd_severity(item["cve"])
        if content_type=="vulnerability":
            config=current_config()
            tier,keyword,rejected=evaluate(item,config,vuldb=vuldb)
            if not vuldb:
                history_added+=int(remember_unmatched(engine,item,config["keywords"]))
        else:
            tier,keyword,rejected="article",None,None
        update_raw_item(raw_id,severity=item.get("severity"),
                        outcome=("过滤："+rejected if rejected else ("安全文章" if tier=="article" else ("直接处理" if tier=="direct" else "待人工审核"))),
                        reason=(rejected or keyword or ""))
        if rejected:
            filtered+=1
            continue
        key=hashlib.sha256(("crawler:"+str(script_id)+":"+item["url"]).encode()).hexdigest()
        if content_type=="vulnerability":
            old_table=Vulnerability.__table__
            with engine.connect() as conn:
                historical=conn.scalar(select(old_table.c.id).where(
                    old_table.c.key==key,old_table.c.content_type.in_(("article","article_review"))))
            if historical is not None:
                key=hashlib.sha256(("cve:"+key).encode()).hexdigest()
        from .eligibility import matching_keywords
        normalized={"key":key,"title":item["title"],"description":item.get("description") or "",
                    "severity":item["severity"],"cve":item["cve"],
                    "disclosure":item.get("disclosure") or "",
                    "solutions":item.get("solutions") or "",
                    "references":[item["url"]] if item["url"] else [],"tags":item.get("tags") or [],
                    "from":source,"reason":[],"content_type":content_type,
                    "matched_keywords":matching_keywords(item,vuldb=vuldb) if content_type=="vulnerability" else []}

        # A missing link requires review even when the publication time is missing/old.
        # Record it independently, never send directly, and keep its approval state on refresh.
        if content_type in ("article","article_review") and not item["url"]:
            from .articles import save_article, article_confirmation_status
            article_key, created, delivered = save_article(normalized)
            normalized["key"] = article_key
            inserted += int(created)
            approval = article_confirmation_status(article_key)
            status = "重复跳过" if delivered else ("等待推送" if approval=="queued" else "文章待确认")
            why = "无 URL，历史已推送" if delivered else (
                "无 URL，已确认，等待下次文章合并推送" if approval=="queued" else "文章未提供 URL，等待确认推送")
            if delivered:
                duplicates.append({"title":item["title"],"cve":item["cve"],"reason":why})
            update_raw_item(raw_id,outcome=status,reason=why)
            log_run(normalized,"article",status,why,run_id=run_id)
            events.append({"id":f"article-{script_id}-{item_index}","key":article_key,"source":source,"title":item["title"],
                "cve":item.get("cve") or "","tier":"article","status":status,
                "detail":why,"url":"","published_at":item.get("disclosure") or ""})
            continue

        # Security articles must have a real publication timestamp within the
        # trailing 24 hours. Do not substitute collection time for publication time.
        if content_type in ("article","article_review"):
            published_raw=(item.get("disclosure") or "").strip()
            event={"id":f"article-{script_id}-{item_index}","source":source,"title":item["title"],
                   "cve":item.get("cve") or "","tier":"article","status":"","detail":"",
                   "url":item["url"],"published_at":published_raw}
            reject_reason=""
            if not published_raw:
                reject_reason="文章未提供发布时间，无法确认是否属于最近24小时"
                event["status"]="时间缺失，跳过"
            else:
                try:
                    published=datetime.fromisoformat(published_raw.replace("Z","+00:00"))
                    if published.tzinfo is None:
                        raise ValueError("发布时间未包含时区")
                    published_utc=published.astimezone(timezone.utc)
                    now_utc=datetime.now(timezone.utc)
                    if published_utc < now_utc-timedelta(hours=article_window_hours):
                        reject_reason="文章发布时间早于最近24小时窗口"
                        event["status"]="超出24小时，跳过"
                    elif published_utc > now_utc:
                        reject_reason="文章发布时间晚于当前时间"
                        event["status"]="发布时间异常，跳过"
                except (ValueError,TypeError,OverflowError) as exc:
                    reject_reason="发布时间格式无效："+str(exc)[:180]
                    event["status"]="发布时间无效，跳过"
            if reject_reason:
                update_raw_item(raw_id,outcome=event["status"],reason=reject_reason)
                event["detail"]=reject_reason
                filtered+=1
                log_run(normalized,"article",event["status"],reject_reason,run_id=run_id)
                events.append(event)
                continue

        if content_type in ("article","article_review"):
            from .articles import save_article, record_article_error
            article_key, created, delivered = save_article(normalized)
            normalized["key"] = article_key
            event["key"] = article_key
            inserted += int(created)
            if delivered:
                duplicates.append({"title":item["title"],"cve":item["cve"],"reason":"文章 URL 已成功推送"})
                update_raw_item(raw_id,outcome="重复",reason="文章 URL 已成功推送")
                event["status"]="重复跳过"
                event["detail"]="重复文章：文章 URL 已成功推送，本次不重复推送"
                log_run(normalized,"article",event["status"],event["detail"],run_id=run_id)
                events.append(event)
                continue
            try:
                outcome=send_vulnerability(normalized,ai_enabled=False)
                if outcome and outcome.get("queued"):
                    event["status"]="待合并推送"
                    event["detail"]="已进入安全文章合并推送队列，等待本次采集结束统一发送"
                elif outcome and any(outcome.values()):
                    notified+=1
                    event["status"]="推送成功"
                    event["detail"]="通知渠道已确认发送"
                    pushed.append({"title":item["title"],"cve":item.get("cve") or ""})
                else:
                    event["status"]="推送未成功"
                    event["detail"]="没有有效通知渠道，或通知渠道未确认发送"
                    record_article_error([normalized], event["detail"])
                log_run(normalized,"article",event["status"],event["detail"],run_id=run_id)
            except Exception as exc:
                event["status"]="推送失败"
                event["detail"]=str(exc)[:1000]
                log_run(normalized,"article",event["status"],event["detail"],run_id=run_id)
                notification_errors.append(str(exc)[:160])
                record_article_error([normalized], str(exc))
            events.append(event)
            continue

        with Session(engine) as db:
            url_fingerprint=hashlib.md5(item["url"].encode("utf-8")).hexdigest()
            old=next((record for record in db.scalars(select(CrawlerFinding).where(CrawlerFinding.script_id==script_id)).all() if hashlib.md5(record.url.encode("utf-8")).hexdigest()==url_fingerprint),None)
            existing_key=db.scalar(select(Vulnerability.id).where(Vulnerability.key==key))
            if old is None:
                db.add(CrawlerFinding(script_id=script_id,url=item["url"],cve=item["cve"],title=item["title"],severity=item["severity"],payload=json.dumps(item,ensure_ascii=False)))
                inserted+=1
            else:
                duplicates.append({"title":item["title"],"cve":item["cve"],"reason":"相同 URL 已采集"})
                old.cve=item["cve"]
                old.title=item["title"]
                old.severity=item["severity"]
                old.payload=json.dumps(item,ensure_ascii=False)
            new_cve=bool(item["cve"]) and not bool(db.scalar(select(Vulnerability.id).where(Vulnerability.cve==item["cve"])))
            pending_upgrade=(content_type=="vulnerability" and tier=="direct" and item["severity"] in ("高危","严重") and has_unknown_pending_review(db,item.get("cve")))
            notify=upsert(db,normalized,content_type=="vulnerability")
            if pending_upgrade:
                notify=True
            vuln=db.scalar(select(Vulnerability).where(Vulnerability.key==key))
            review=db.scalar(select(Review).where(Review.vulnerability_id==vuln.id))
            if review and content_type=="vulnerability" and not (pending_upgrade and review.status=="pending" and review.matched_keyword=="等级未知"):
                notify=False
            elif tier=="review" and content_type=="vulnerability":
                db.add(Review(vulnerability_id=vuln.id,status="pending",matched_keyword=keyword or "待人工确认"))
                db.commit()
                notify=False
        if old is not None or existing_key is not None:
            update_raw_item(raw_id,outcome="重复",reason="相同 URL 或已有漏洞记录")
        if tier=="direct":
            direct+=1
        elif tier=="review":
            review_count+=1
        if tier=="review":pending.append({"title":item["title"],"cve":item["cve"]})
        if content_type=="vulnerability":
            from .extra_cve_review import queue_secondary_cves
            secondary=queue_secondary_cves(normalized,skip_history=vuldb)
            review_count+=len(secondary)
            pending.extend({"title":x["title"],"cve":x["cve"]} for x in secondary)

        log_run(normalized,tier,"待推送" if notify else ("待审核" if tier=="review" else "未推送"),keyword or "",run_id=run_id)
        if notify:
            try:
                outcome=send_vulnerability(normalized,ai_enabled=new_cve)
                if outcome and outcome.get("queued"):
                    log_run(normalized,tier,"待合并推送",run_id=run_id)
                elif outcome and any(outcome.values()):
                    notified+=1
                    log_run(normalized,tier,"推送成功",run_id=run_id)
                    pushed.append({"title":item["title"],"cve":item["cve"]})
                    if tier=="direct" and item["severity"] in ("高危","严重"):
                        resolve_unknown_reviews(item.get("cve"))
                else:
                    log_run(normalized,tier,"推送未成功","无有效通知渠道或被推送规则过滤",run_id=run_id)
            except Exception as exc:
                log_run(normalized,tier,"推送失败",str(exc),run_id=run_id)
                notification_errors.append(str(exc)[:160])
    return {"code":0,"data":{"inserted":inserted,"count":result["count"],
            "direct":direct,"review_count":review_count,"filtered":filtered,"content_type":content_type,
            "filtered_history":filtered_history,"history_added":history_added,
            "notifications":notified,"notification_errors":notification_errors,
            "duplicates":duplicates,"pushed":pushed,"pending":pending,"events":events,
            "article_time_window_hours":article_window_hours if content_type in ("article","article_review") else None,
            "stderr":result["stderr"]}}

def collect_script(script_id:int):
    from .core import _active_run,begin_run,finish_run
    existing=_active_run.get()
    if existing:return _collect_script(script_id)
    from .notification_digest import begin_digest,end_digest,flush_digest
    run_id=begin_run("Python 爬虫")
    token=_active_run.set(run_id)
    with Session(engine) as db:
        script=db.get(CrawlerScript,script_id)
        is_article=script is not None and script.content_type in ("article","article_review")
    digest_token=begin_digest(include_pending_cves=not is_article,include_pending_articles=is_article)
    try:
        result=_collect_script(script_id)
        delivery=flush_digest()
        result["data"]["notifications"]+=delivery["notifications"]
        result["data"]["notification_errors"].extend(delivery["errors"])
        result["data"]["pushed"].extend(delivery["pushed"])
        finish_run(run_id,"部分失败" if result["data"]["notification_errors"] else "完成",
                   {"details":[{"name":str(script_id),"adapter":"python","http_status":None,"status":"partial" if result["data"]["notification_errors"] else "done",**result["data"]}],"errors":delivery["errors"]})
        return result
    except Exception as exc:
        finish_run(run_id,"失败",{"error":str(exc),"details":[{"name":str(script_id),"adapter":"python","status":"error","error":str(exc)}]})
        raise
    finally:
        end_digest(digest_token)
        _active_run.reset(token)

@router.post("/collect-all")
def collect_all_scripts():
    """Run all Python crawlers and send one digest per content type."""
    from .core import _active_run,begin_run,finish_run
    from .notification_digest import begin_digest,end_digest,flush_digest
    run_id=begin_run("全部 Python 爬虫")
    token=_active_run.set(run_id)
    digest_token=begin_digest()
    try:
        with Session(engine) as db:
            ids=db.scalars(select(CrawlerScript.id).order_by(CrawlerScript.priority,CrawlerScript.id)).all()
        details=[]
        for script_id in ids:
            try:
                result=_collect_script(script_id)["data"]
                details.append({"id":script_id,"name":str(script_id),"adapter":"python","status":"partial" if result["notification_errors"] else "done",**result})
            except Exception as exc:
                details.append({"id":script_id,"name":str(script_id),"adapter":"python","status":"error","error":str(exc)[:500]})
        delivery=flush_digest()
        errors=list(delivery["errors"])
        if errors:details.append({"name":"合并推送","adapter":"notification","status":"error","error":"；".join(errors)})
        state="部分失败" if errors or any(x["status"] in ("partial","error") for x in details) else "完成"
        finish_run(run_id,state,{"details":details,"errors":errors,"notifications":delivery["notifications"]})
        return {"code":0,"data":{"total":len(ids),"success":sum(x["status"]=="done" for x in details),"details":details,"notifications":delivery["notifications"]}}
    except Exception as exc:
        finish_run(run_id,"失败",{"error":str(exc),"errors":[str(exc)]})
        raise
    finally:
        end_digest(digest_token)
        _active_run.reset(token)

@router.get("/findings")
def list_findings():
    with Session(engine) as db:
        rows=db.scalars(select(CrawlerFinding).join(CrawlerScript, CrawlerScript.id==CrawlerFinding.script_id).where(CrawlerScript.content_type=="vulnerability").order_by(CrawlerFinding.first_seen.asc(),CrawlerFinding.id.asc())).all()
        groups={}
        for row in rows:
            key=row.cve.upper() if row.cve else "ID-"+str(row.id)
            groups.setdefault(key,[]).append({"id":row.id,"script_id":row.script_id,"first_seen":row.first_seen,**json.loads(row.payload)})
        return {"code":0,"data":[{"cve":k if not k.startswith("ID-") else "","count":len(v),"items":v} for k,v in groups.items()]}
