"""Secondary CVEs mentioned in an intelligence item need independent verification.

The collector-supplied CVE keeps its normal eligibility path. A different CVE
mentioned in the title/description is only a candidate, never a direct push.
"""
import hashlib
import json
import re
from sqlalchemy import select
from sqlalchemy.orm import Session

from .core import engine, Vulnerability, log_run
from .review import Review

CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,}(?![A-Za-z0-9])",re.I)
REVIEW_REASON = "正文额外CVE待核实"


def secondary_cves(item):
    """Unique extra CVEs in title/description, excluding the source's primary CVE."""
    primary=str(item.get("cve") or "").strip().upper()
    if not CVE_RE.fullmatch(primary):
        return []
    found=[]
    for field in ("title","description"):
        for match in CVE_RE.finditer(str(item.get(field) or "")):
            cve=match.group().upper()
            if cve!=primary and cve not in found:
                found.append(cve)
    return found


def queue_secondary_cves(item,skip_history=False):
    """Create one distinct pending-review record per additional text CVE.

    Records are idempotent per upstream item key and CVE. Never amend the
    upstream main CVE, independently sourced rows, or a previous review decision.
    """
    cves=secondary_cves(item)
    if not cves or item.get("content_type") in ("article","article_review"):
        return []
    source_key=str(item.get("key") or "")
    if not source_key:
        return []
    added=[]
    # VulDB can also mention secondary CVEs in its description. Do not
    # recreate a known irrelevant CVE through this separate review path.
    if skip_history:
        from .filtered_cve_history import lookup_history, history_reason, HISTORY_OUTCOME
        remaining=[]
        for cve in cves:
            hit=lookup_history(engine,cve)
            if hit:
                log_run({**item,"cve":cve},"filtered",HISTORY_OUTCOME,history_reason(hit))
            else:
                remaining.append(cve)
        cves=remaining
    with Session(engine) as db:
        for cve in cves:
            key="text-cve:"+hashlib.sha256((source_key+"|"+cve).encode()).hexdigest()
            record=db.scalar(select(Vulnerability).where(Vulnerability.key==key))
            if record is not None:
                continue
            refs=item.get("references") or []
            if not refs and item.get("url"):
                refs=[item["url"]]
            record=Vulnerability(
                key=key,
                cve=cve,
                title=str(item.get("title") or cve)[:500],
                description=("正文发现额外CVE "+cve+"；采集器主CVE为 "+
                    str(item.get("cve") or "")+"。请确认此CVE是否为本文实际漏洞，"
                    "并单独核实其危害等级和影响范围。\n\n"+
                    str(item.get("description") or "")),
                severity="未知",
                disclosure=str(item.get("disclosure") or ""),
                solutions="",
                references=json.dumps(refs,ensure_ascii=False),
                tags=json.dumps(item.get("tags") or [],ensure_ascii=False),
                matched_keywords=json.dumps(item.get("matched_keywords") or [],ensure_ascii=False),
                source=str(item.get("from") or item.get("source") or ""),
                content_type="vulnerability",
                reason=json.dumps([REVIEW_REASON,"主CVE："+str(item.get("cve") or "")],ensure_ascii=False),
                pushed=False,
                wecom_sent=False,
            )
            db.add(record)
            db.flush()
            db.add(Review(vulnerability_id=record.id,status="pending",matched_keyword=REVIEW_REASON))
            added.append({"key":key,"title":record.title,"cve":cve,"from":record.source})
        db.commit()
    for extra in added:
        log_run(extra,"review","待审核",REVIEW_REASON+"；禁止自动推送")
    return added

