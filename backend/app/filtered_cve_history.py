"""Local CVE evidence from titled, graded intelligence that missed the whitelist.

Only new collection observations create records. No historical backfill, expiry,
whitelist-change scan, network request, or modification of review decisions.
"""
import logging
import re
from urllib.parse import urlparse
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from .core import FilteredCVEHistory
from .eligibility import matching_keywords

log=logging.getLogger(__name__)
CVE_RE=re.compile(r"CVE-\d{4}-\d{4,}",re.I)
KNOWN_SEVERITIES={"严重","高危","中危","低危"}
HISTORY_OUTCOME="过滤：历史CVE"


def normalized_cve(value):
    cve=str(value or "").strip().upper()
    return cve if CVE_RE.fullmatch(cve) else ""


def is_vuldb_url(url):
    """Identify the actual domain, not whether a source name contains VulDB."""
    try:
        host=(urlparse(str(url or "")).hostname or "").rstrip(".").lower()
    except ValueError:
        return False
    return host=="vuldb.com" or host.endswith(".vuldb.com")


def meaningful_title(value):
    # Exclude a bare CVE, lists of CVEs, punctuation and numeric placeholders.
    return any(ch.isalpha() for ch in CVE_RE.sub("",str(value or "").strip()))


def remember_unmatched(engine,item,keywords):
    """Save only one primary CVE with known grade and a real unmatched title.

    The same whitelist matcher is used for evidence and normal eligibility.
    Empty whitelist means no keyword filter, so it must never seed this table.
    Other filters (severity/time) are independent of the whitelist decision.
    """
    cve=normalized_cve(item.get("cve"))
    title=str(item.get("title") or "").strip()
    severity=item.get("severity")
    if (not cve or not meaningful_title(title) or severity not in KNOWN_SEVERITIES
            or not keywords or matching_keywords(item,keywords)):
        return False
    refs=item.get("references") or []
    url=item.get("url") or (refs[0] if isinstance(refs,list) and refs else "")
    try:
        with engine.begin() as conn:
            # Atomic under concurrent collectors, preserves the first evidence.
            result=conn.execute(insert(FilteredCVEHistory).values(
                cve=cve,title=title[:1000],severity=severity,
                source=str(item.get("from") or item.get("source") or "")[:120],
                source_url=str(url or "")[:2000]
            ).on_conflict_do_nothing(index_elements=["cve"]))
            return result.rowcount==1
    except SQLAlchemyError:
        # Cache unavailability cannot cause intelligence loss.
        log.exception("Failed to record filtered CVE history for %s",cve)
        return False


def lookup_history(engine,cve):
    cve=normalized_cve(cve)
    if not cve:
        return None
    try:
        with Session(engine) as db:
            row=db.get(FilteredCVEHistory,cve)
            if row is not None:
                return {"cve":row.cve,"title":row.title,"severity":row.severity,
                        "source":row.source}
    except SQLAlchemyError:
        # Fail open: process the incoming CVE normally instead of suppressing it.
        log.exception("Failed to query filtered CVE history for %s",cve)
    return None


def history_reason(hit):
    return "历史CVE命中：{}；来源：{}；等级：{}；标题：{}".format(
        hit["cve"],hit["source"],hit["severity"],hit["title"])
