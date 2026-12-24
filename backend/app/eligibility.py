"""Shared eligibility rules for RSS and Python crawler findings."""
import re
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
from .collection_config import whitelist_keywords, lookback_hours, allowed_severities

def keyword_matches(title, word):
    """*phrase* matches complete words in order, allowing whitespace between them."""
    if word.startswith("*") and word.endswith("*") and len(word)>2:
        parts=word[1:-1].split()
        if not parts:
            return False
        phrase=r"\s+".join(re.escape(part) for part in parts)
        return re.search(r"(?<![A-Za-z0-9_.])"+phrase+r"(?![A-Za-z0-9_])",title,re.IGNORECASE) is not None
    if word.casefold() == "php":
        # Do not treat .php file extensions as PHP technology mentions.
        return re.search(r"(?<![A-Za-z0-9_.])php(?![A-Za-z0-9_])", title, re.IGNORECASE) is not None
    return word in title

CVE_ONLY_TITLE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


# A period inside a version, hostname or file name is not a sentence end.
SENTENCE_END = re.compile(r"""(?:[。！？]+|[.!?]+(?=["'”’）)]*(?:\s|$)))["'”’）)]*""")


def first_two_sentences(description):
    text = str(description or "").strip()
    for number, end in enumerate(SENTENCE_END.finditer(text), 1):
        if number == 2:
            return text[:end.end()]
    return text


def keyword_text(item, *, vuldb=False):
    """VulDB uses only the opening two sentences, regardless of title."""
    if vuldb:
        return first_two_sentences(item.get("description")).casefold()
    title=str(item.get("title") or "").strip()
    if CVE_ONLY_TITLE.fullmatch(title):
        return str(item.get("description") or "").casefold()
    return title.casefold()


def matching_keywords(item, keywords=None, *, vuldb=False):
    """Return configured keywords matching the selected text, in order.

    Both evaluate() and this function use keyword_text() so the recorded
    matched keywords are identical to the actual filtering decision.
    """
    if keywords is None:
        keywords=whitelist_keywords()
    text=keyword_text(item, vuldb=vuldb)
    result=[]
    seen=set()
    for raw in keywords:
        word=str(raw).strip()
        if word and word.casefold() not in seen and keyword_matches(text,word.casefold()):
            result.append(word)
            seen.add(word.casefold())
    return result


def current_config():
    return {
        "severities":set(allowed_severities()),
        "hours":lookback_hours(),
        "keywords":[x.casefold() for x in whitelist_keywords()],
    }


def evaluate(item, config=None, *, vuldb=False):
    """Return (action, matched_keyword, rejection_reason): direct/review/filtered."""
    if config is None:
        config=current_config()
    if (item.get("severity") or "未知") not in config["severities"]:
        return None,None,"severity"
    if config["hours"]:
        raw=item.get("disclosure") or ""
        try:
            try:
                published=parsedate_to_datetime(raw)
            except (ValueError,TypeError,IndexError):
                published=datetime.fromisoformat(raw.replace("Z","+00:00"))
            if published.tzinfo is None:
                published=published.replace(tzinfo=timezone.utc)
        except (ValueError,TypeError,IndexError,OverflowError):
            return None,None,"missing_date"
        if published.astimezone(timezone.utc)<datetime.now(timezone.utc)-timedelta(hours=config["hours"]):
            return None,None,"date"
    text=keyword_text(item, vuldb=vuldb)
    direct=next((word for word in config["keywords"] if keyword_matches(text,word)),None)
    severity=item.get("severity") or "未知"
    cve=str(item.get("cve") or "").strip().upper()
    has_cve=bool(re.fullmatch(r"CVE-\d{4}-\d{4,}",cve))
    # Either a missing CVE or unknown severity requires keyword-matched
    # manual review, never a direct push.
    if not has_cve or severity=="未知":
        if direct:
            return "review","缺少CVE" if not has_cve else "等级未知",None
        return None,None,"keyword"
    if direct:return "direct",direct,None
    if config["keywords"]:
        return None,None,"keyword"
    return "direct",None,None
