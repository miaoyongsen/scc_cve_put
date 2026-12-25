"""Normalize scan dates to a calendar month without guessing a missing year."""
import re
import unicodedata
from datetime import datetime, timedelta

MONTHS = {name[:length]: i for i, name in enumerate(
    "january february march april may june july august september october november december".split(), 1)
    for length in (3, len(name))}
MONTHS["sept"] = 9


def scan_date(value, year="", *, month_year=False):
    token = unicodedata.normalize("NFKC", value).strip(" \t\r\n'\ufeff\u200b").lower()
    if not token:
        raise ValueError("日期为空")
    token = re.sub(r"(?:t|\s+)\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:\s*[ap]m)?(?:z|[+-]\d\d:?\d\d)?$", "", token)
    if re.fullmatch(r"[2-6]\d{4}(?:\.\d+)?", token):
        return (datetime(1899, 12, 30) + timedelta(days=int(float(token)))).strftime("%Y-%m")
    if re.fullmatch(r"\d{6}(?:\d{2})?", token):
        token = token[:4] + "-" + token[4:6] + ("-" + token[6:] if len(token) == 8 else "")
    token = re.sub(r"[/.,年月\s–—-]+", "-", token.rstrip("日")).rstrip("-")
    parts = token.split("-")
    # A tracker may use an Excel mmm-yy display, e.g. Nov-24 for November 2024.
    if month_year and len(parts) == 2 and parts[0] in MONTHS and re.fullmatch(r"\d{2}", parts[1]):
        return f"20{parts[1]}-{MONTHS[parts[0]]:02d}"
    if len(parts) in (2, 3) and parts[1] in MONTHS and len(parts[0]) < 3:
        parts[0], parts[1] = parts[1], parts[0]
    if len(parts) == 2 and len(parts[1]) == 4:
        parts.reverse()
    parts = [str(MONTHS.get(p, p)) for p in parts]
    if len(parts) == 2 and all(re.fullmatch(r"\d{1,2}", p) for p in parts):
        if not year:
            raise ValueError("只有月日，请选择历史数据所属年份")
        parts.insert(0, str(year))
    elif len(parts) == 3 and len(parts[0]) <= 2 and len(parts[2]) in (2, 4):
        # Month first, unless the first number cannot be a month.
        if parts[0].isdigit() and int(parts[0]) > 12:
            parts[0], parts[1] = parts[1], parts[0]
        y = parts.pop()
        parts.insert(0, "20" + y if len(y) == 2 else y)
    if len(parts) in (2, 3) and re.fullmatch(r"[1-9]\d{3}", parts[0]) and all(
            re.fullmatch(r"\d{1,2}", p) for p in parts[1:]):
        try:
            return datetime(int(parts[0]), int(parts[1]), int(parts[2]) if len(parts) == 3 else 1).strftime("%Y-%m")
        except ValueError:
            pass
    raise ValueError("请检查日期是否有效，支持 2026-12、2026/12/14、12/14、14-Dec 等格式")
