"""Normalize scan dates to a calendar month, never infer a missing year from today."""
import re
from datetime import datetime


def scan_date(value, year=""):
    token = re.split(r"[ T]", value.strip(), maxsplit=1)[0]
    token = token.replace("/", "-").replace(".", "-").replace("年", "-").replace("月", "-").rstrip("日-")
    if re.fullmatch(r"\d{1,2}-\d{1,2}", token):
        if not year:
            raise ValueError("只有月日，请选择历史数据所属年份")
        token = f"{year}-{token}"
    for fmt in ("%Y-%m", "%Y-%m-%d", "%m-%d-%Y"):
        try:
            return datetime.strptime(token, fmt).strftime("%Y-%m")
        except ValueError:
            continue
    raise ValueError("请使用有效的年月、年月日或月日")
