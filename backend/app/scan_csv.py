"""CSV helpers shared by both scan import and export endpoints."""
import csv
from io import StringIO


def csv_rows(data):
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        content = data.decode("utf-16")
    else:
        try:
            content = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            content = data.decode("gb18030")
    if "\x00" in content:
        raise ValueError("Unexpected binary data")
    # Inspect headers only. Long plugin output often contains tabs and commas.
    lines = content.split("\n", 30)[:30]
    header = next((s for s in lines if "finding name" in s.lower() and "affected hosts" in s.lower()), "")
    separator = max(",;\t", key=header.count)
    return csv.reader(StringIO(content, newline=""), delimiter=separator, strict=True)


def csv_field(value):
    if value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value
