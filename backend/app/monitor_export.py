"""Write the filtered monitoring groups, individual records and retained source payloads."""
import json
from datetime import datetime, timedelta, timezone
from io import BytesIO
from urllib.parse import urlsplit

from fastapi.responses import Response
from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

LOCAL = timezone(timedelta(hours=8))


def local_time(value):
    from .core import _disclosure_timestamp
    ts = _disclosure_timestamp(value)
    return datetime.fromtimestamp(ts, LOCAL).strftime("%Y-%m-%d %H:%M:%S") if ts is not None else value


def first_link(refs):
    for ref in refs:
        if isinstance(ref, str):
            try:
                url = urlsplit(ref)
                if url.scheme in ("http", "https") and url.hostname:
                    return ref
            except ValueError:
                continue
    return ""


def encode(value):
    return json.dumps(value, ensure_ascii=False, default=str)


def parts(value):
    # Preserve large descriptions/JSON as numbered consecutive cells across rows.
    return [value[i:i+16000] for i in range(0, len(value), 16000)] or [""]


class Sheet:
    def __init__(self, book, name, headers, widths):
        self.book, self.name, self.headers, self.widths = book, name, headers, widths
        self.start()

    def start(self):
        self.ws = self.book.create_sheet(self.name)
        self.ws.freeze_panes = "B2"
        for index, width in enumerate(self.widths, 1):
            self.ws.column_dimensions[get_column_letter(index)].width = width
        self.count = 0
        self.append(self.headers)

    def append(self, values):
        if self.count == 1048576:
            self.start()
        row = []
        for value in values:
            if isinstance(value, str):
                cell = WriteOnlyCell(self.ws, value=ILLEGAL_CHARACTERS_RE.sub("", value))
                cell.data_type = "s"
                if not self.count:
                    cell.font = Font(bold=True, color="FFFFFF")
                    cell.fill = PatternFill("solid", fgColor="215376")
                value = cell
            row.append(value)
        self.ws.append(row)
        self.count += 1


def workbook_response(groups, snapshots, *, reviews=False):
    book = Workbook(write_only=True)
    id_label = "审核ID" if reviews else "组ID"
    if reviews:
        statuses = {"pending":"待审核", "queued":"等待发送", "recorded":"已记录·不推送", "rejected":"已忽略"}
        summary = Sheet(book, "人工审核",
            [id_label,"记录ID","审核状态","处理时间","漏洞标题","CVE","危害等级","AI 研判状态",
             "AI 等级建议","AI 依据 URL","AI 核验说明","最近更新时间","命中关键词","审核原因",
             "来源","采集时间","披露时间","原始链接"],
            [12,12,18,23,60,24,12,16,16,55,55,23,30,25,24,23,23,55])
    else:
        summary = Sheet(book, "漏洞监控",
            ["组ID","等级","漏洞标题","内容类型","命中关键词","企业微信推送","CVE","来源","披露时间",
             "采集时间","原始链接","来源记录数","已推送记录数","最近推送时间"],
            [12,10,60,14,30,18,24,24,23,23,55,15,16,23])
    detail = Sheet(book, "原始数据",
        [id_label,"记录ID","CVE","来源","等级","漏洞标题","企业微信推送","推送时间","披露时间","采集时间",
         "最后发现时间","命中关键词","原始链接","分段序号","描述","修复建议","全部参考链接","完整记录JSON"],
        [12,12,24,24,10,55,18,23,23,23,23,32,55,12,65,50,55,80])
    raw = Sheet(book, "采集快照",
        [id_label,"记录ID","快照ID","运行编号","来源","原始CVE","原始等级","处理结果","处理原因","原始链接","分段序号","原始JSON"],
        [12,12,12,14,22,24,12,25,40,55,12,85])
    ids = {}
    for group, rows in groups:
        gid = group["review_id"] if reviews else group["id"]
        if reviews:
            ai = group["ai_result"] or {}
            summary.append([gid, group["id"], statuses[group["review_status"]], local_time(group["reviewed_at"]),
                group["title"], group["cve"], group["severity"] or "未知", "已 AI 研判" if ai else "未 AI 研判",
                ai.get("severity"), ai.get("evidence_url"), ai.get("verification"), local_time(ai.get("last_updated")),
                "、".join(group["matched_keywords"]), group["matched_keyword"], group["from"],
                local_time(group["first_seen"]), local_time(group["disclosure"]), first_link(group["references"])])
        else:
            summary.append([gid, group["severity"] or "未知", group["title"], "漏洞情报",
                "、".join(group["matched_keywords"]), group["delivery_status"], group["cve"], group["from"],
                local_time(group["disclosure"]), local_time(group["first_seen"]), first_link(group["references"]),
                group["group_count"], group["group_sent_count"], local_time(group["wecom_sent_at"])])
        for row in rows:
            ids[row["key"]] = (gid, row["id"])
            fields = [parts(value) for value in (row["description"] or "", row["solutions"] or "",
                                                 encode(row["references"]), encode(row))]
            for i in range(max(map(len, fields))):
                detail.append([gid, row["id"], row["cve"], row["from"], row["severity"] or "未知",
                    row["title"], "已推送" if row["wecom_sent"] else "未推送", local_time(row["wecom_sent_at"]),
                    local_time(row["disclosure"]), local_time(row["first_seen"]), local_time(row["last_seen"]),
                    "、".join(row["matched_keywords"]), first_link(row["references"]), i+1,
                    *(field[i] if i < len(field) else "" for field in fields)])
    missing = set(ids)
    if ids:
        for snapshot in snapshots:
            try:
                key = json.loads(snapshot.payload).get("key")
                if not key or key not in ids:
                    continue
            except (ValueError, AttributeError, TypeError):
                continue
            missing.discard(key)
            for n, chunk in enumerate(parts(snapshot.payload), 1):
                raw.append([*ids[key], snapshot.id, snapshot.run_id, snapshot.source, snapshot.cve,
                            snapshot.original_severity, snapshot.outcome, snapshot.reason, snapshot.url, n, chunk])
    for key in sorted(missing, key=ids.get):
        raw.append([*ids[key], None, None, "", "", "", "无匹配采集快照"])
    filename = "reviews.xlsx" if reviews else "vulnerabilities.xlsx"
    output = BytesIO()
    book.save(output)
    return Response(output.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control":"no-store"})
