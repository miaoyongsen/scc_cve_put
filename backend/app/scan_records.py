"""Excel scan findings, independent of the managed vulnerability register."""
from datetime import datetime
from io import BytesIO
from pathlib import Path
from typing import Annotated, Literal
from zipfile import ZipFile

import xlrd
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from openpyxl import Workbook, load_workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter
from pydantic import BaseModel, Field
from sqlalchemy import JSON, Integer, delete, func, insert, select
from sqlalchemy.orm import Mapped, Session, mapped_column

from .core import Base, auth, engine
from .tabular_import import MAX_BYTES, normalize_header

router = APIRouter(prefix="/api/v1/scan-records", dependencies=[Depends(auth)])
HEADERS = ("#", "Category", "Severity", "Status", "CVE", "Finding Name",
           "Historical Appearance", "First Discovery", "Days Outstanding",
           "Description", "Recommendation", "Affected Hosts", "Affected Ports",
           "Plugin Output", "Source", "Owner")
DISPLAY_HEADERS = ("漏扫月份", "漏扫类型") + HEADERS
LABELS = {normalize_header(h): h for h in HEADERS[1:]}
LABELS.update({"recommendations": "Recommendation",
               "historicalappearances": HEADERS[6], "historicalappearancecount": HEADERS[6]})


class ScanRecord(Base):
    __tablename__ = "scan_records"
    __table_args__ = {"sqlite_autoincrement": True}
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    fields: Mapped[dict] = mapped_column(JSON, nullable=False)


ScanRecord.__table__.create(engine, checkfirst=True)


def sheet_index(names, name):
    if not names:
        raise HTTPException(422, "Excel 中没有工作表")
    if not name:
        return 0
    if name not in names:
        raise HTTPException(422, f"未找到工作表「{name}」，未导入任何记录。可选工作表有 {'、'.join(names[:12])}")
    return names.index(name)


def read_excel(data, name, severity):
    stream = BytesIO(data)
    if data.startswith(b"PK"):
        with ZipFile(stream) as archive:
            if sum(f.file_size for f in archive.infolist()) > 256 * 1024**2:
                raise HTTPException(413, "工作簿解压后超过 256 MB，请拆分导入")
        book = load_workbook(stream, read_only=True, data_only=True, keep_links=False)
        try:
            sheets = book.worksheets
            sheet = sheets[sheet_index([s.title for s in sheets], name)]
            return sheet.title, parse_rows(sheet.values, severity)
        finally:
            book.close()
    with xlrd.open_workbook(file_contents=data, on_demand=True) as book:
        sheet = book.sheet_by_index(sheet_index(book.sheet_names(), name))
        rows = ([xlrd.xldate_as_datetime(c.value, book.datemode)
                 if c.ctype == xlrd.XL_CELL_DATE else c.value for c in sheet.row(i)]
                for i in range(sheet.nrows))
        return sheet.name, parse_rows(rows, severity)


def cell_text(value):
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat(sep=" ") if value.time() != datetime.min.time() else value.date().isoformat()
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def parse_rows(rows, severity):
    columns = {}
    records = []
    skipped = 0
    target = severity.strip().casefold()
    for n, row in enumerate(rows, 1):
        if not columns:
            if n > 30:
                break
            labels = [LABELS.get(normalize_header(v)) for v in row]
            if "Finding Name" not in labels or "Affected Hosts" not in labels:
                continue
            for i, label in enumerate(labels):
                if label:
                    if label in columns:
                        raise HTTPException(422, f"第 {n} 行存在重复列 {label}")
                    columns[label] = i
            if target and "Severity" not in columns:
                raise HTTPException(422, "工作表缺少 Severity 列，无法按等级导入")
            continue
        fields = {h: cell_text(row[i]) for h, i in columns.items() if i < len(row)}
        if any(v.strip() for v in fields.values()):
            if target and fields.get("Severity", "").strip().casefold() != target:
                skipped += 1
                continue
            records.append({"fields": fields})
    if not columns:
        raise HTTPException(422, "前 30 行未识别到漏扫表头，请检查 Finding Name 和 Affected Hosts 列")
    if not records and skipped:
        raise HTTPException(422, f"未找到 Severity 为「{severity.strip()}」的记录，未导入任何数据")
    if not records:
        raise HTTPException(422, "工作表没有可导入的数据")
    return records, skipped


@router.post("/import")
def import_records(
    file: UploadFile = File(...),
    sheet_name: str = Form(""),
    severity: str = Form(""),
    scan_month: str = Form(..., pattern=r"^[1-9][0-9]{3}-(0[1-9]|1[0-2])$"),
    scan_type: Literal["内网", "外网"] = Form(...),
):
    if Path(file.filename or "").suffix.lower() not in (".xlsx", ".xlsm", ".xls"):
        raise HTTPException(415, "请选择 .xlsx、.xls 或 .xlsm 文件")
    data = file.file.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise HTTPException(413, "文件不能为空，最大 20 MB")
    try:
        title, (records, skipped) = read_excel(data, sheet_name, severity)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(422, "无法读取 Excel，请检查文件格式或是否加密") from exc
    for record in records:
        record["fields"].update({"漏扫月份": scan_month, "漏扫类型": scan_type})
    with Session(engine) as db, db.begin():
        db.execute(insert(ScanRecord), records)
    return {"sheet": title, "count": len(records), "skipped": skipped}


class ScanSelection(BaseModel):
    ids: list[Annotated[int, Field(strict=True, gt=0, le=2**63-1)]] = Field(min_length=1, max_length=500)


@router.post("/bulk-delete")
def bulk_delete(selection: ScanSelection):
    ids = set(selection.ids)
    with Session(engine) as db, db.begin():
        result = db.execute(delete(ScanRecord).where(ScanRecord.id.in_(ids)))
        if result.rowcount != len(ids):
            raise HTTPException(409, "选中的部分记录已不存在，本次未删除，请刷新后重新选择")
    return {"deleted": len(ids)}


@router.get("")
def list_records(page: int = Query(1, ge=1), page_size: int = Query(20, ge=1, le=100)):
    with Session(engine) as db:
        total = db.scalar(select(func.count()).select_from(ScanRecord))
        query = select(ScanRecord).order_by(ScanRecord.id.desc()).offset((page-1)*page_size).limit(page_size)
        return {"headers": DISPLAY_HEADERS, "total": total,
                "items": [{**r.fields, "id": r.id, "#": r.id} for r in db.scalars(query)]}


@router.get("/export")
def export_records():
    book = Workbook(write_only=True)
    sheet = book.create_sheet("漏扫记录")
    sheet.freeze_panes = "D2"
    header = []
    for i, h in enumerate(DISPLAY_HEADERS, 1):
        sheet.column_dimensions[get_column_letter(i)].width = (
            42 if h in ("Finding Name", "Description", "Recommendation", "Affected Hosts", "Plugin Output") else 23
        )
        cell = WriteOnlyCell(sheet, value=h)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="24476A")
        header.append(cell)
    sheet.append(header)
    with Session(engine) as db:
        query = select(ScanRecord.id, ScanRecord.fields).order_by(ScanRecord.id).execution_options(yield_per=200)
        for record_id, fields in db.execute(query):
            row = []
            for h in DISPLAY_HEADERS:
                if h == "#":
                    row.append(record_id)
                    continue
                cell = WriteOnlyCell(sheet, value=fields.get(h, ""))
                cell.data_type = "s"  # Preserve formula-like plugin output as plain text.
                row.append(cell)
            sheet.append(row)
    output = BytesIO()
    book.save(output)
    return Response(output.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": 'attachment; filename="scan-records.xlsx"'})
