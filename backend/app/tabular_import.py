"""Read common spreadsheet formats without accepting arbitrary executable content.

Supports XLSX, XLSM (data only), XLS, CSV, TSV, ODS, and legacy HTML tables
exported with an .xls extension. Content is never evaluated as formulas.
"""
from csv import reader as csv_reader, Sniffer
from datetime import datetime
from html.parser import HTMLParser
from io import BytesIO, StringIO
from pathlib import Path
from fastapi import HTTPException
from openpyxl import load_workbook

EXTENSIONS=(".xls",".xlsx",".xlsm",".csv",".tsv",".ods")
MAX_BYTES=20*1024*1024
MAX_ROWS=5000

def stringify(value):
    if value is None:return ""
    if isinstance(value,datetime):return value.strftime("%Y-%m-%d")
    return str(value).strip()

def _decode(data):
    for encoding in ("utf-8-sig","utf-16","gb18030"):
        try:return data.decode(encoding)
        except (UnicodeDecodeError,ValueError):pass
    raise HTTPException(422,"文本表格编码无法识别，请另存为UTF-8 CSV")

class _HTMLTable(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tables=[]
        self._table=None
        self._row=None
        self._cell=None
    def handle_starttag(self,tag,attrs):
        if tag=="table" and self._table is None:self._table=[]
        elif self._table is not None and tag=="tr":self._row=[]
        elif self._row is not None and tag in ("td","th"):self._cell=[]
        elif self._cell is not None and tag=="br":self._cell.append("\n")
    def handle_data(self,data):
        if self._cell is not None:self._cell.append(data)
    def handle_endtag(self,tag):
        if tag in ("td","th") and self._cell is not None and self._row is not None:
            self._row.append("".join(self._cell).strip());self._cell=None
        elif tag=="tr" and self._row is not None and self._table is not None:
            if any(str(x).strip() for x in self._row):self._table.append(self._row)
            self._row=None
        elif tag=="table" and self._table is not None:
            if self._table:self.tables.append(self._table)
            self._table=None

def read_sheet_rows(data,filename):
    ext=Path(filename or "").suffix.lower()
    if ext not in EXTENSIONS:
        raise HTTPException(415,"支持 .xls、.xlsx、.xlsm、.ods、.csv、.tsv")
    if not data or len(data)>MAX_BYTES:
        raise HTTPException(413,"文件不得为空，单个表格最大20MB")
    if ext in (".csv",".tsv"):
        text=_decode(data)
        delimiter="\t" if ext==".tsv" else ","
        if ext==".csv":
            try:delimiter=Sniffer().sniff(text[:8192],delimiters=",;\t").delimiter
            except Exception:pass
        return [list(row) for row in csv_reader(StringIO(text),delimiter=delimiter)]
    if ext==".xls" and data[:512].lower().lstrip().startswith((b"<html",b"<!doctype",b"<table",b"<?xml")):
        parser=_HTMLTable()
        parser.feed(_decode(data))
        if not parser.tables:raise HTTPException(422,"未找到有效的HTML表格")
        return max(parser.tables,key=len)
    if ext in (".xlsx",".xlsm",".xls"):
        # Some legacy .xls files are zipped XLSX documents with the wrong extension.
        if data[:4]==b"PK\x03\x04":
            try:
                wb=load_workbook(BytesIO(data),read_only=True,data_only=True)
                try:
                    sheets=[sheet for sheet in wb.worksheets if sheet.title not in ("导入说明","填写说明")]
                    if not sheets:raise HTTPException(422,"找不到可以导入的数据工作表")
                    # Prefer populated data tabs; users may fill the legacy
                    # FindingList tab rather than the default SCC template.
                    best=max(sheets,key=lambda sh:sh.max_row or 0)
                    return [list(row) for row in best.iter_rows(values_only=True)]
                finally:wb.close()
            except Exception as exc:raise HTTPException(422,"无法解析Excel工作簿") from exc
        if ext==".xls":
            try:
                import xlrd
                book=xlrd.open_workbook(file_contents=data)
                result=[]
                for sheet in book.sheets()[:1]:
                    for row in range(sheet.nrows):
                        result.append([xlrd.xldate_as_datetime(sheet.cell_value(row,col),book.datemode).strftime("%Y-%m-%d")
                            if sheet.cell_type(row,col)==xlrd.XL_CELL_DATE else sheet.cell_value(row,col)
                            for col in range(sheet.ncols)])
                return result
            except Exception as exc:raise HTTPException(422,"无法解析旧版.xls文件") from exc
        raise HTTPException(422,"不是有效的Excel工作簿")
    try:
        from odf.opendocument import load
        from odf.table import Table,TableRow,TableCell
        from odf.text import P
        doc=load(BytesIO(data))
        result=[]
        for sheet in doc.spreadsheet.getElementsByType(Table):
            for row in sheet.getElementsByType(TableRow):
                values=[]
                for cell in row.getElementsByType(TableCell):
                    content=" ".join("".join(n.data for n in p.childNodes if n.nodeType==n.TEXT_NODE)
                                     for p in cell.getElementsByType(P))
                    count=min(int(cell.getAttribute("numbercolumnsrepeated") or 1),1000)
                    values.extend([content]*count)
                result.append(values)
        return result
    except Exception as exc:raise HTTPException(422,"无法解析ODS文件") from exc

def normalize_header(value):
    return "".join(c for c in stringify(value).casefold() if c.isalnum())

def detect_columns(rows,aliases,required,scan_rows=30):
    normalized={key:{normalize_header(x) for x in options} for key,options in aliases.items()}
    best=None
    for number,row in enumerate(rows[:scan_rows]):
        mapped={}
        for index,cell in enumerate(row):
            value=normalize_header(cell)
            if not value:continue
            for key,options in normalized.items():
                if key not in mapped and value in options:
                    mapped[key]=index
        if all(key in mapped for key in required):
            score=len(mapped)
            if best is None or score>best[2]:best=(number,mapped,score)
    if best is None:
        raise HTTPException(422,"无法识别表头：请至少包含 "+", ".join(required)+" 对应的标题列")
    return best[0],best[1]
