"""Independent audit asset register, based on AssetDetailList.xls columns."""
from datetime import datetime, date, timezone, timedelta
from io import BytesIO
from zipfile import BadZipFile
from fastapi import APIRouter, Depends, HTTPException, File, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import Integer, String, DateTime, select, func, or_
from sqlalchemy.orm import Mapped, mapped_column, Session
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font, PatternFill
from .core import Base, engine, auth

router=APIRouter(prefix="/api/v1/audit-assets",dependencies=[Depends(auth)])
COLUMNS=(
    ("project","Project"),("asset_name","AssetName"),("entity","Entity"),
    ("da_no","DA No"),("testing_type","Testing Type"),("application_url","Application URL"),
    ("network","Network"),("application_type","Application Type"),("complexity","Complexity"),
    ("start_date","Start Date"),("end_date","End Date"),("test_status","Test Status"),
    ("it_owner","IT Owner"),("business_owner","Business Owner")
)
FIELDS=[key for key,_ in COLUMNS]
HEADERS=[label for _,label in COLUMNS]
MAX_IMPORT=1000
MAX_BYTES=8*1024*1024

class AuditAsset(Base):
    __tablename__="audit_asset_register"
    id:Mapped[int]=mapped_column(Integer,primary_key=True)
    project:Mapped[str]=mapped_column(String(240),default="")
    asset_name:Mapped[str]=mapped_column(String(500),nullable=False)
    entity:Mapped[str]=mapped_column(String(100),default="")
    da_no:Mapped[str]=mapped_column(String(120),default="")
    testing_type:Mapped[str]=mapped_column(String(120),default="")
    application_url:Mapped[str]=mapped_column(String(1000),default="")
    network:Mapped[str]=mapped_column(String(120),default="")
    application_type:Mapped[str]=mapped_column(String(120),default="")
    complexity:Mapped[str]=mapped_column(String(120),default="")
    start_date:Mapped[str]=mapped_column(String(32),default="")
    end_date:Mapped[str]=mapped_column(String(32),default="")
    test_status:Mapped[str]=mapped_column(String(120),default="Received")
    it_owner:Mapped[str]=mapped_column(String(240),default="")
    business_owner:Mapped[str]=mapped_column(String(240),default="")
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=lambda:datetime.now(timezone.utc))

Base.metadata.create_all(engine)

class AssetInput(BaseModel):
    project:str=Field(default="",max_length=240)
    asset_name:str=Field(min_length=1,max_length=500)
    entity:str=Field(default="",max_length=100)
    da_no:str=Field(default="",max_length=120)
    testing_type:str=Field(default="",max_length=120)
    application_url:str=Field(default="",max_length=1000)
    network:str=Field(default="",max_length=120)
    application_type:str=Field(default="",max_length=120)
    complexity:str=Field(default="",max_length=120)
    start_date:str=Field(default="",max_length=32)
    end_date:str=Field(default="",max_length=32)
    test_status:str=Field(default="Received",max_length=120)
    it_owner:str=Field(default="",max_length=240)
    business_owner:str=Field(default="",max_length=240)

def dto(r):
    return {"id":r.id,**{key:getattr(r,key) for key in FIELDS},"created_at":r.created_at}

def validate(body):
    if not body.asset_name.strip():raise HTTPException(422,"资产名称不能为空")

@router.get("")
def list_assets(page:int=1,size:int=20,q:str="",test_status:str=""):
    page=max(1,page);size=min(max(size,1),100)
    with Session(engine) as db:
        stmt=select(AuditAsset)
        if q.strip():
            needle="%"+q.strip()+"%"
            stmt=stmt.where(or_(AuditAsset.asset_name.ilike(needle),AuditAsset.project.ilike(needle),
                 AuditAsset.da_no.ilike(needle),AuditAsset.application_url.ilike(needle)))
        if test_status:stmt=stmt.where(AuditAsset.test_status==test_status)
        total=db.scalar(select(func.count()).select_from(stmt.subquery()))
        rows=db.scalars(stmt.order_by(AuditAsset.id.desc()).offset((page-1)*size).limit(size)).all()
    return {"code":0,"data":{"total":total,"page":page,"size":size,"list":[dto(r) for r in rows]}}

@router.get("/overview")
def overview():
    with Session(engine) as db:
        counts=dict(db.execute(select(AuditAsset.test_status,func.count(AuditAsset.id)).group_by(AuditAsset.test_status)).all())
    return {"code":0,"data":{"total":sum(counts.values()),"statuses":counts}}

@router.post("")
def create_asset(body:AssetInput):
    validate(body)
    with Session(engine) as db:
        row=AuditAsset(**{key:getattr(body,key).strip() for key in FIELDS})
        db.add(row);db.commit();db.refresh(row)
        return {"code":0,"data":dto(row)}

@router.put("/item/{asset_id}")
def update_asset(asset_id:int,body:AssetInput):
    validate(body)
    with Session(engine) as db:
        row=db.get(AuditAsset,asset_id)
        if row is None:raise HTTPException(404,"资产不存在")
        for key in FIELDS:setattr(row,key,getattr(body,key).strip())
        db.commit()
        return {"code":0,"data":dto(row)}

@router.delete("/item/{asset_id}")
def delete_asset(asset_id:int):
    with Session(engine) as db:
        row=db.get(AuditAsset,asset_id)
        if row is None:raise HTTPException(404,"资产不存在")
        db.delete(row);db.commit()
    return {"code":0}

def xlsx_response(book,filename):
    buf=BytesIO();book.save(buf);buf.seek(0)
    return StreamingResponse(buf,media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition":"attachment; filename="+filename,"Cache-Control":"no-store"})

def workbook_template():
    book=Workbook()
    sheet=book.active;sheet.title="Assets"
    sheet.append(HEADERS)
    sheet.freeze_panes="A2"
    sheet.auto_filter.ref="A1:N1001"
    for i,(_,header) in enumerate(COLUMNS,1):
        cell=sheet.cell(1,i)
        cell.fill=PatternFill("solid",fgColor="858585")
        cell.font=Font(bold=True,color="FFFFFF")
        sheet.column_dimensions[cell.column_letter].width=32 if header in ("AssetName","Application URL","Project") else 20
    guide=book.create_sheet("导入说明")
    for row in (("说明","内容"),("必填","AssetName"),("支持格式",".xlsx 和 .xls"),("单次最多","1000 行，8MB以内"),("处理方式","整批校验，失败时全部不入库"),("日期","YYYY-MM-DD 或 Excel 日期单元格")):
        guide.append(row)
    guide.column_dimensions["A"].width=20;guide.column_dimensions["B"].width=55
    return book

@router.get("/template")
def template():
    return xlsx_response(workbook_template(),"audit_assets_template.xlsx")

def cell_str(value):
    if value is None:return ""
    if isinstance(value,(date,datetime)):return value.strftime("%Y-%m-%d")
    return str(value).strip()

def parse_rows(rows):
    records=[];errors=[]
    nonempty=[(i,list(row)) for i,row in enumerate(rows,1) if any(cell_str(x) for x in row)]
    if not nonempty:raise HTTPException(422,"表格为空")
    # Some legacy asset spreadsheets have a title line above the header.
    header_index=None;columns={}
    for pos,(number,row) in enumerate(nonempty[:15]):
        labels=[cell_str(c).lower().replace(" ","").replace("_","") for c in row]
        mapping={}
        for key,label in COLUMNS:
            norm=label.lower().replace(" ","").replace("_","")
            if norm in labels:mapping[key]=labels.index(norm)
        if "asset_name" in mapping and ("project" in mapping or "da_no" in mapping):
            header_index=pos;columns=mapping;break
    if header_index is None:raise HTTPException(422,"缺少 AssetName 等资产表头，请使用模板")
    for row_number,row in nonempty[header_index+1:]:
        if len(records)+len(errors)>=MAX_IMPORT:
            errors.append({"row":row_number,"reason":"单次最多导入1000条"});break
        values={}
        for key,index in columns.items():
            values[key]=cell_str(row[index]) if index<len(row) else ""
        if not values.get("asset_name"):
            errors.append({"row":row_number,"reason":"AssetName 不能为空"})
            continue
        try:
            record=AssetInput(**values)
            validate(record)
            records.append({key:getattr(record,key) for key in FIELDS})
        except Exception:
            errors.append({"row":row_number,"reason":"字段值不合法或超过长度限制"})
        if len(errors)>=100:break
    return records,errors

def parse_uploaded_asset(raw,ext):
    if ext==".xlsx":
        try:
            book=load_workbook(BytesIO(raw),read_only=True,data_only=True)
            try:return parse_rows(book.active.iter_rows(values_only=True))
            finally:book.close()
        except HTTPException:raise
        except Exception as exc:raise HTTPException(422,"无法读取 xlsx 文件") from exc
    # xlrd 2.x reads legacy BIFF .xls without Excel macros.
    try:
        import xlrd
        book=xlrd.open_workbook(file_contents=raw)
        sheet=book.sheet_by_index(0)
        def rows():
            for index in range(sheet.nrows):
                values=[]
                for col in range(sheet.ncols):
                    cell=sheet.cell(index,col)
                    if cell.ctype==xlrd.XL_CELL_DATE:
                        try:
                            stamp=xlrd.xldate_as_datetime(cell.value,book.datemode).strftime("%Y-%m-%d")
                            values.append(stamp)
                        except ValueError:values.append(str(cell.value))
                    else:values.append(cell.value)
                yield values
        return parse_rows(rows())
    except HTTPException:raise
    except Exception as exc:raise HTTPException(422,"无法读取 xls 文件，请检查格式") from exc

@router.post("/import")
async def import_assets(file:UploadFile=File(...)):
    name=(file.filename or "").lower()
    ext=".xlsx" if name.endswith(".xlsx") else ".xls" if name.endswith(".xls") else ""
    if not ext:raise HTTPException(415,"只支持 .xls / .xlsx")
    payload=await file.read(MAX_BYTES+1)
    if not payload or len(payload)>MAX_BYTES:raise HTTPException(413,"文件最大8MB")
    records,errors=parse_uploaded_asset(payload,ext)
    if errors:return {"code":1,"message":"导入校验失败，没有写入数据","data":{"imported":0,"errors":errors}}
    if not records:raise HTTPException(422,"没有可导入的资产")
    with Session(engine) as db:
        db.add_all([AuditAsset(**row) for row in records]);db.commit()
    return {"code":0,"data":{"imported":len(records),"errors":[]}}

def excel_safe(value):
    v=cell_str(value)
    return "'"+v if v.lstrip().startswith(("=","+","-","@")) else v

@router.get("/export")
def export_assets(q:str="",test_status:str=""):
    with Session(engine) as db:
        stmt=select(AuditAsset)
        if q.strip():
            needle="%"+q.strip()+"%"
            stmt=stmt.where(or_(AuditAsset.asset_name.ilike(needle),AuditAsset.project.ilike(needle),
                     AuditAsset.da_no.ilike(needle),AuditAsset.application_url.ilike(needle)))
        if test_status:stmt=stmt.where(AuditAsset.test_status==test_status)
        rows=db.scalars(stmt.order_by(AuditAsset.id.desc())).all()
        book=workbook_template()
        sheet=book["Assets"]
        for r in rows:sheet.append([excel_safe(getattr(r,key)) for key in FIELDS])
    return xlsx_response(book,"audit_assets_export.xlsx")
