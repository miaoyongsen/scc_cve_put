"""Microsoft Defender XDR Advanced Hunting via Microsoft Graph (application identity)."""
import json
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from io import BytesIO
from urllib.parse import quote
from threading import Lock
from pathlib import Path
from typing import Annotated, Optional

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter
from pydantic import BaseModel, Field
from sqlalchemy import Integer, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column, Session

from .core import Base, engine, auth

log=logging.getLogger(__name__)
router=APIRouter(prefix="/api/v1/mde",dependencies=[Depends(auth)])
GRAPH_URL="https://graph.microsoft.com/v1.0/security/runHuntingQuery"
LEGACY_URL="https://api.security.microsoft.com/api/advancedqueries/run"
LEGACY_CENTER_URL="https://api.securitycenter.microsoft.com/api/advancedqueries/run"
SUPPORTED_ENDPOINTS={
    GRAPH_URL:("https://graph.microsoft.com/.default","Microsoft Graph · ThreatHunting.Read.All"),
    LEGACY_URL:("https://api.securitycenter.microsoft.com/.default","Defender for Endpoint · AdvancedQuery.Read.All"),
    LEGACY_CENTER_URL:("https://api.securitycenter.microsoft.com/.default","Defender for Endpoint · AdvancedQuery.Read.All"),
}

def _endpoint(value):
    url=(value or GRAPH_URL).strip().rstrip("/")
    if url not in SUPPORTED_ENDPOINTS:
        raise HTTPException(422,"仅允许已支持的微软官方 MDE 高级查询接口")
    return url

TOKEN_HOST="https://login.microsoftonline.com"
UUID_RE=re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class MDEConfig(Base):
    __tablename__="mde_config"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    tenant_id: Mapped[str]=mapped_column(String(80),default="")
    client_id: Mapped[str]=mapped_column(String(80),default="")
    encrypted_secret: Mapped[str]=mapped_column(Text,default="")
    api_url: Mapped[str]=mapped_column(String(250),default=GRAPH_URL)


class MDEAssetQueryConfig(Base):
    __tablename__="mde_asset_query_config"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    query: Mapped[str]=mapped_column(Text,default="")


class MDEAssetTypeRules(Base):
    # Separate table keeps existing asset KQL and snapshots intact on upgrade.
    __tablename__="mde_asset_type_rules"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    rules_json: Mapped[str]=mapped_column(Text,default="[]")


class MDEAssetCache(Base):
    __tablename__="mde_asset_cache"
    id: Mapped[int]=mapped_column(Integer,primary_key=True)
    rows_json: Mapped[str]=mapped_column(Text,default="[]")
    updated_at: Mapped[str]=mapped_column(String(32),default="")


Base.metadata.create_all(engine)


def _cipher():
    # Persist one local machine key with least privilege. Database copies alone
    # cannot decrypt the secret; protect backups of BOTH files.
    path=Path(engine.url.database or "./scc.db").resolve().parent/".mde_fernet.key"
    path.parent.mkdir(parents=True,exist_ok=True)
    try:
        descriptor=os.open(str(path),os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        try:
            with os.fdopen(descriptor,"wb") as file:
                file.write(Fernet.generate_key())
        except Exception:
            raise
    except FileExistsError:
        pass
    if os.name=="posix":
        os.chmod(str(path),0o600)
    return Fernet(path.read_bytes().strip())


def _config_data(config):
    return {
        "tenant_id":config.tenant_id if config else "",
        "client_id":config.client_id if config else "",
        "api_url":_endpoint(config.api_url if config else GRAPH_URL),
        "token_scope":SUPPORTED_ENDPOINTS[_endpoint(config.api_url if config else GRAPH_URL)][0],
        "permission_hint":SUPPORTED_ENDPOINTS[_endpoint(config.api_url if config else GRAPH_URL)][1],
        "has_secret":bool(config and config.encrypted_secret)
    }


class ConfigIn(BaseModel):
    tenant_id:str=Field(min_length=1,max_length=80)
    client_id:str=Field(min_length=1,max_length=80)
    client_secret:str=""
    api_url:str=GRAPH_URL


def _validate_config(body):
    if not UUID_RE.fullmatch(body.tenant_id.strip()) or not UUID_RE.fullmatch(body.client_id.strip()):
        raise HTTPException(422,"Tenant ID 和 Client ID 必须是有效 GUID")
    _endpoint(body.api_url)
    if len(body.client_secret)>4096:
        raise HTTPException(422,"Client Secret 长度超出限制")


@router.get("/config")
def get_config():
    with Session(engine) as db:
        return {"code":0,"data":_config_data(db.get(MDEConfig,1))}


@router.put("/config")
def save_config(body:ConfigIn):
    _validate_config(body)
    with Session(engine) as db:
        config=db.get(MDEConfig,1)
        if config is None:
            config=MDEConfig(id=1)
            db.add(config)
        if body.client_secret:
            config.encrypted_secret=_cipher().encrypt(body.client_secret.encode("utf-8")).decode("ascii")
        if not config.encrypted_secret:
            raise HTTPException(422,"首次配置请填写 Client Secret")
        config.tenant_id=body.tenant_id.strip()
        config.client_id=body.client_id.strip()
        config.api_url=_endpoint(body.api_url)
        db.commit()
        return {"code":0,"data":_config_data(config)}


def _credential():
    with Session(engine) as db:
        config=db.get(MDEConfig,1)
        if not config or not all((config.tenant_id,config.client_id,config.encrypted_secret)):
            raise HTTPException(422,"请先保存 MDE 系统配置")
        try:
            secret=_cipher().decrypt(config.encrypted_secret.encode("ascii")).decode("utf-8")
        except (InvalidToken,ValueError):
            raise HTTPException(500,"MDE 凭据解密失败，请重新保存 Client Secret")
        return config.tenant_id,config.client_id,secret,_endpoint(config.api_url)


def _error(response,stage):
    try:
        payload=response.json()
        reason=(payload.get("error") or {}).get("code") if isinstance(payload.get("error"),dict) else payload.get("error")
        message=(payload.get("error") or {}).get("message") if isinstance(payload.get("error"),dict) else payload.get("error_description")
    except ValueError:
        reason=None
        message=None
    # Never echo HTTP response bodies or tokens.
    label="；".join(str(x)[:180] for x in (reason,message) if x)
    raise HTTPException(response.status_code,stage+"失败（HTTP "+str(response.status_code)+"）"+("："+label if label else ""))


def _token():
    tenant,client_id,secret,api_url=_credential()
    url=TOKEN_HOST+"/"+tenant+"/oauth2/v2.0/token"
    try:
        with httpx.Client(timeout=20,follow_redirects=False,trust_env=False) as client:
            response=client.post(url,data={"client_id":client_id,
                "client_secret":secret,"scope":SUPPORTED_ENDPOINTS[api_url][0],
                "grant_type":"client_credentials"})
        if not response.is_success:_error(response,"Microsoft Entra ID 认证")
        token=response.json().get("access_token")
        if not isinstance(token,str) or not token:
            raise HTTPException(502,"认证成功但未获得访问令牌")
        return token,api_url
    except httpx.TimeoutException:
        raise HTTPException(504,"获取 MDE 访问令牌超时")
    except httpx.RequestError:
        raise HTTPException(502,"无法连接微软身份认证服务")


def _hunting_query(query):
    token,api_url=_token()
    try:
        with httpx.Client(timeout=180,follow_redirects=False,trust_env=False) as client:
            response=client.post(api_url,
                headers={"Authorization":"Bearer "+token,"Content-Type":"application/json; charset=utf-8"},
                json={"Query":query})
        if not response.is_success:_error(response,"MDE 高级查询")
        payload=response.json()
    except httpx.TimeoutException:
        raise HTTPException(504,"MDE 高级查询超时")
    except httpx.RequestError:
        raise HTTPException(502,"无法连接 Microsoft Graph API")
    except ValueError:
        raise HTTPException(502,"MDE 返回的 JSON 无效")
    if not isinstance(payload, dict):
        raise HTTPException(502,"MDE 返回结果缺少 schema/results")
    schema=payload.get("schema", payload.get("Schema"))
    rows=payload.get("results", payload.get("Results"))
    if not isinstance(schema,list) or not isinstance(rows,list):
        raise HTTPException(502,"MDE 返回结果缺少 schema/results")
    # Preserve full result set; the UI paginates locally.
    return {"schema":schema,"rows":rows,"total":len(rows)}


@router.post("/test")
def test_connection():
    # A token alone does not prove Graph hunting permission.
    result=_hunting_query("DeviceInfo | take 1")
    return {"code":0,"data":{"success":True,"message":"认证和 MDE 高级查询接口均已连通",
        "rows":result["total"]}}


class QueryInput(BaseModel):
    query:str=Field(min_length=1,max_length=20000)


@router.post("/query")
def run_query(body:QueryInput):
    query=body.query.strip()
    if not query:
        raise HTTPException(422,"请填写 KQL 查询语句")
    result=_hunting_query(query)
    return {"code":0,"data":result}

CVE_ID_PATTERN=re.compile(r"^CVE-\d{4}-\d{4,}$",re.I)


class CVELookupInput(BaseModel):
    cve: str=Field(min_length=13,max_length=32)


def count_active_devices(cve):
    """One aggregate request. No device details or IdentityInfo permissions needed."""
    if not CVE_ID_PATTERN.fullmatch(cve):
        raise HTTPException(422, "CVE 编号无效")
    count_query = """let TargetCVE = "TARGET_CVE";
let LatestDeviceInfo =
    DeviceInfo
    | summarize arg_max(Timestamp, SensorHealthState) by DeviceId
    | where SensorHealthState =~ "Active";
DeviceTvmSoftwareVulnerabilities
| where CveId =~ TargetCVE
| where isnotempty(DeviceId)
| distinct DeviceId
| join kind=inner (LatestDeviceInfo | project DeviceId) on DeviceId
| summarize TotalDevices = count()""".replace("TARGET_CVE", cve)
    total_response=_hunting_query(count_query)
    total_rows=total_response["rows"]
    if len(total_rows)!=1 or not isinstance(total_rows[0],dict):
        raise HTTPException(502,"MDE 受影响设备统计结果格式异常")
    count_value=next((v for k,v in total_rows[0].items()
                      if str(k).lower() in ("totaldevices","count_","count","total")),None)
    if isinstance(count_value, bool) or not isinstance(count_value, (int, str)):
        raise HTTPException(502,"MDE 返回的设备总数无效")
    try:
        total=int(count_value)
    except (TypeError,ValueError):
        raise HTTPException(502,"MDE 返回的设备总数无效")
    if total<0:raise HTTPException(502,"MDE 返回的设备总数无效")
    return total


@router.post("/cve-lookup")
def cve_lookup(body:CVELookupInput):
    """Return a precise device count and the first ten matching devices.

    Region comes from the latest DeviceInfo.MachineGroup.\n    Only devices with SensorHealthState=Active are counted and shown.\n    MDE TVM findings may contain multiple software rows for the same device.
    Group by DeviceId so the table and total both represent unique devices.
    """
    cve=body.cve.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(cve):
        raise HTTPException(422,"请输入合法 CVE 编号，例如 CVE-2026-142748")

    # Count and preview must use the same ACTIVE-device filter.
    # Preserve a single row per DeviceId, even when multiple software versions
    # are vulnerable. Keep enrichment joins in the detail query only.
    query_prefix = """let TargetCVE = "TARGET_CVE";
let LatestDeviceInfo =
    DeviceInfo
    | summarize arg_max(Timestamp, *) by DeviceId
    | where SensorHealthState =~ "Active";
let VulnerableDevices =
    DeviceTvmSoftwareVulnerabilities
    | where CveId =~ TargetCVE
    | summarize
        DeviceName = take_any(DeviceName),
        OSPlatform = take_any(OSPlatform),
        SoftwareName = make_set(SoftwareName),
        SoftwareVersion = make_set(SoftwareVersion),
        VulnerabilitySeverityLevel = take_any(VulnerabilitySeverityLevel)
        by DeviceId, CveId;
""".replace("TARGET_CVE", cve)
    total=count_active_devices(cve)
    detail_query = query_prefix + """let UserInfo =
    LatestDeviceInfo
    | mv-expand User = parse_json(LoggedOnUsers)
    | extend LoginName = tostring(User.UserName),
             UserSid = tostring(User.Sid)
    | join kind=leftouter (
        IdentityInfo
        | where isnotempty(OnPremSid)
        | summarize arg_max(Timestamp, *) by OnPremSid
        | project UserSid = OnPremSid,
                  AccountDisplayName,
                  Department
    ) on UserSid
    | summarize
        LoginName = make_set_if(LoginName, isnotempty(LoginName)),
        AccountDisplayName = make_set_if(AccountDisplayName, isnotempty(AccountDisplayName)),
        Department = make_set_if(Department, isnotempty(Department))
        by DeviceId;
VulnerableDevices
| join kind=inner (
    LatestDeviceInfo
    | project DeviceId,
              MachineGroup,
              DeviceManualTags,
              DeviceDynamicTags,
              PublicIP,
              SensorHealthState,
              LastSeen = format_datetime(Timestamp + 8h, 'yyyy-MM-dd HH:mm:ss')
) on DeviceId
| join kind=leftouter (
    DeviceNetworkInfo
    | summarize arg_max(Timestamp, *) by DeviceId, NetworkAdapterName
    | mv-expand IP = parse_json(IPAddresses)
    | summarize IPAddresses = make_set(tostring(IP.IPAddress)) by DeviceId
    | extend IPAddresses = tostring(IPAddresses[0])
) on DeviceId
| join kind=leftouter UserInfo on DeviceId
| project DeviceName,
          DeviceId,
          MachineGroup,
          DeviceManualTags,
          DeviceDynamicTags,
          IPAddresses,
          PublicIP,
          LoginName,
          AccountDisplayName,
          Department,
          SensorHealthState,
          LastSeen,
          OSPlatform,
          CveId,
          SoftwareName,
          SoftwareVersion,
          VulnerabilitySeverityLevel
| order by DeviceName asc
| take 10
"""
    details=_hunting_query(detail_query)["rows"] if total else []
    return {"code":0,"data":{
        "cve":cve,"total":total,"returned":len(details),
        "limit":10,"rows":details,
        "status":"affected" if total else "not_detected",
        "notice":"数据来自 MDE 当前漏洞管理评估；查询为0不代表资产绝对安全。仅统计当前 SensorHealthState 为 Active 的设备；同一设备的多条受影响软件和版本已合并。最后上线时间为北京时间。"
    }}



# Asset inventory is a manually refreshed snapshot, separate from live CVE hunting.
ASSET_FIELDS = (
    "DeviceName", "DeviceId", "MachineGroup", "DeviceManualTags",
    "IPAddresses", "PublicIP", "LoginName", "AccountDisplayName",
    "Department", "SensorHealthState", "LastSeen", "OSPlatform",
    "MostLogin", "LeastLogin", "LatestLogin",
)
_asset_refresh_lock = Lock()
_asset_write_lock = Lock()


class AssetTypeRuleIn(BaseModel):
    skip_dr: bool = False
    name: str = Field(min_length=1, max_length=100)
    pattern: str = Field(min_length=1, max_length=512)
    field: str = Field(default="DeviceName", max_length=64)


class AssetQueryConfigIn(BaseModel):
    query: str = Field(default="", max_length=20000)
    rules: Optional[list[AssetTypeRuleIn]] = Field(default=None, max_length=100)


def _compile_asset_rules(rules):
    compiled = []
    for index, rule in enumerate(rules, start=1):
        name = rule["name"].strip()
        pattern = rule["pattern"]
        field = rule.get("field", "DeviceName")
        if field not in ASSET_FIELDS:
            raise HTTPException(422, f"第 {index} 条资产类型规则的匹配字段无效")
        if not name or not pattern.strip():
            raise HTTPException(422, f"第 {index} 条资产类型规则的名称和正则表达式不能为空")
        try:
            compiled.append((name, field, re.compile(pattern, re.IGNORECASE)))
        except (re.error, OverflowError, RecursionError) as exc:
            raise HTTPException(422, f"第 {index} 条资产类型规则的正则表达式无效：{exc}")
    return compiled


def _asset_match_values(value):
    if isinstance(value, str) and value.lstrip().startswith("["):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list):
                value = parsed
        except ValueError:
            pass
    if isinstance(value, list):
        # MDE tags and user information may be arrays or JSON-encoded arrays.
        return [str(item) for item in value if item is not None and str(item) != ""]
    return [] if value is None or value == "" else [str(value)]


def _asset_type(row, compiled):
    asset_type = "未分类"
    for name, field, pattern in compiled:
        if any(pattern.search(value) for value in _asset_match_values(row.get(field))):
            # Later matching rules deliberately override earlier matches,
            # including matches against different fields.
            asset_type = name
    return asset_type


def _classify_asset_rows(rows, compiled):
    for row in rows:
        row["AssetType"] = _asset_type(row, compiled)
    return rows


def _saved_asset_rules(rule_config):
    rules = json.loads(rule_config.rules_json) if rule_config else []
    # Previously saved rules matched DeviceName implicitly.
    return [{**rule, "field": rule.get("field", "DeviceName")} for rule in rules]


def _begin_asset_write(db):
    # Serialize the read/modify/write of rule config plus cache across SQLite
    # connections, without holding a database lock during the remote MDE call.
    if engine.dialect.name == "sqlite":
        db.execute(text("BEGIN IMMEDIATE"))


@router.get("/asset-config")
def get_asset_config():
    with Session(engine) as db:
        config = db.get(MDEAssetQueryConfig, 1)
        rule_config = db.get(MDEAssetTypeRules, 1)
        return {"code": 0, "data": {
            "query": config.query if config else "",
            "rules": _saved_asset_rules(rule_config),
        }}


@router.put("/asset-config")
def save_asset_config(body: AssetQueryConfigIn):
    # Saving KQL/rules never executes it or invalidates a successful snapshot.
    query = body.query.strip()
    rules = None if body.rules is None else [
        {"name": rule.name.strip(), "pattern": rule.pattern, "field": rule.field, **({"skip_dr": True} if rule.skip_dr else {})} for rule in body.rules
    ]
    compiled = _compile_asset_rules(rules) if rules is not None else None
    with _asset_write_lock, Session(engine) as db:
        _begin_asset_write(db)
        config = db.get(MDEAssetQueryConfig, 1)
        if config is None:
            config = MDEAssetQueryConfig(id=1)
            db.add(config)
        if "query" in body.model_fields_set:
            config.query = query
        else:
            query = config.query or ""
        rule_config = db.get(MDEAssetTypeRules, 1)
        if rules is not None:
            if rule_config is None:
                rule_config = MDEAssetTypeRules(id=1)
                db.add(rule_config)
            rule_config.rules_json = json.dumps(rules, ensure_ascii=False)
            cache = db.get(MDEAssetCache, 1)
            if cache is not None:
                rows = _classify_asset_rows(json.loads(cache.rows_json), compiled)
                cache.rows_json = json.dumps(rows, ensure_ascii=False)
            inventory.rebuild(inventory.bootstrap(db), rules)
        else:
            rules = _saved_asset_rules(rule_config)
        db.commit()
    return {"code": 0, "data": {"query": query, "rules": rules}}


def _asset_rows(result):
    schema = result["schema"]
    names = {
        col.get("name") or col.get("Name")
        for col in schema if isinstance(col, dict)
    }
    missing = [field for field in ASSET_FIELDS if field not in names]
    if missing:
        raise HTTPException(502, "资产查询结果缺少字段：" + "、".join(missing))
    by_id = {}
    for row in result["rows"]:
        if not isinstance(row, dict) or not isinstance(row.get("DeviceId"), str) or not row["DeviceId"].strip():
            raise HTTPException(502, "资产查询结果包含无效 DeviceId")
        # Ignore extra KQL columns; always expose the agreed 15 fields.
        device_id = row["DeviceId"].casefold()
        by_id[device_id] = {field: row.get(field) for field in ASSET_FIELDS}
    return sorted(by_id.values(), key=lambda row: (str(row["DeviceName"] or "").casefold(), row["DeviceId"]))


ASSET_FILTER_FIELDS = {
    "asset_type": "AssetType",
    "machine_group": "MachineGroup",
    "login_name": "LoginName",
    "sensor_health_state": "SensorHealthState",
}


def _asset_filter_values(row, field):
    value = row.get(field)
    if field == "AssetType" and not value:
        value = "未分类"
    # Reuse only the value normalization, not any regex matching.
    return _asset_match_values(value)


def _asset_filter_options(rows, rules):
    # Login names are searched by direct input; never enumerate all users
    # or send their names to the client as filter options.
    option_fields = {key: field for key, field in ASSET_FILTER_FIELDS.items() if key != "login_name"}
    options = {key: {} for key in option_fields}
    for rule in rules:
        name = rule["name"]
        options["asset_type"].setdefault(name.casefold(), name)
    for row in rows:
        for key, field in option_fields.items():
            for value in _asset_filter_values(row, field):
                value = value.strip()
                if value:
                    options[key].setdefault(value.casefold(), value)
    return {
        key: sorted(values.values(), key=str.casefold)
        for key, values in options.items()
    }


@router.get("/assets/filter-options")
def get_asset_filter_options():
    # Options are taken from the entire cached snapshot and configured rule names,
    # not from the current page or from live MDE.
    with Session(engine) as db:
        cache = db.get(MDEAssetCache, 1)
        rules = _saved_asset_rules(db.get(MDEAssetTypeRules, 1))
        rows = json.loads(cache.rows_json) if cache else []
    return {"code": 0, "data": _asset_filter_options(rows, rules)}


def _asset_last_seen(value):
    if not value:
        return None
    # LastSeen is already expressed in Beijing wall-clock time by the configured
    # KQL. Older snapshots may have an ISO suffix or a Chinese date format.
    value = str(value).strip()
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        try:
            return datetime.strptime(value, "%Y年%m月%d日 %H:%M:%S")
        except ValueError:
            return None


def _asset_matches_filters(row, filters, start, end):
    for field, expected in filters.items():
        if expected and not any(
            value.strip().casefold() in expected
            for value in _asset_filter_values(row, field)
        ):
            return False
    if start is not None or end is not None:
        last_seen = _asset_last_seen(row.get("LastSeen"))
        if last_seen is None or (start is not None and last_seen < start) or (end is not None and last_seen > end):
            return False
    return True


def _asset_filter_set(value):
    # API multi-selects arrive as repeated query parameters. Keep support for
    # scalar values from legacy clients and direct internal calls.
    values = [value] if isinstance(value, str) else (value or [])
    return {item.strip().casefold() for item in values if item.strip()}


def _filtered_asset_snapshot(
    keyword="", asset_type="", machine_group="", login_name="",
    sensor_health_state="", last_seen_start="", last_seen_end="",
):
    # Reads and searches only the persisted snapshot. No MDE credentials or API calls.
    with Session(engine) as db:
        cache = db.get(MDEAssetCache, 1)
        config = db.get(MDEAssetQueryConfig, 1)
        rows = json.loads(cache.rows_json) if cache else []
        updated_at = cache.updated_at if cache else None
        configured = bool(config and config.query)
    # Old snapshots may predate persisted classifications. Never run regex on
    # reads: the next explicit rule save or refresh will populate these fields.
    classification_pending = any("AssetType" not in row for row in rows)
    if classification_pending:
        for row in rows:
            row.setdefault("AssetType", "未分类")
    total = len(rows)
    start = _asset_last_seen(last_seen_start)
    end = _asset_last_seen(last_seen_end)
    if (last_seen_start and start is None) or (last_seen_end and end is None) or (start and end and start > end):
        raise HTTPException(422, "最近上报时间范围无效")
    filters = {
        ASSET_FILTER_FIELDS[key]: _asset_filter_set(value)
        for key, value in {
            "asset_type": asset_type, "machine_group": machine_group,
            "login_name": login_name, "sensor_health_state": sensor_health_state,
        }.items()
    }
    if any(filters.values()) or start or end:
        rows = [row for row in rows if _asset_matches_filters(row, filters, start, end)]
    needle = keyword.strip().casefold()
    if needle:
        rows = [row for row in rows if any(
            needle in str(value).casefold() for value in row.values() if value is not None
        )]
    return rows, total, updated_at, configured, classification_pending


@router.get("/assets")
def list_assets(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=500),
    keyword: str = Query("", max_length=300),
    asset_type: Annotated[Optional[list[Annotated[str, Field(max_length=512)]]], Query(max_length=200)] = None,
    machine_group: Annotated[Optional[list[Annotated[str, Field(max_length=512)]]], Query(max_length=200)] = None,
    login_name: Annotated[str, Query(max_length=512)] = "",
    sensor_health_state: Annotated[str, Query(max_length=512)] = "",
    last_seen_start: Annotated[str, Query(max_length=64)] = "",
    last_seen_end: Annotated[str, Query(max_length=64)] = "",
):
    rows, total, updated_at, configured, classification_pending = _filtered_asset_snapshot(
        keyword, asset_type, machine_group, login_name, sensor_health_state,
        last_seen_start, last_seen_end,
    )
    filtered_total = len(rows)
    page = min(page, max(1, (filtered_total + page_size - 1) // page_size))
    start = (page - 1) * page_size
    return {"code": 0, "data": {
        "rows": rows[start:start + page_size], "total": total,
        "filtered_total": filtered_total, "page": page, "page_size": page_size,
        "updated_at": updated_at, "configured": configured,
        "classification_pending": classification_pending,
        "refreshing": _asset_refresh_lock.locked(),
    }}


# Same column order and labels as the asset inventory table.
ASSET_EXPORT_COLUMNS = (
    ("DeviceName", "设备名称", 32),
    ("AssetType", "资产类型", 20),
    ("DeviceId", "设备ID", 46),
    ("MachineGroup", "设备组", 20),
    ("DeviceManualTags", "设备标签", 28),
    ("IPAddresses", "本地IP", 22),
    ("PublicIP", "公网IP", 22),
    ("LoginName", "登录账号", 28),
    ("AccountDisplayName", "用户姓名", 25),
    ("Department", "所属部门", 25),
    ("SensorHealthState", "传感器健康状态", 22),
    ("LastSeen", "最近上报时间", 24),
    ("OSPlatform", "操作系统", 24),
    ("MostLogin", "最频繁登录账号", 35),
    ("LeastLogin", "最少登录账号", 35),
    ("LatestLogin", "最近登录账号", 42),
)
_EXCEL_CONTROL_CHARS = dict.fromkeys([*range(0, 9), 11, 12, *range(14, 32)])


def _asset_excel_cell(sheet, value):
    if value is None or value == "":
        return None
    if isinstance(value, dict):
        value = json.dumps(value, ensure_ascii=False)
    else:
        value = "、".join(_asset_match_values(value))
    # Explicitly store all values as text, including strings beginning with
    # "=" or "+", preserving IDs/IPs and preventing spreadsheet formula injection.
    cell = WriteOnlyCell(sheet, value=value.translate(_EXCEL_CONTROL_CHARS))
    cell.data_type = "s"
    return cell


@router.get("/assets/export")
def export_assets(
    keyword: Annotated[str, Query(max_length=300)] = "",
    asset_type: Annotated[Optional[list[Annotated[str, Field(max_length=512)]]], Query(max_length=200)] = None,
    machine_group: Annotated[Optional[list[Annotated[str, Field(max_length=512)]]], Query(max_length=200)] = None,
    login_name: Annotated[str, Query(max_length=512)] = "",
    sensor_health_state: Annotated[str, Query(max_length=512)] = "",
    last_seen_start: Annotated[str, Query(max_length=64)] = "",
    last_seen_end: Annotated[str, Query(max_length=64)] = "",
):
    # Export all matching rows, not only the current page. Use the very same
    # filter and snapshot logic as the list endpoint; no live MDE or RE work.
    rows, _, _, _, _ = _filtered_asset_snapshot(
        keyword, asset_type, machine_group, login_name, sensor_health_state,
        last_seen_start, last_seen_end,
    )
    book = Workbook(write_only=True)
    sheet = book.create_sheet("资产梳理")
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = f"A1:P{len(rows) + 1}"
    for index, (_, _, width) in enumerate(ASSET_EXPORT_COLUMNS, 1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    headers = []
    for _, title, _ in ASSET_EXPORT_COLUMNS:
        cell = WriteOnlyCell(sheet, value=title)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="385475")
        headers.append(cell)
    sheet.append(headers)
    for row in rows:
        sheet.append([_asset_excel_cell(sheet, row.get(key)) for key, _, _ in ASSET_EXPORT_COLUMNS])
    buf = BytesIO()
    book.save(buf)
    timestamp = datetime.now(timezone(timedelta(hours=8))).strftime("%Y%m%d_%H%M%S")
    filename = quote(f"资产梳理_{timestamp}.xlsx")
    return Response(
        content=buf.getvalue(),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={
            "Content-Disposition": f"attachment; filename=mde_assets_{timestamp}.xlsx; filename*=UTF-8''{filename}",
            "Cache-Control": "no-store",
        },
    )


@router.post("/assets/refresh")
def refresh_assets():
    if not _asset_refresh_lock.acquire(blocking=False):
        raise HTTPException(409, "资产缓存正在更新，请稍后再试")
    try:
        with Session(engine) as db:
            config = db.get(MDEAssetQueryConfig, 1)
            query = config.query if config else ""
        if not query:
            raise HTTPException(422, "请先在 MDE 系统配置中保存资产梳理 KQL")
        rows = _asset_rows(_hunting_query(query))
        updated_at = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S")
        # Only replace the cache after the complete query and validation succeed.
        with _asset_write_lock, Session(engine) as db:
            _begin_asset_write(db)
            inventory.bootstrap(db)
            # Load the latest rules after the remote query returns, so a rule save
            # during the MDE request cannot be overwritten by stale classifications.
            rule_config = db.get(MDEAssetTypeRules, 1)
            rules = _saved_asset_rules(rule_config)
            _classify_asset_rows(rows, _compile_asset_rules(rules))
            cache = db.get(MDEAssetCache, 1)
            if cache is None:
                cache = MDEAssetCache(id=1)
                db.add(cache)
            cache.rows_json = json.dumps(rows, ensure_ascii=False)
            cache.updated_at = updated_at
            inventory.sync(db, "MDE", rows, updated_at, rules)
            db.commit()
        return {"code": 0, "data": {"total": len(rows), "updated_at": updated_at}}
    finally:
        _asset_refresh_lock.release()


from . import inventory
router.include_router(inventory.router)
