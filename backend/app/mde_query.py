"""Microsoft Defender XDR Advanced Hunting via Microsoft Graph (application identity)."""
import logging
import os
import re
from pathlib import Path

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Integer, String, Text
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
    schema=payload.get("schema") or payload.get("Schema") or []
    rows=payload.get("results") or payload.get("Results") or []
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
