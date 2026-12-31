"""Authenticated, manual asset notifications, independent of the public proxy."""

import hashlib
import re

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import Column, Integer, Text
from sqlalchemy.orm import Session

from . import inventory, mde_query as mde, notifications

router = APIRouter(prefix="/wecom")
MOBILE_LIMIT = 10
WEBHOOK = re.compile(r"https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=[a-zA-Z0-9_-]{1,256}")


class AssetBot(mde.Base):
    __tablename__ = "inventory_wecom"
    id = Column(Integer, primary_key=True)
    encrypted = Column(Text, nullable=False)


AssetBot.__table__.create(mde.engine, checkfirst=True)


class BotConfig(BaseModel):
    url: str


class BotQuery(BaseModel):
    search: str
    preview_id: str = ""


@router.get("")
def status():
    with Session(mde.engine) as db:
        return {"configured": db.get(AssetBot, 1) is not None}


@router.put("")
def save(body: BotConfig):
    url = body.url.strip()
    if not WEBHOOK.fullmatch(url):
        raise HTTPException(422, "请填写完整的企业微信群机器人 Webhook 地址")
    with Session(mde.engine) as db:
        db.merge(AssetBot(id=1, encrypted=mde._cipher().encrypt(url.encode()).decode()))
        db.commit()
    return {"configured": True}


@router.delete("")
def remove():
    with Session(mde.engine) as db:
        db.query(AssetBot).delete()
        db.commit()
    return {"configured": False}


def destination():
    with Session(mde.engine) as db:
        config = db.get(AssetBot, 1)
        if not config:
            raise HTTPException(409, "请先保存资产查询 Webhook")
        try:
            url = mde._cipher().decrypt(config.encrypted.encode()).decode()
        except (mde.InvalidToken, ValueError, OSError):
            raise HTTPException(409, "无法读取机器人配置，请重新保存") from None
    if not WEBHOOK.fullmatch(url):
        raise HTTPException(409, "机器人地址无效，请重新保存")
    return url


def deliver(url, text):
    try:
        if notifications.send_wecom_markdown(text, url=url):
            return {"sent": True}
    except (notifications.httpx.HTTPError, RuntimeError, ValueError, AttributeError):
        pass
    raise HTTPException(502, "企业微信推送未完成，请核对群内已收到的消息及机器人配置")


@router.post("/test")
def test_bot():
    return deliver(destination(), "**SCC 资产查询**\n群机器人连接测试，不含资产数据。")


def display(value):
    if value is None:
        return ""
    if isinstance(value, list):
        return "、".join(filter(None, map(display, value)))
    if isinstance(value, bool):
        return "是" if value else "否"
    # Values come from imported spreadsheets. Keep them on one line as plain text.
    text = " ".join(str(value).split())
    return text.translate(str.maketrans("<>[]*\\`", "＜＞［］＊＼｀"))


def prepare(body, *, limit=100):
    keyword = body.search.strip()
    if not keyword:
        raise HTTPException(422, "请填写查询内容")
    url = destination()
    result = inventory.listing(keyword=keyword, size=limit)
    count = result["total"]
    if not count:
        raise HTTPException(404, "未查询到相关资产")
    if count > limit:
        raise HTTPException(413, f"匹配结果超过 {limit} 条，请缩小查询范围")
    lines = ["**SCC 资产查询**", f"查询内容：{display(keyword)}", f"匹配数量：{count} 条"]
    for i, row in enumerate(result["rows"], 1):
        lines += ["", f"**资产 {i} / {count}**"]
        for field, label in inventory.LABELS.items():
            value = display(row.get(field))
            if value:
                lines.append(f"{label}：{value}")
    text = "\n".join(lines)
    # Require a fresh preview if either the group or the cached data changed.
    preview_id = hashlib.sha256((url + "\n" + text).encode()).hexdigest()
    return url, {"total": count, "text": text, "preview_id": preview_id}


@router.post("/preview")
def preview(body: BotQuery):
    return prepare(body)[1]


@router.post("/send")
def send(body: BotQuery):
    url, content = prepare(body)
    if content["preview_id"] != body.preview_id:
        raise HTTPException(409, "查询结果或机器人已改变，请重新预览")
    return deliver(url, content["text"])


@router.post("/mobile")
def mobile_notification(body: BotQuery):
    """Send to the saved bot only. No asset fields or destination leave SCC."""
    try:
        url, content = prepare(body, limit=MOBILE_LIMIT)
    except HTTPException as exc:
        if exc.status_code == 404:
            return {"sent": False, "total": 0}
        raise
    deliver(url, content["text"])
    return {"sent": True, "total": content["total"]}
