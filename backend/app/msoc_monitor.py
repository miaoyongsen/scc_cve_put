"""Independent MSOC monitor.

SCC_TT is a read-only source. MSOC delivery state and the log list are stored
in SCC_CVE's own database. Each poll syncs source records for audit, but only
recent-window records are eligible for WeCom delivery.
"""
import csv
import io
from ipaddress import IPv4Address
from typing import Optional
import json
import logging
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote
from zoneinfo import ZoneInfo

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, Integer, String, Text, UniqueConstraint, Index, select, func, inspect, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Mapped, Session, mapped_column

from .core import Base, engine, auth
from .msoc_log_format import classify_payload, invalid_payload_message, log_summary, render_routed_delivery, split_markdown

log = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1/msoc", dependencies=[Depends(auth)])
DEFAULT_DB_PATH = "/home/msocadmin/SCC_TT/data/webhook.db"
ALLOWED_INTERVALS = (1, 3, 5, 10, 15, 30)
MAX_MESSAGE_BYTES = 3800
SHANGHAI = ZoneInfo("Asia/Shanghai")
DEFAULT_MESSAGE_TEMPLATE = "## MSOC 安全告警通知\n> **工单编号**：{ticket_identifier}\n> **告警等级**：<font color=\"warning\">{priority}</font>\n> **告警状态**：{cause}\n> **告警类型**：{escalation}\n\n**告警详情**\n{alert_detail}\n\n**告警分析**\n{analysis}\n\n**处置建议**\n{recommendation}\n\n**Additional information:**\nISM Link: {ticket_link}"
SAMPLE_ALERT = {"logdata": "title: MSOC 推送测试\nseverity: Medium\nincident status: Test\nsource: SCC_CVE\n说明: 此消息仅用于验证 MSOC 自动解析和推送功能。"}

_send_lock = threading.Lock()
_last_send_started = 0.0
_poll_lock = threading.Lock()
_stop = threading.Event()
_wakeup = threading.Event()
_thread = None
_state_lock = threading.Lock()
_state = {
    "running": False,
    "last_query_count": 0,
    "last_captured_count": 0,
    "last_error": None,
}
_error_notify_lock = threading.Lock()


class MSOCConfig(Base):
    __tablename__ = "msoc_monitor_config"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    db_path: Mapped[str] = mapped_column(String(1000), default=DEFAULT_DB_PATH)
    # This is both the polling cadence and the look-back window.
    poll_interval: Mapped[int] = mapped_column(Integer, default=3)
    wecom_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    wecom_webhook: Mapped[str] = mapped_column(String(1000), default="")
    message_template: Mapped[str] = mapped_column(Text, default=DEFAULT_MESSAGE_TEMPLATE)
    error_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    error_webhook: Mapped[str] = mapped_column(String(1000), default="")
    # Retained for compatibility with the first version; no longer used as a cursor.
    cursor_month: Mapped[str] = mapped_column(String(6), default="")
    cursor_id: Mapped[int] = mapped_column(Integer, default=0)
    initialized: Mapped[bool] = mapped_column(Boolean, default=False)
    last_query: Mapped[str] = mapped_column(String(40), default="")
    last_push: Mapped[str] = mapped_column(String(40), default="")
    total_pushed: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str] = mapped_column(Text, default="")


class MSOCDelivery(Base):
    """SCC_CVE-owned copy and send state for one SCC_TT source record."""
    __tablename__ = "msoc_delivery_records"
    __table_args__ = (
        UniqueConstraint("source_db", "source_month", "source_id",
                         name="uq_msoc_source_record"),
        Index("idx_msoc_received_at", "source_month", "received_at"),
        Index("idx_msoc_sent", "sent"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_db: Mapped[str] = mapped_column(String(1000), nullable=False)
    source_month: Mapped[str] = mapped_column(String(6), nullable=False)
    source_id: Mapped[int] = mapped_column(Integer, nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    ip_override: Mapped[str] = mapped_column(Text, nullable=True)
    received_at: Mapped[str] = mapped_column(String(50), default="")
    sent: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_error: Mapped[str] = mapped_column(Text, default="")
    sent_at: Mapped[str] = mapped_column(String(40), default="")
    created_at: Mapped[str] = mapped_column(String(40), default="")


# Creates the new MSOC delivery table in SCC_CVE's database.
class MSOCManualPush(Base):
    """Audit every manual WeCom resend independently of automatic delivery history."""
    __tablename__ = "msoc_manual_push_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    delivery_id: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    source_month: Mapped[str] = mapped_column(String(6), nullable=False)
    source_id: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="发送中")
    attempted_at: Mapped[str] = mapped_column(String(40), default="")
    sent_at: Mapped[str] = mapped_column(String(40), default="")
    error: Mapped[str] = mapped_column(Text, default="")


Base.metadata.create_all(engine)
if "ip_override" not in {col["name"] for col in inspect(engine).get_columns("msoc_delivery_records")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE msoc_delivery_records ADD COLUMN ip_override TEXT"))
if "message_template" not in {col["name"] for col in inspect(engine).get_columns("msoc_monitor_config")}:
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE msoc_monitor_config ADD COLUMN message_template TEXT"))
# The old message_template column is retained for database compatibility only.

def _now_dt():
    return datetime.now(SHANGHAI)


def _now():
    return _now_dt().isoformat(timespec="seconds")


def _config():
    with Session(engine) as db:
        row = db.get(MSOCConfig, 1)
        if row is None:
            row = MSOCConfig(id=1, db_path=DEFAULT_DB_PATH, poll_interval=3)
            db.add(row)
            db.commit()
            db.refresh(row)
        return row


def _canonical_db_path(path):
    return str(Path(path).expanduser().resolve())


def _config_data(row):
    return {
        "enabled": bool(row.enabled),
        "db_path": row.db_path,
        "poll_interval": row.poll_interval,
        "wecom_enabled": bool(row.wecom_enabled),
        "has_wecom_webhook": bool(row.wecom_webhook),
        "error_enabled": bool(row.error_enabled),
        "has_error_webhook": bool(row.error_webhook),
        "last_query": row.last_query,
        "last_push": row.last_push,
        "last_error": row.last_error,
    }


def _save_status(**values):
    """Save monitor status with bounded retry for competing SCC_CVE writers."""
    for attempt in range(5):
        try:
            with Session(engine) as db:
                row = db.get(MSOCConfig, 1)
                if row is None:
                    row = MSOCConfig(id=1, db_path=DEFAULT_DB_PATH, poll_interval=3)
                    db.add(row)
                for key, value in values.items():
                    setattr(row, key, value)
                db.commit()
            return
        except OperationalError as exc:
            if "locked" not in str(exc).lower() or attempt == 4:
                raise
            delay = 0.2 * (2 ** attempt)
            log.warning(
                "MSOC status SQLite busy; retry %s/4 after %.1fs",
                attempt + 1, delay,
            )
            time.sleep(delay)


def _delivery_counts(source_db):
    with Session(engine) as db:
        total = db.scalar(
            select(func.count()).select_from(MSOCDelivery).where(MSOCDelivery.source_db == source_db)
        ) or 0
        sent = db.scalar(
            select(func.count()).select_from(MSOCDelivery).where(
                MSOCDelivery.source_db == source_db, MSOCDelivery.sent.is_(True)
            )
        ) or 0
    return {"total_records": int(total), "sent_records": int(sent),
            "unsent_records": int(total - sent)}


def _send_markdown(webhook, content):
    global _last_send_started
    if not webhook:
        raise RuntimeError("企业微信 Webhook 未配置")
    if not webhook.startswith("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?"):
        raise ValueError("仅允许企业微信官方机器人 Webhook")
    with _send_lock:
        remaining = 3.0 - (time.monotonic() - _last_send_started)
        if _last_send_started and remaining > 0:
            time.sleep(remaining)
        _last_send_started = time.monotonic()
        with httpx.Client(timeout=20) as client:
            response = client.post(
                webhook,
                json={"msgtype": "markdown", "markdown": {"content": content}},
            )
            response.raise_for_status()
            result = response.json()
    if result.get("errcode") != 0:
        raise RuntimeError("企业微信返回错误：" + str(result.get("errmsg", result.get("errcode"))))
    return True


def _safe_error(message):
    # HTTP client errors may include the complete robot URL with its secret key.
    return re.sub(r"https://qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?[^\s'\"<>]+",
                  "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?[已隐藏]", str(message),
                  flags=re.IGNORECASE)


def _notify_error(message):
    """Send an independent robot alert for every failure, even identical ones."""
    signature = _safe_error(message)[:2500]
    # Serialize notification sends, but never suppress a later failure.
    with _error_notify_lock:
        try:
            row = _config()
            if row.error_enabled and row.error_webhook:
                content = (
                    "## MSOC 监控异常告警\n"
                    "> **时间**：" + _now() + "\n"
                    "> **异常**：\n" + signature
                )
                for part in split_markdown(content, MAX_MESSAGE_BYTES):
                    _send_markdown(row.error_webhook, part)
                return True
        except Exception as exc:
            # Alert delivery failure must not recursively generate another alert.
            log.error("MSOC error notification failed: %s", _safe_error(exc))
    return False


def _readonly_connection(path):
    db_path = Path(path).expanduser().resolve()
    if not db_path.is_file():
        raise FileNotFoundError("找不到 SCC_TT 数据库：" + str(db_path))
    uri = "file:" + quote(str(db_path), safe="/") + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def _month_range(start_dt, end_dt):
    months = []
    year, month = start_dt.year, start_dt.month
    while (year, month) <= (end_dt.year, end_dt.month):
        months.append("%04d%02d" % (year, month))
        month += 1
        if month == 13:
            year, month = year + 1, 1
    return months


def _existing_month_tables(conn):
    names = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' "
        "AND name GLOB 'webhook_[0-9][0-9][0-9][0-9][0-9][0-9]'"
    ).fetchall()
    return {
        item["name"].replace("webhook_", "", 1)
        for item in names
        if re.fullmatch(r"20\d{4}", item["name"].replace("webhook_", "", 1))
        and 1 <= int(item["name"][-2:]) <= 12
    }


def _read_recent_source(path, minutes):
    """Read only records whose SCC_TT received_at is in the last N minutes."""
    end_dt = _now_dt()
    start_dt = end_dt - timedelta(minutes=minutes)
    start_text = start_dt.isoformat(timespec="milliseconds")
    end_text = end_dt.isoformat(timespec="milliseconds")
    source_db = _canonical_db_path(path)
    conn = _readonly_connection(source_db)
    records = []
    try:
        existing = _existing_month_tables(conn)
        for month in _month_range(start_dt, end_dt):
            if month not in existing:
                continue
            table = "webhook_" + month
            columns = {item["name"] for item in conn.execute('PRAGMA table_info("' + table + '")')}
            required = {"id", "content", "received_at"}
            if not required.issubset(columns):
                raise RuntimeError(
                    table + " 表结构不符合预期，需要 id、content、received_at 三列"
                )
            cursor = conn.execute(
                'SELECT id, content, received_at FROM "' + table + '" '
                "WHERE received_at >= ? AND received_at <= ? "
                "ORDER BY received_at ASC, id ASC",
                (start_text, end_text),
            )
            while True:
                batch = cursor.fetchmany(500)
                if not batch:
                    break
                for item in batch:
                    records.append({
                        "source_db": source_db,
                        "source_month": month,
                        "source_id": int(item["id"]),
                        "content": item["content"],
                        "received_at": item["received_at"] or "",
                    })
        return source_db, start_text, end_text, records
    finally:
        conn.close()


# In-memory per-source checkpoints: first poll after restart audits all history;
# subsequent polls scan only newly appended IDs. This does not change push eligibility.
_history_checkpoints = {}


def _sync_source_history(path):
    """Audit historical source rows without resending them.

    The first scan after startup is exhaustive to reconcile missed rows.
    Later polls read only IDs beyond the last *successfully committed* batch.
    Source reads remain read-only; a failed batch is retried next poll.
    """
    source_db = _canonical_db_path(path)
    checkpoints = _history_checkpoints.setdefault(source_db, {})
    conn = _readonly_connection(source_db)
    captured = 0
    try:
        for month in sorted(_existing_month_tables(conn)):
            table = "webhook_" + month
            columns = {item["name"] for item in conn.execute('PRAGMA table_info("' + table + '")')}
            if not {"id", "content", "received_at"}.issubset(columns):
                raise RuntimeError(table + " 表结构不符合预期，需要 id、content、received_at 三列")
            last_id = checkpoints.get(month, 0)
            cursor = conn.execute(
                'SELECT id, content, received_at FROM "' + table + '" '
                'WHERE id > ? ORDER BY id ASC', (last_id,)
            )
            while True:
                batch = cursor.fetchmany(400)
                if not batch:
                    break
                records = [{
                    "source_db": source_db,
                    "source_month": month,
                    "source_id": int(item["id"]),
                    "content": item["content"],
                    "received_at": item["received_at"] or "",
                } for item in batch]
                added, _ = _capture_records(source_db, records, include_unsent=False)
                captured += added
                # Only advance after the destination database commit succeeded.
                checkpoints[month] = int(batch[-1]["id"])
        return captured
    finally:
        conn.close()


def _capture_records(source_db, records, include_unsent=True):
    """Persist all seen source records in SCC_CVE, initially marked unsent."""
    if not records:
        return 0, []
    captured = 0
    unsent = []
    by_month = {}
    for record in records:
        by_month.setdefault(record["source_month"], []).append(record)

    with Session(engine) as db:
        for month, month_records in by_month.items():
            # Stay below SQLite's bind-parameter limit even during high-volume bursts.
            for offset in range(0, len(month_records), 400):
                chunk = month_records[offset:offset + 400]
                ids = [item["source_id"] for item in chunk]
                existing_ids = set(db.scalars(
                    select(MSOCDelivery.source_id).where(
                        MSOCDelivery.source_db == source_db,
                        MSOCDelivery.source_month == month,
                        MSOCDelivery.source_id.in_(ids),
                    )
                ).all())
                for item in chunk:
                    if item["source_id"] not in existing_ids:
                        db.add(MSOCDelivery(
                            source_db=source_db,
                            source_month=month,
                            source_id=item["source_id"],
                            content=item["content"],
                            received_at=item["received_at"],
                            sent=False,
                            attempt_count=0,
                            last_error="",
                            sent_at="",
                            created_at=_now(),
                        ))
                        captured += 1
                db.flush()
                if include_unsent:
                    rows = db.scalars(
                        select(MSOCDelivery).where(
                            MSOCDelivery.source_db == source_db,
                            MSOCDelivery.source_month == month,
                            MSOCDelivery.source_id.in_(ids),
                            MSOCDelivery.sent.is_(False),
                            MSOCDelivery.attempt_count == 0,
                        ).order_by(MSOCDelivery.received_at.asc(), MSOCDelivery.source_id.asc())
                    ).all()
                    for row in rows:
                        unsent.append({
                            "id": row.id,
                            "source_month": row.source_month,
                            "source_id": row.source_id,
                            "content": row.content,
                            "received_at": row.received_at,
                            "attempt_count": row.attempt_count,
                        })
        db.commit()
    unsent.sort(key=lambda item: (item["received_at"], item["source_month"], item["source_id"]))
    return captured, unsent


def _format_delivery(row):
    return render_routed_delivery(row)


def _send_invalid_delivery(row):
    """Notify the error robot only. Its success counts as delivery of this log."""
    return _notify_error(invalid_payload_message(row["content"]))


def _send_deliveries(deliveries, webhook, normal_enabled=True, error_enabled=True):
    """Route each current-window record to the appropriate robot."""
    if not deliveries:
        return 0
    groups, current, current_bytes, current_kind = [], [], 0, None
    sent_count = 0
    for row in deliveries:
        kind = classify_payload(row["content"])
        if kind == "invalid":
            if not error_enabled:
                continue
            with Session(engine) as db:
                delivery = db.get(MSOCDelivery, row["id"])
                if delivery is None or delivery.sent or delivery.attempt_count:
                    continue
                delivery.attempt_count = (delivery.attempt_count or 0) + 1
                db.commit()
            delivered = _send_invalid_delivery(row)
            sent_at = _now()
            with Session(engine) as db:
                delivery = db.get(MSOCDelivery, row["id"])
                if delivery and not delivery.sent:
                    if delivered:
                        delivery.sent = True
                        delivery.sent_at = sent_at
                        delivery.last_error = ""
                    else:
                        delivery.last_error = "异常请求体告警发送失败"
                db.commit()
            if delivered:
                _save_status(last_push=sent_at)
                sent_count += 1
            continue
        if not normal_enabled:
            continue
        item = render_routed_delivery(row, kind)
        item_bytes = len(item.encode("utf-8"))
        if current and (kind != current_kind or len(current) >= 4 or
                        current_bytes + item_bytes > MAX_MESSAGE_BYTES - 200):
            groups.append(current)
            current, current_bytes = [], 0
        current_kind = kind
        current.append((row, item))
        current_bytes += item_bytes
    if current:
        groups.append(current)

    if groups and not webhook:
        raise RuntimeError("正常推送已启用，但尚未配置企业微信 Webhook")

    for group in groups:
        group_rows = [item[0] for item in group]
        with Session(engine) as db:
            for item in group_rows:
                delivery = db.get(MSOCDelivery, item["id"])
                if delivery and not delivery.sent:
                    delivery.attempt_count = (delivery.attempt_count or 0) + 1
            db.commit()

        body = "\n\n".join(item[1] for item in group)
        try:
            for part in split_markdown(body, MAX_MESSAGE_BYTES):
                _send_markdown(webhook, part)
        except Exception as exc:
            error_text = _safe_error(exc)[:2000]
            with Session(engine) as db:
                for item in group_rows:
                    delivery = db.get(MSOCDelivery, item["id"])
                    if delivery and not delivery.sent:
                        delivery.last_error = error_text
                db.commit()
            raise

        sent_at = _now()
        with Session(engine) as db:
            for item in group_rows:
                delivery = db.get(MSOCDelivery, item["id"])
                if delivery:
                    delivery.sent = True
                    delivery.sent_at = sent_at
                    delivery.last_error = ""
            db.commit()
        _save_status(last_push=sent_at)
        sent_count += len(group_rows)
    return sent_count


def _poll_once_impl():
    config = _config()
    if not config.enabled:
        return {"skipped": True, "reason": "MSOC 监控未启用", "count": 0, "pushed": 0}

    source_db, start_text, end_text, source_records = _read_recent_source(
        config.db_path, config.poll_interval
    )
    captured, unsent = _capture_records(source_db, source_records)
    # Keep log history complete regardless of the current 1/3/5-minute window.
    # Historical backfills are never part of 'unsent' and cannot be pushed.
    backfilled = _sync_source_history(config.db_path)
    _save_status(last_query=_now(), last_error="")

    with _state_lock:
        _state["last_query_count"] = len(source_records)
        _state["last_captured_count"] = captured + backfilled

    pushed = _send_deliveries(unsent, config.wecom_webhook,
                              normal_enabled=config.wecom_enabled,
                              error_enabled=config.error_enabled and bool(config.error_webhook))

    counts = _delivery_counts(source_db)
    return {
        "count": len(source_records),
        "captured": captured + backfilled,
        "backfilled": backfilled,
        "pushed": pushed,
        "unsent": counts["unsent_records"],
        "window_start": start_text,
        "window_end": end_text,
        **counts,
    }


def poll_once():
    with _poll_lock:
        return _poll_once_impl()


def _monitor_loop():
    log.info("MSOC recent-window monitor worker started")
    while not _stop.is_set():
        try:
            config = _config()
            if not config.enabled:
                _wakeup.wait(5)
                _wakeup.clear()
                continue

            cycle_started = time.monotonic()
            with _state_lock:
                _state["running"] = True
            try:
                result = poll_once()
                log.info("MSOC recent-window poll completed: %s", result)
                with _state_lock:
                    _state["last_error"] = None
            except Exception as exc:
                message = _safe_error(exc)[:2500]
                log.error("MSOC polling or push failed: %s", message)
                try:
                    _save_status(last_error=message)
                except Exception:
                    log.exception("MSOC error status could not be saved")
                with _state_lock:
                    _state["last_error"] = message
                _notify_error(message)
            finally:
                with _state_lock:
                    _state["running"] = False

            # Keep start-to-start cadence equal to the configured interval.
            wait_seconds = max(0, config.poll_interval * 60 - (time.monotonic() - cycle_started))
            _wakeup.wait(wait_seconds)
            _wakeup.clear()
        except Exception:
            log.exception("MSOC monitor loop crashed")
            _wakeup.wait(10)
            _wakeup.clear()
    log.info("MSOC monitor worker stopped")


def start_monitor():
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    _wakeup.set()
    _thread = threading.Thread(target=_monitor_loop, name="msoc-db-monitor", daemon=True)
    _thread.start()


def stop_monitor():
    _stop.set()
    _wakeup.set()
    if _thread:
        _thread.join(timeout=10)


def wake_monitor():
    _wakeup.set()


class MSOCConfigInput(BaseModel):
    enabled: bool = False
    db_path: str = Field(default=DEFAULT_DB_PATH, min_length=1, max_length=1000)
    poll_interval: int = 3
    wecom_enabled: bool = False
    wecom_webhook: str = ""
    error_enabled: bool = False
    error_webhook: str = ""


def _validate_webhook(value, label):
    if value and not value.startswith("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?"):
        raise HTTPException(422, label + "仅允许企业微信官方机器人 Webhook")


@router.get("/config")
def get_config():
    row=_config()
    return {"code": 0, "data": {**_config_data(row),
        "wecom_webhook": row.wecom_webhook,
        "error_webhook": row.error_webhook}}


@router.put("/config")
def put_config(body: MSOCConfigInput):
    if body.poll_interval not in ALLOWED_INTERVALS:
        raise HTTPException(422, "查询间隔仅支持 1、3、5、10、15、30 分钟")
    _validate_webhook(body.wecom_webhook, "正常推送：")
    _validate_webhook(body.error_webhook, "异常告警：")
    with Session(engine) as db:
        row = db.get(MSOCConfig, 1)
        if row is None:
            row = MSOCConfig(id=1, db_path=DEFAULT_DB_PATH, poll_interval=3)
            db.add(row)
        row.enabled = body.enabled
        row.db_path = body.db_path
        row.poll_interval = body.poll_interval
        row.wecom_enabled = body.wecom_enabled
        row.error_enabled = body.error_enabled
        if body.wecom_webhook:
            row.wecom_webhook = body.wecom_webhook
        if body.error_webhook:
            row.error_webhook = body.error_webhook
        db.commit()
    wake_monitor()
    return {"code": 0, "message": "配置已保存"}


@router.get("/status")
def get_status():
    config = _config()
    source_db = _canonical_db_path(config.db_path)
    with _state_lock:
        state = dict(_state)
    counts = _delivery_counts(source_db)
    return {
        "code": 0,
        "data": {
            **_config_data(config),
            **state,
            **counts,
            "worker_alive": bool(_thread and _thread.is_alive()),
        },
    }


@router.post("/test")
def test_normal_push():
    config = _config()
    if not config.wecom_webhook:
        _notify_error("MSOC 正常推送测试失败：正常推送 Webhook 未配置")
        raise HTTPException(422, "请先保存正常推送 Webhook")
    try:
        _send_markdown(
            config.wecom_webhook,
            _format_delivery({
                "source_id": 123, "source_month": _now_dt().strftime("%Y%m"),
                "received_at": _now(), "content": json.dumps(SAMPLE_ALERT, ensure_ascii=False),
            }),
        )
    except Exception as exc:
        message = _safe_error(exc)
        _notify_error("MSOC 正常推送测试失败：" + message)
        raise HTTPException(502, message[:500])
    return {"code": 0, "data": {"success": True}}


@router.post("/test-error")
def test_error_push():
    config = _config()
    if not config.error_webhook:
        raise HTTPException(422, "请先保存异常告警 Webhook")
    try:
        _send_markdown(
            config.error_webhook,
            "## MSOC 异常告警测试\n> **状态**：连接成功\n> **时间**：" + _now(),
        )
    except Exception as exc:
        raise HTTPException(502, _safe_error(exc)[:500])
    return {"code": 0, "data": {"success": True}}


@router.post("/poll")
def manual_poll():
    try:
        result = poll_once()
        return {"code": 0, "data": result}
    except Exception as exc:
        message = _safe_error(exc)[:2500]
        try:
            _save_status(last_error=message)
        except Exception:
            log.exception("MSOC error status could not be saved")
        with _state_lock:
            _state["last_error"] = message
        _notify_error(message)
        raise HTTPException(502, message[:500])


@router.post("/test-db")
def test_database_connection():
    config = _config()
    try:
        conn = _readonly_connection(config.db_path)
        try:
            months = sorted(_existing_month_tables(conn))
            total = 0
            for month in months:
                table = "webhook_" + month
                columns = {item["name"] for item in conn.execute('PRAGMA table_info("' + table + '")')}
                if not {"id", "content", "received_at"}.issubset(columns):
                    raise RuntimeError(table + " 表结构不符合预期，需要 id、content、received_at 三列")
                total += conn.execute('SELECT COUNT(*) FROM "' + table + '"').fetchone()[0]
        finally:
            conn.close()
        return {
            "code": 0,
            "data": {
                "success": True,
                "db_path": _canonical_db_path(config.db_path),
                "months": months,
                "total": int(total),
            },
        }
    except Exception as exc:
        raise HTTPException(503, str(exc)[:500])


@router.get("/export")
def export_database(limit: int = Query(default=100, description="最近日志条数")):
    """Read-only export of SCC_TT raw SQLite records across monthly tables."""
    if limit not in (10, 50, 100, 200, 1000):
        raise HTTPException(422, "导出条数仅支持 10、50、100、200、1000")
    config = _config()
    try:
        conn = _readonly_connection(config.db_path)
        try:
            records = []
            for month in sorted(_existing_month_tables(conn), reverse=True):
                table = "webhook_" + month
                columns = {col["name"] for col in conn.execute('PRAGMA table_info("' + table + '")')}
                if not {"id", "content", "received_at"}.issubset(columns):
                    raise RuntimeError(table + " 表结构缺少 id、content 或 received_at")
                rows = conn.execute(
                    'SELECT id, content, received_at FROM "' + table + '" '
                    'ORDER BY received_at DESC, id DESC LIMIT ?', (limit,)
                ).fetchall()
                records.extend((month, row) for row in rows)
        finally:
            conn.close()
    except Exception as exc:
        log.exception("MSOC export failed")
        raise HTTPException(503, str(exc)[:500])
    records.sort(key=lambda item: (
        item[1]["received_at"] or "", item[0], item[1]["id"]
    ), reverse=True)
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["source_month", "id", "received_at", "content"])
    for month, row in records[:limit]:
        # Prevent CSV formula execution in spreadsheet programs without losing text.
        def safe(value):
            value = str(value if value is not None else "")
            return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value
        writer.writerow([month, row["id"], safe(row["received_at"]), safe(row["content"])])
    filename = "msoc_webhook_" + _now_dt().strftime("%Y%m%d_%H%M%S") + ".csv"
    return Response(
        content="\ufeff" + output.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="' + filename + '"',
                 "Cache-Control": "no-store"},
    )


@router.get("/months")
def list_months():
    config = _config()
    source_db = _canonical_db_path(config.db_path)
    with Session(engine) as db:
        months = db.scalars(
            select(MSOCDelivery.source_month)
            .where(MSOCDelivery.source_db == source_db)
            .distinct()
            .order_by(MSOCDelivery.source_month.desc())
        ).all()
    return {"code": 0, "data": list(months)}


def _delivery_dict(row):
    summary = log_summary(row.content)
    if row.ip_override is not None:
        summary["involved_ips"] = json.loads(row.ip_override)
    return {
        **summary,
        "id": row.id,
        "source_id": row.source_id,
        "source_month": row.source_month,
        "content": row.content,
        "received_at": row.received_at,
        "sent": bool(row.sent),
        "sent_at": row.sent_at,
        "attempt_count": row.attempt_count,
        "last_error": row.last_error,
    }


@router.get("/logs")
def list_logs(
    month: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    size: int = Query(default=30, ge=1, le=100),
    q: str = Query(default="", max_length=500),
    sent: str = Query(default="all"),
):
    if month and not re.fullmatch(r"20\d{4}", month):
        raise HTTPException(422, "月份格式应为 YYYYMM")
    if sent not in ("all", "sent", "unsent"):
        raise HTTPException(422, "发送状态仅支持 all、sent、unsent")

    config = _config()
    source_db = _canonical_db_path(config.db_path)
    with Session(engine) as db:
        statement = select(MSOCDelivery).where(MSOCDelivery.source_db == source_db)
        if month:
            statement = statement.where(MSOCDelivery.source_month == month)
        if sent == "sent":
            statement = statement.where(MSOCDelivery.sent.is_(True))
        elif sent == "unsent":
            statement = statement.where(MSOCDelivery.sent.is_(False))
        if q:
            statement = statement.where(MSOCDelivery.content.like("%" + q + "%"))

        total = db.scalar(select(func.count()).select_from(statement.subquery())) or 0
        rows = db.scalars(
            statement.order_by(
                MSOCDelivery.received_at.desc(),
                MSOCDelivery.source_month.desc(),
                MSOCDelivery.source_id.desc(),
            ).offset((page - 1) * size).limit(size)
        ).all()
        months = db.scalars(
            select(MSOCDelivery.source_month)
            .where(MSOCDelivery.source_db == source_db)
            .distinct()
            .order_by(MSOCDelivery.source_month.desc())
        ).all()
        data = [_delivery_dict(item) for item in rows]
    return {
        "code": 0,
        "data": {
            "month": month,
            "months": list(months),
            "total": int(total),
            "page": page,
            "size": size,
            "list": data,
        },
    }


_manual_push_lock = threading.Lock()


@router.post("/logs/{month}/{record_id}/push")
def manually_push_log(month: str, record_id: int):
    """Explicit operator action: send one saved log even if previously sent."""
    if not re.fullmatch(r"20\d{4}", month):
        raise HTTPException(422, "月份格式应为 YYYYMM")
    if not _manual_push_lock.acquire(blocking=False):
        raise HTTPException(409, "另一条手动推送正在执行，请稍后再试")
    try:
        config = _config()
        source_db = _canonical_db_path(config.db_path)
        with Session(engine) as db:
            row = db.scalar(select(MSOCDelivery).where(
                MSOCDelivery.id == record_id,
                MSOCDelivery.source_db == source_db,
                MSOCDelivery.source_month == month,
            ))
            if row is None:
                raise HTTPException(404, "MSOC 日志不存在")
            entry = {"source_id": row.source_id, "source_month": row.source_month,
                     "received_at": row.received_at, "content": row.content}
            audit = MSOCManualPush(delivery_id=row.id, source_month=row.source_month,
                                   source_id=row.source_id, status="发送中",
                                   attempted_at=_now())
            db.add(audit)
            db.commit()
            audit_id = audit.id
        kind = classify_payload(entry["content"])
        try:
            if kind == "invalid":
                if not _send_invalid_delivery(entry):
                    raise RuntimeError("异常请求体告警发送失败或异常机器人未启用")
            else:
                if not config.wecom_webhook:
                    raise RuntimeError("正常推送 Webhook 未配置")
                content = render_routed_delivery(entry, kind)
                for part in split_markdown(content, MAX_MESSAGE_BYTES):
                    _send_markdown(config.wecom_webhook, part)
        except Exception as exc:
            message = _safe_error(exc)
            try:
                with Session(engine) as db:
                    audit = db.get(MSOCManualPush, audit_id)
                    audit.status = "失败"
                    audit.error = message[:2000]
                    db.commit()
            except Exception:
                log.exception("MSOC manual push audit could not be saved")
            if kind != "invalid":
                _notify_error("MSOC 手动推送失败：" + message)
            status_code = 422 if kind != "invalid" and not config.wecom_webhook else 502
            raise HTTPException(status_code, "手动推送失败：" + message[:300])

        sent_at = _now()
        with Session(engine) as db:
            audit = db.get(MSOCManualPush, audit_id)
            audit.status = "成功"
            audit.sent_at = sent_at
            # A successful manual push can resolve a previously unsent record;
            # it must not overwrite the original sent time of older deliveries.
            row = db.get(MSOCDelivery, record_id)
            if row is not None and row.source_db == source_db and row.source_month == month:
                if not row.sent:
                    row.sent = True
                    row.sent_at = sent_at
                    row.last_error = ""
            db.commit()
        return {"code": 0, "data": {"success": True, "sent_at": sent_at}}
    finally:
        _manual_push_lock.release()


class MSOCIPInput(BaseModel):
    # null restores extraction, [] explicitly clears the list.
    ips: Optional[list[IPv4Address]] = Field(...)


@router.put("/logs/{month}/{record_id}/ips")
def edit_log_ips(month: str, record_id: int, body: MSOCIPInput):
    with Session(engine) as db:
        row = _get_delivery(db, month, record_id)
        row.ip_override = None if body.ips is None else json.dumps(list(dict.fromkeys(map(str, body.ips))))
        db.commit()
        return {"code": 0, "data": _delivery_dict(row)}


@router.get("/logs/{month}/{record_id}")
def get_log_detail(month: str, record_id: int):
    with Session(engine) as db:
        return {"code": 0, "data": _delivery_dict(_get_delivery(db, month, record_id))}


def _get_delivery(db, month, record_id):
    if not re.fullmatch(r"20\d{4}", month):
        raise HTTPException(422, "月份格式应为 YYYYMM")
    config = _config()
    source_db = _canonical_db_path(config.db_path)
    row = db.scalar(
        select(MSOCDelivery).where(
            MSOCDelivery.id == record_id,
            MSOCDelivery.source_db == source_db,
            MSOCDelivery.source_month == month,
        )
    )
    if row is None:
        raise HTTPException(404, "MSOC 日志不存在")
    return row


@router.get("/receipt-logs/{request_id}/body")
def receipt_body(request_id: str):
    from .msoc_receipts import read_request_body

    return {"data": read_request_body(_config().db_path, request_id)}


@router.get("/receipt-logs")
def receipt_logs(
    backup: int = Query(0, ge=0, le=5),
    limit: int = Query(100, ge=1, le=1000),
    q: str = Query("", max_length=200),
    failed: bool = False,
):
    from .msoc_receipts import read_receipts

    return {"data": read_receipts(_config().db_path, backup, limit, q, failed)}
