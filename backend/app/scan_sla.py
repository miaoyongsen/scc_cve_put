"""SLA rules used only by the scan register."""
from datetime import datetime, timedelta, timezone
from typing import Literal

from sqlalchemy import DateTime, String, event, inspect, select, text
from sqlalchemy.orm import Mapped, mapped_column

from .core import Base, engine

Network = Literal["内网", "外网"]
LEVELS = ("严重", "高危", "中危", "低危", "信息", "未知")
LEVEL_MAP = {"critical": "严重", "high": "高危", "medium": "中危", "moderate": "中危",
             "low": "低危", "info": "信息", "informational": "信息",
             "高": "高危", "中": "中危", "低": "低危", "严重漏洞": "严重"}
BEIJING = timezone(timedelta(hours=8))


class ScanSLA(Base):
    __tablename__ = "scan_sla_rules"
    scan_type: Mapped[str] = mapped_column(String(8), primary_key=True)
    severity: Mapped[str] = mapped_column(String(20), primary_key=True)
    duration_hours: Mapped[int]
    enabled: Mapped[bool] = mapped_column(default=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


@event.listens_for(ScanSLA.__table__, "after_create")
def copy_legacy_rules(table, connection, **kwargs):
    # Only on table creation, so deleted rules stay deleted after a restart.
    if inspect(connection).has_table("vulnerability_sla_rules"):
        connection.execute(text("""
            INSERT INTO scan_sla_rules (scan_type, severity, duration_hours, enabled, updated_at)
            SELECT :scope, severity, duration_hours, enabled, COALESCE(updated_at, CURRENT_TIMESTAMP)
            FROM vulnerability_sla_rules
        """), [{"scope": "内网"}, {"scope": "外网"}])


ScanSLA.__table__.create(engine, checkfirst=True)


def active_rules(db):
    if not inspect(db.connection()).has_table(ScanSLA.__tablename__):
        return {}
    return {(r.scan_type, r.severity): r.duration_hours
            for r in db.scalars(select(ScanSLA).where(ScanSLA.enabled.is_(True)))}


def scan_limits(rules, scope, fields):
    raw = (fields.get("Severity") or "").strip()
    level = raw if raw in LEVELS else LEVEL_MAP.get(raw.casefold(), "未知")
    hours = rules.get((scope, level))
    if not hours:
        return {"SLA时限": "—", "SLA截止时间": "—"}
    notice = (fields.get("通知日") or "").strip()
    deadline = "缺少通知日"
    if notice:
        try:
            value = notice.replace("/", "-").replace("年", "-").replace("月", "-").replace("日", "")
            try:
                start = datetime.fromisoformat(value)
            except ValueError:
                start = datetime.strptime(value, "%Y-%m-%d")
            if start.tzinfo is not None:
                start = start.astimezone(BEIJING)
            deadline = (start + timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        except (ValueError, OverflowError):
            deadline = "请检查通知日"
    return {"SLA时限": f"{hours} 小时", "SLA截止时间": deadline}
