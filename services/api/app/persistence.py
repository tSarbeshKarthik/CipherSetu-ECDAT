"""Persistent project/scan history.

SQLite is the local/test default; PostgreSQL is the target deployment
(set DATABASE_URL, e.g. postgresql+psycopg://user:pass@host/db) per HANDOFF.md's
architecture guidance. JSON columns are used for structured payloads (findings,
CBOM, graph, risk, recommendations) so they work identically on both backends
without requiring native JSONB-only features.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

DATABASE_URL = os.environ.get("CIPHERSETU_DATABASE_URL", os.environ.get("DATABASE_URL", "sqlite:///./ciphersetu.db"))

_connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
ENGINE = create_engine(DATABASE_URL, connect_args=_connect_args, future=True)
SessionLocal = sessionmaker(bind=ENGINE, autoflush=False, autocommit=False, future=True)


def _uuid() -> str:
    return str(uuid.uuid4())


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    scans: Mapped[list["Scan"]] = relationship(back_populates="project", cascade="all, delete-orphan")


class ScanJob(Base):
    """Background job lifecycle for a scan (QUEUED/RUNNING/COMPLETED/FAILED/CANCELLED)."""
    __tablename__ = "scan_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scans.id"), unique=True)
    status: Mapped[str] = mapped_column(String(16), default="QUEUED")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    warnings_json: Mapped[str] = mapped_column(Text, default="[]")

    scan: Mapped["Scan"] = relationship(back_populates="job")

    @property
    def warnings(self) -> list[str]:
        return json.loads(self.warnings_json or "[]")

    @warnings.setter
    def warnings(self, value: list[str]) -> None:
        self.warnings_json = json.dumps(value)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(String(36), ForeignKey("projects.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    status: Mapped[str] = mapped_column(String(16), default="QUEUED")
    input_type: Mapped[str] = mapped_column(String(32), default="upload")
    engine_version: Mapped[str] = mapped_column(String(64), default="1.0.0-dev")
    knowledge_base_version: Mapped[str] = mapped_column(String(64), default="unknown")
    risk_policy_version: Mapped[str] = mapped_column(String(64), default="unknown")
    capability_snapshot_json: Mapped[str] = mapped_column(Text, default="{}")
    business_context_json: Mapped[str] = mapped_column(Text, default="{}")
    quantum_horizon_years: Mapped[float] = mapped_column(default=10.0)

    summary_json: Mapped[str] = mapped_column(Text, default="{}")
    findings_json: Mapped[str] = mapped_column(Text, default="[]")
    cbom_json: Mapped[str] = mapped_column(Text, default="{}")
    graph_json: Mapped[str] = mapped_column(Text, default="{}")
    risk_json: Mapped[str] = mapped_column(Text, default="[]")
    recommendations_json: Mapped[str] = mapped_column(Text, default="[]")
    cbom_valid: Mapped[bool] = mapped_column(Boolean, default=False)
    cbom_validation_errors_json: Mapped[str] = mapped_column(Text, default="[]")

    project: Mapped["Project"] = relationship(back_populates="scans")
    job: Mapped["ScanJob | None"] = relationship(back_populates="scan", uselist=False)

    def as_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.id,
            "project_id": self.project_id,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "status": self.status,
            "engine_version": self.engine_version,
            "knowledge_base_version": self.knowledge_base_version,
            "risk_policy_version": self.risk_policy_version,
            "capability_snapshot": json.loads(self.capability_snapshot_json or "{}"),
            "summary": json.loads(self.summary_json or "{}"),
            "findings": json.loads(self.findings_json or "[]"),
            "cbom": json.loads(self.cbom_json or "{}"),
            "graph": json.loads(self.graph_json or "{}"),
            "risk": json.loads(self.risk_json or "[]"),
            "recommendations": json.loads(self.recommendations_json or "[]"),
            "cbom_valid": self.cbom_valid,
            "cbom_validation_errors": json.loads(self.cbom_validation_errors_json or "[]"),
        }


def init_db() -> None:
    Base.metadata.create_all(ENGINE)


def get_session():
    return SessionLocal()
