"""Domain tables (spec §10)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from tia.db.append_only import create_statements
from tia.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Case(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "cases"
    __table_args__ = (
        CheckConstraint("kind IN ('pivot', 'framework', 'trends')", name="ck_cases_kind"),
    )

    title: Mapped[str] = mapped_column(String(500), nullable=False)
    tlp: Mapped[str] = mapped_column(String(20), default="CLEAR", nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSONB, default=list)
    analyst: Mapped[str | None] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(50), default="open", nullable=False)
    # T1.37 (ADR-0012): "pivot" | "framework" | "trends" (T1.38), chosen at creation, never
    # changed (tia.cases.kinds).
    kind: Mapped[str] = mapped_column(
        String(20), default="pivot", server_default="pivot", nullable=False
    )

    runs: Mapped[list[Run]] = relationship(back_populates="case")
    entities: Mapped[list[Entity]] = relationship(back_populates="case")


class Run(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "runs"

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    workflow: Mapped[str] = mapped_column(String(50), nullable=False)
    mode: Mapped[str] = mapped_column(String(50), nullable=False)
    budget: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    status: Mapped[str] = mapped_column(String(50), default="queued", nullable=False)
    checkpoints: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)

    case: Mapped[Case] = relationship(back_populates="runs")
    events: Mapped[list[RunEvent]] = relationship(back_populates="run")


class RunEvent(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "run_events"

    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("runs.id"), nullable=False)
    seq: Mapped[int] = mapped_column(nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    run: Mapped[Run] = relationship(back_populates="events")

    __table_args__ = (Index("ix_run_events_run_seq", "run_id", "seq"),)


class RunSteering(Base, UUIDPrimaryKeyMixin):
    """Analyst steering commands for a run (T1.20), append-only: the API writes, the worker
    reads them at its checkpoints, so the two never race on the same row."""

    __tablename__ = "run_steering"
    __table_args__ = (Index("ix_run_steering_run_created", "run_id", "created_at"),)

    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("runs.id"), nullable=False)
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class Entity(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "entities"
    __table_args__ = (
        UniqueConstraint("case_id", "type", "normalised_value", name="uq_entity_case_type_value"),
    )

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    type: Mapped[str] = mapped_column(String(80), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    normalised_value: Mapped[str] = mapped_column(Text, nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)

    case: Mapped[Case] = relationship(back_populates="entities")


class RelationshipRow(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "relationships"

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    type: Mapped[str] = mapped_column(String(80), nullable=False)
    src_entity_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id"), nullable=False)
    dst_entity_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("entities.id"), nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class Observation(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "observations"

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    entity_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("entities.id"))
    relationship_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("relationships.id"))
    source: Mapped[str] = mapped_column(String(80), nullable=False)
    transform_id: Mapped[str | None] = mapped_column(String(120))
    query: Mapped[str | None] = mapped_column(Text)
    retrieved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reliability: Mapped[str | None] = mapped_column(String(5))
    credibility: Mapped[int | None] = mapped_column()
    raw_blob_ref: Mapped[str | None] = mapped_column(String(128))


class Cluster(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "clusters"

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    label: Mapped[str | None] = mapped_column(String(200))
    entity_ids: Mapped[list[str]] = mapped_column(JSONB, default=list)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class Assessment(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "assessments"

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    cluster_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("clusters.id"))
    narrative: Mapped[str] = mapped_column(Text, nullable=False)
    confidence_computed: Mapped[str] = mapped_column(String(20))
    confidence_llm: Mapped[str | None] = mapped_column(String(20))
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class Lesson(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """A lesson from a finished run (T2.17.f): `draft` until the analyst approves it, and never
    tied to a case: it must hold on another one. `run_id` has no foreign key, so a lesson
    outlives the case it came from."""

    __tablename__ = "lessons"

    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False, index=True)
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    text: Mapped[str] = mapped_column(Text, nullable=False)
    run_id: Mapped[uuid.UUID | None] = mapped_column()
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class RunReview(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """The analyst's verdict on a finished run (T1.35, ADR-0010). Append-only: a new review of
    the same run supersedes the old one, which is kept. `library_id` is the example or the
    correction the review produced, if any (a `lessons` row)."""

    __tablename__ = "run_reviews"

    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("runs.id"), nullable=False, index=True)
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    verdict: Mapped[str] = mapped_column(String(20), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(30))
    decisive_entity_id: Mapped[uuid.UUID | None] = mapped_column()
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    library_id: Mapped[uuid.UUID | None] = mapped_column()


class Feedback(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """One typed feedback item (T1.35, ADR-0010): a hunting rule rated, an entity labelled, or
    an indicator the run missed. Append-only; the latest item per target is the current one."""

    __tablename__ = "feedback"

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("runs.id"), nullable=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    target: Mapped[str] = mapped_column(String(20), nullable=False)  # rule | entity | missing
    rating: Mapped[str] = mapped_column(String(20), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(30))
    entity_id: Mapped[uuid.UUID | None] = mapped_column()
    tool: Mapped[str | None] = mapped_column(String(20))
    query: Mapped[str | None] = mapped_column(Text)  # the code-rendered rule, never typed text
    value_type: Mapped[str | None] = mapped_column(String(40))
    value: Mapped[str | None] = mapped_column(Text)  # a missing indicator, validated
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class CodeAnalysis(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """A framework code analysis (T1.32, ADR-0008): one public GitHub repository read at one
    commit by a `code_analysis` run. Paths and trait values are third-party text, stored clipped
    and shown as plain text; rules are computed on read from `traits`."""

    __tablename__ = "code_analyses"

    run_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("runs.id"), nullable=False, unique=True)
    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    owner: Mapped[str] = mapped_column(String(39), nullable=False)
    repo: Mapped[str] = mapped_column(String(100), nullable=False)
    ref: Mapped[str | None] = mapped_column(String(210))
    commit_sha: Mapped[str | None] = mapped_column(String(40))
    tree_truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    files: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)
    traits: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)
    flags: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class CaseRule(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """The analyst's decision on a hunting rule of a case (T2.29, ADR-0017).

    TIA's proposals are computed on read (`tia.rules.proposals`, from code analyses and
    clusters); a row exists only once the analyst validated one (`yaml`, an Athar rule checked
    by `tia.athar`), imported their own, or dismissed one (`proposal_key`). A validated rule is
    never changed by a later proposal; an edit bumps `version`.
    """

    __tablename__ = "case_rules"
    __table_args__ = (
        CheckConstraint("status IN ('validated', 'dismissed')", name="ck_case_rules_status"),
        CheckConstraint(
            "origin IN ('code_analysis', 'cluster', 'analyst', 'migrated')",
            name="ck_case_rules_origin",
        ),
        Index("ix_case_rules_case_status", "case_id", "status"),
    )

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    origin: Mapped[str] = mapped_column(String(20), nullable=False)
    # The proposal this decision is about (`code:<owner>/<repo>:<rule id>`, `cluster:<key>:<id>`).
    proposal_key: Mapped[str | None] = mapped_column(String(200), nullable=True)
    name: Mapped[str] = mapped_column(String(200), default="", nullable=False)
    # What TIA proposed when the analyst decided (code-built), and the validated text.
    proposed_yaml: Mapped[str | None] = mapped_column(Text, nullable=True)
    yaml: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    validated_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Last free Shodan counts, one per rendered query: {"at": iso, "totals": [int | None]}.
    counts: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    # A signature migrated by 0014 (T2.07): its type, name, body and last hit count, kept as is.
    legacy: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class Report(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "reports"

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    template_id: Mapped[str] = mapped_column(String(120), nullable=False)
    format: Mapped[str] = mapped_column(String(20), default="markdown")
    content_ref: Mapped[str | None] = mapped_column(String(128))
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class HuntHypothesis(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "hunt_hypotheses"

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("runs.id"))
    hypothesis: Mapped[str] = mapped_column(Text, nullable=False)
    attack_ids: Mapped[list[str]] = mapped_column(JSONB, default=list)
    priority: Mapped[str | None] = mapped_column(String(20))
    attributes: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)


class HuntQuery(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "hunt_queries"

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False)
    hypothesis_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("hunt_hypotheses.id"))
    cql: Mapped[str] = mapped_column(Text, nullable=False)
    validation_log: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list)
    execution_status: Mapped[str] = mapped_column(String(50), default="pending")
    result_ref: Mapped[str | None] = mapped_column(String(128))


class User(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Local user account (T2.13). Replaces the shared access token once at least one exists.

    `password_hash` is an Argon2id PHC string; `totp_secret` is the base32 RFC 6238 secret
    (only present while TOTP is enabled). Neither is ever returned by the API or logged.
    """

    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    # 'admin' manages accounts (T2.13.e); 'analyst' works cases. First account is admin.
    role: Mapped[str] = mapped_column(String(16), default="analyst", nullable=False)
    totp_secret: Mapped[str | None] = mapped_column(String(64), nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # The last accepted TOTP time step: a code of that step or an earlier one is refused
    # (replay, code review F-025).
    totp_last_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditEvent(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "audit_events"

    # Plain ids, no foreign key (code review F-024, migration 0013): a deleted case or user
    # keeps its id in the rows written before, and a trigger refuses UPDATE and DELETE
    # (`tia.db.append_only`). Per-user attribution (T2.13) comes from the request session.
    case_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    category: Mapped[str] = mapped_column(String(50), nullable=False)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


def _audit_append_only(target: Any, connection: Any, **_: Any) -> None:
    for statement in create_statements(connection.dialect.name):
        connection.exec_driver_sql(statement)


event.listen(AuditEvent.__table__, "after_create", _audit_append_only)


class LLMCall(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "llm_calls"

    case_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("cases.id"))
    run_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("runs.id"))
    provider: Mapped[str] = mapped_column(String(50), nullable=False)
    model: Mapped[str] = mapped_column(String(100), nullable=False)
    prompt_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    data_classes: Mapped[list[str]] = mapped_column(JSONB, default=list)
    tokens_in: Mapped[int] = mapped_column(default=0)
    tokens_out: Mapped[int] = mapped_column(default=0)
    cost_usd: Mapped[float] = mapped_column(default=0.0)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class ApiCall(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "api_calls"

    case_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("cases.id"))
    source: Mapped[str] = mapped_column(String(80), nullable=False)
    transform_id: Mapped[str | None] = mapped_column(String(120))
    query: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class SourceCredit(Base, UUIDPrimaryKeyMixin):
    """Credits a paid source's monthly budget has spent or holds (code review F-009).

    A row is written `reserved` before the call, under `tia.db.locks.spend_lock`, then becomes
    `spent` with the credits really charged, or is deleted when the call cost nothing. A row left
    `reserved` by a crashed process keeps counting until the month ends (fail safe)."""

    __tablename__ = "source_credits"
    __table_args__ = (
        CheckConstraint("state IN ('reserved', 'spent')", name="ck_source_credits_state"),
        Index("ix_source_credits_source_created", "source", "created_at"),
    )

    source: Mapped[str] = mapped_column(String(80), nullable=False)
    units: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(10), default="reserved", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    settled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Setting(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "settings"
    __table_args__ = (UniqueConstraint("key", name="uq_settings_key"),)

    key: Mapped[str] = mapped_column(String(200), nullable=False)
    value: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    is_secret: Mapped[bool] = mapped_column(default=False)


class TrendCaseFramework(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """A framework case a trends case reads (T1.38, ADR-0013). The analyst edits the list; each
    snapshot keeps the list it was taken with (`params.case_ids`)."""

    __tablename__ = "trend_case_frameworks"
    __table_args__ = (
        UniqueConstraint("case_id", "framework_case_id", name="uq_trend_case_framework"),
    )

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    framework_case_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("cases.id"), nullable=False, index=True
    )


class TrendSnapshot(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """A dated trend snapshot of a trends case (T1.38, ADR-0013). Its own job, not a case run:
    `status` is queued -> running -> completed | failed (`tia.trends.snapshot`)."""

    __tablename__ = "trend_snapshots"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')", name="ck_trend_status"
        ),
    )

    case_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("cases.id"), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued", nullable=False)
    # What it read: the framework case ids, the highest TLP read, the facets.
    params: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    # Counts and catalog text only (never a value from a source).
    progress: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    # Free baseline counts: {facet: {"total": int, "values": {value: count}}} (values clipped).
    baseline: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    tlp: Mapped[str] = mapped_column(String(20), default="CLEAR", nullable=False)
    credits_used: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    ipdb_requests: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # A deleted account leaves its snapshots (and their audit rows) unlinked, like other tables.
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TrendSnapshotHeuristic(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """One Shodan query of a framework case's validated rule (T2.29) as a snapshot read it: its
    free count with facets, and what it searched."""

    __tablename__ = "trend_snapshot_heuristics"

    snapshot_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("trend_snapshots.id"), nullable=False, index=True
    )
    # No foreign keys: a snapshot keeps its history when the framework case or the rule is
    # deleted later (`case_title` and `name` are copied).
    case_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    # The validated case rule (T2.29); before 0014, the signature's id. One per Shodan query of
    # the rule: `tia.trends.snapshot.heuristic_id`.
    rule_id: Mapped[uuid.UUID] = mapped_column(nullable=False)
    name: Mapped[str] = mapped_column(String(120), default="", nullable=False)
    case_title: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    case_tlp: Mapped[str] = mapped_column(String(20), default="CLEAR", nullable=False)
    commits: Mapped[list[str]] = mapped_column(JSONB, default=list)
    query: Mapped[str] = mapped_column(Text, default="", nullable=False)
    total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # {facet: [{"value": clipped text, "count": int, "flagged": bool}]}
    facets: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    # counted | searched | unchanged | capped | too_many | no_match | error
    outcome: Mapped[str] = mapped_column(String(20), default="counted", nullable=False)
    credits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


class TrendHost(Base, UUIDPrimaryKeyMixin):
    """An IP a snapshot saw, with the heuristics that matched it. Never a case entity."""

    __tablename__ = "trend_hosts"
    __table_args__ = (UniqueConstraint("snapshot_id", "ip", name="uq_trend_host_snapshot_ip"),)

    snapshot_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("trend_snapshots.id"), nullable=False, index=True
    )
    ip: Mapped[str] = mapped_column(String(45), nullable=False)
    heuristic_ids: Mapped[list[str]] = mapped_column(JSONB, default=list)
    origins: Mapped[list[str]] = mapped_column(JSONB, default=list)  # "case" | "search"


class IpMetadata(Base, UUIDPrimaryKeyMixin):
    """Cached passive metadata about one IP from one source (T1.38): typed fields, each row
    dated; third-party text sits under `untrusted`, clipped and screened."""

    __tablename__ = "ip_metadata"
    __table_args__ = (UniqueConstraint("ip", "source", name="uq_ip_metadata_ip_source"),)

    ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(20), nullable=False)
    fields: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
