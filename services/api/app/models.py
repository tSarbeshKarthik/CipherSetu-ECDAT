from __future__ import annotations

from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field


class QuantumStatus(str, Enum):
    VULNERABLE = "vulnerable"
    PARTIALLY_AFFECTED = "partially-affected"
    NOT_BROKEN_BY_KNOWN_QUANTUM_ATTACK = "not-broken-by-known-quantum-attack"
    UNKNOWN = "unknown"


class EvidenceSource(str, Enum):
    AST = "ast"
    IMPORT = "import"
    CALL_SITE = "call-site"
    CONFIG = "config"
    DEPENDENCY = "dependency"
    BINARY = "binary"
    CONTAINER = "container"
    CERTIFICATE = "certificate"


class CryptoFinding(BaseModel):
    finding_id: str
    source_type: Literal["source", "dependency", "binary", "container", "certificate"] = "source"
    path: str
    line: int | None = None
    language: str | None = None
    library: str | None = None
    primitive: str
    function: str = "unknown"
    algorithm_family: str | None = None
    mode: str | None = None
    key_size: int | None = None
    version: str | None = None
    confidence: float = Field(ge=0, le=1)
    evidence: str
    provenance: list[EvidenceSource]
    quantum_status: QuantumStatus
    notes: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class BusinessContext(BaseModel):
    data_sensitivity: Literal["low", "moderate", "high", "critical"] = "moderate"
    data_lifetime_years: float = Field(default=5, ge=0, le=100)
    business_criticality: Literal["low", "moderate", "high", "critical"] = "moderate"
    migration_time_years: float = Field(default=2, ge=0, le=30)
    internet_exposed: bool = False
    compliance_required: bool = False


class ClassicalSecurityStatus(str, Enum):
    """Classical (non-quantum) cryptographic health, tracked separately from quantum risk
    so that e.g. MD5 is visibly broken-today without inflating its PQC migration urgency."""
    BROKEN = "classically-broken"
    DEPRECATED = "deprecated"
    ACCEPTABLE = "acceptable"
    QUANTUM_SAFE_STANDARD = "quantum-safe-standard"
    UNKNOWN = "unknown"


class EvidenceActionability(str, Enum):
    """How far a finding can be acted on given the strength of its evidence."""
    CONFIRMED = "confirmed"
    VERIFY_RECOMMENDED = "verify-recommended"
    INVESTIGATION_REQUIRED = "investigation-required"


class HndlStatus(str, Enum):
    """Harvest-Now-Decrypt-Later applicability. UNRESOLVED means the cryptographic role is
    not established, so confidentiality exposure is neither proven nor ruled out."""
    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not-applicable"
    UNRESOLVED = "unresolved"


class MoscaScenario(BaseModel):
    """One scenario-analysis point. This is NOT a prediction of CRQC arrival."""
    horizon_years: float
    exposure_years: float
    at_risk: bool


class RiskResult(BaseModel):
    finding_id: str
    # Retained for backward compatibility. These now explicitly mean QUANTUM MIGRATION
    # URGENCY (mirrors of quantum_migration_score / quantum_priority), never generic
    # organisational importance.
    score: int = Field(ge=0, le=100)
    priority: Literal["P0", "P1", "P2", "P3"]
    mosca_at_risk: bool
    harvest_now_decrypt_later: bool
    rationale: list[str]
    recommended_action: str

    # --- separated risk dimensions ---
    quantum_vulnerable: bool = False
    quantum_migration_score: int = Field(default=0, ge=0, le=100)
    quantum_priority: Literal["P0", "P1", "P2", "P3"] = "P3"
    business_impact_score: int = Field(default=0, ge=0, le=100)
    business_impact_level: Literal["low", "moderate", "high", "critical"] = "moderate"
    classical_security_status: ClassicalSecurityStatus = ClassicalSecurityStatus.UNKNOWN
    evidence_confidence: float = Field(default=0.0, ge=0, le=1)
    evidence_actionability: EvidenceActionability = EvidenceActionability.CONFIRMED
    mosca_scenarios: list[MoscaScenario] = Field(default_factory=list)
    hndl_status: HndlStatus = HndlStatus.NOT_APPLICABLE
    hndl_rationale: str = ""
    policy_version: str = "unknown"


class MigrationCandidate(BaseModel):
    current_primitive: str
    current_function: str
    candidate: str
    transition_mode: str
    security_basis: str
    compatibility_notes: str
    overhead_profile: Literal["low", "moderate", "high", "context-dependent"]
    implementation_effort: Literal["low", "moderate", "high"]
    fit_score: int = Field(ge=0, le=100)
    status: Literal["resolved", "abstain"] = "resolved"


class ScanSummary(BaseModel):
    files_considered: int
    files_scanned: int
    findings: int
    vulnerable_findings: int
    ignored_files: int
    source_findings: int = 0
    dependency_findings: int = 0
    binary_findings: int = 0
    container_findings: int = 0
    certificate_findings: int = 0


class ScanResponse(BaseModel):
    scan_id: str
    summary: ScanSummary
    findings: list[CryptoFinding]
    cbom: dict[str, Any]
    graph: dict[str, Any]
    risk: list[RiskResult] = Field(default_factory=list)
    recommendations: list[MigrationCandidate] = Field(default_factory=list)
