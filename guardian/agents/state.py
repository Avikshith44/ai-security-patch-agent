"""Typed state models for the LangGraph security agent workflow."""

from __future__ import annotations
import enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field
from guardian.core.models import Finding, RepositoryInfo


class CaseStatus(str, enum.Enum):
    PENDING = "PENDING"
    INVESTIGATING = "INVESTIGATING"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    PATCH_GENERATED = "PATCH_GENERATED"
    GATEKEEPER_PASSED = "GATEKEEPER_PASSED"
    GATEKEEPER_FAILED = "GATEKEEPER_FAILED"


class CaseItem(BaseModel):
    case_id: str
    component_name: str
    findings: List[Finding]
    priority: float = 0.0
    status: CaseStatus = CaseStatus.PENDING


class InvestigationEvidence(BaseModel):
    case_id: str
    vulnerable_symbol: Optional[str] = None
    root_cause: str
    benign_alternatives_considered: List[str] = Field(default_factory=list)
    evidence_snippets: List[Dict[str, Any]] = Field(default_factory=list)
    confidence: float = 0.8
    reasoning: str


class VerificationReport(BaseModel):
    case_id: str
    is_relevant: bool
    evidence_quality_score: float  # 0.0 to 1.0
    challenged_claims: List[str] = Field(default_factory=list)
    missed_risks: List[str] = Field(default_factory=list)
    approved_for_fix: bool
    review_summary: str


class PatchProposal(BaseModel):
    case_id: str
    diff_content: str
    patch_hash: str  # SHA-256 of diff_content
    modified_files: List[str]
    explanation: str
    potential_regressions: List[str] = Field(default_factory=list)
    verified: bool = False  # NEVER True before isolated sandbox execution


class GatekeeperResult(BaseModel):
    case_id: str
    passed: bool
    violations: List[str] = Field(default_factory=list)
    rules_checked: List[str] = Field(default_factory=list)


class AgentWorkflowState(BaseModel):
    repo_info: RepositoryInfo
    findings: List[Finding] = Field(default_factory=list)
    cases: List[CaseItem] = Field(default_factory=list)
    current_case_idx: int = 0
    current_evidence: Optional[InvestigationEvidence] = None
    current_verification: Optional[VerificationReport] = None
    current_patch: Optional[PatchProposal] = None
    gatekeeper_result: Optional[GatekeeperResult] = None
    patches: Dict[str, PatchProposal] = Field(default_factory=dict)
    evidence_packets: Dict[str, InvestigationEvidence] = Field(default_factory=dict)
    verification_reports: Dict[str, VerificationReport] = Field(default_factory=dict)
    gatekeeper_results: Dict[str, GatekeeperResult] = Field(default_factory=dict)
    retries_count: int = 0
    max_retries: int = 2
    workflow_status: str = "PENDING"
    model_used: str = "mock-model"
    token_usage: Dict[str, int] = Field(
        default_factory=lambda: {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    )
    logs: List[str] = Field(default_factory=list)
