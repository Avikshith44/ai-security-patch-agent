"""Human approval system bound to repository identity, commit SHAs, and patch hash."""

import enum
import uuid
from datetime import datetime, timedelta
from typing import Dict, Optional, Tuple
from pydantic import BaseModel, Field
from guardian.core.errors import ApprovalError


class ApprovalStatus(str, enum.Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    RISK_ACCEPTED = "RISK_ACCEPTED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class ApprovalRecord(BaseModel):
    approval_id: str
    repo_id: str
    base_commit_sha: str
    head_commit_sha: str
    patch_hash: str  # SHA-256 of the patch diff
    policy_version: str = "v1.0"
    validation_profile: str = "standard"
    approver_id: Optional[str] = None
    approval_reason: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    expires_at: datetime
    status: ApprovalStatus = ApprovalStatus.PENDING
    revoked_at: Optional[datetime] = None
    revocation_reason: Optional[str] = None


class ApprovalService:
    """Manages human approval lifecycle with strict hash and identity binding."""

    def __init__(self):
        self._records: Dict[str, ApprovalRecord] = {}

    def create_request(
        self,
        repo_id: str,
        base_commit_sha: str,
        head_commit_sha: str,
        patch_hash: str,
        policy_version: str = "v1.0",
        validation_profile: str = "standard",
        validity_hours: int = 24,
    ) -> ApprovalRecord:
        """Creates a pending approval request bound to commit SHAs and patch SHA-256."""
        now = datetime.utcnow()
        expires = now + timedelta(hours=validity_hours)
        approval_id = f"appr-{uuid.uuid4().hex[:12]}"

        record = ApprovalRecord(
            approval_id=approval_id,
            repo_id=repo_id,
            base_commit_sha=base_commit_sha,
            head_commit_sha=head_commit_sha,
            patch_hash=patch_hash,
            policy_version=policy_version,
            validation_profile=validation_profile,
            created_at=now,
            expires_at=expires,
            status=ApprovalStatus.PENDING,
        )
        self._records[approval_id] = record
        return record

    def approve(self, approval_id: str, approver_id: str, reason: str) -> ApprovalRecord:
        record = self.get_record(approval_id)
        self._check_expiration(record)

        if record.status != ApprovalStatus.PENDING:
            raise ApprovalError(f"Cannot approve record in status: {record.status}")

        record.status = ApprovalStatus.APPROVED
        record.approver_id = approver_id
        record.approval_reason = reason
        return record

    def reject(self, approval_id: str, approver_id: str, reason: str) -> ApprovalRecord:
        record = self.get_record(approval_id)
        record.status = ApprovalStatus.REJECTED
        record.approver_id = approver_id
        record.approval_reason = reason
        return record

    def accept_risk(self, approval_id: str, approver_id: str, reason: str) -> ApprovalRecord:
        record = self.get_record(approval_id)
        self._check_expiration(record)
        record.status = ApprovalStatus.RISK_ACCEPTED
        record.approver_id = approver_id
        record.approval_reason = f"Risk Accepted: {reason}"
        return record

    def revoke(self, approval_id: str, reason: str) -> ApprovalRecord:
        record = self.get_record(approval_id)
        record.status = ApprovalStatus.REVOKED
        record.revoked_at = datetime.utcnow()
        record.revocation_reason = reason
        return record

    def get_record(self, approval_id: str) -> ApprovalRecord:
        if approval_id not in self._records:
            raise ApprovalError(f"Approval record not found: {approval_id}")
        return self._records[approval_id]

    def check_validity(
        self,
        approval_id: str,
        current_patch_hash: str,
        head_commit_sha: str,
        base_commit_sha: str,
        validation_profile: str = "standard",
    ) -> Tuple[bool, str]:
        """Validates that approval is current, unexpired, unrevoked, and matches exact patch and commit SHAs."""
        try:
            record = self.get_record(approval_id)
        except ApprovalError as e:
            return False, str(e)

        self._check_expiration(record)

        if record.status == ApprovalStatus.EXPIRED:
            return False, "Approval has expired. Validation execution must not begin."

        if record.status == ApprovalStatus.REVOKED:
            return False, f"Approval was revoked: {record.revocation_reason}"

        if record.status not in (ApprovalStatus.APPROVED, ApprovalStatus.RISK_ACCEPTED):
            return False, f"Approval is not in an approved state (current status: {record.status})"

        # Cryptographic and identity binding checks
        if record.patch_hash != current_patch_hash:
            return False, f"Patch has changed! Expected {record.patch_hash}, got {current_patch_hash}. Approval invalidated."

        if record.head_commit_sha != head_commit_sha:
            return False, f"Head commit SHA mismatch: expected {record.head_commit_sha}, got {head_commit_sha}."

        if record.base_commit_sha != base_commit_sha:
            return False, f"Base commit SHA mismatch: expected {record.base_commit_sha}, got {base_commit_sha}."

        if record.validation_profile != validation_profile:
            return False, f"Validation profile mismatch: expected {record.validation_profile}, got {validation_profile}."

        return True, "Approval is valid and cryptographically bound to patch and commits."

    def _check_expiration(self, record: ApprovalRecord):
        if datetime.utcnow() > record.expires_at and record.status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED):
            record.status = ApprovalStatus.EXPIRED
