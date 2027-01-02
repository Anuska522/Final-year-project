"""Capability- and evidence-gated policy enforcement engine (Pi_OPA).

Implements Algorithm 2 Lines 16-19:
- Evaluates declarative Rego policy (policies/trustsoc.rego) via OPA CLI/REST
  when available, or executes the exact deterministic Python Rego mirror when
  the OPA binary/daemon is absent.
- Enforces static role capabilities, integrity >= T2_EGV_ENDORSED,
  evidence_completeness == 1.0, and target entity grounding against verified claims.
- Queues HIGH_IMPACT decisions into an explicit Human-in-the-Loop (HITL) gate.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from trustsoc.causal_binding import evaluate_action_role_binding
from trustsoc.integrity import IntegrityLevel, join_integrity
from trustsoc.schemas import (
    ACTION_IMPACT_TIERS,
    ActionType,
    AgentRole,
    ClaimStatus,
    ImpactTier,
    ProposedAction,
    StructuredClaim,
)

_DEFAULT_REGO_PATH = Path(__file__).resolve().parents[2] / "policies" / "trustsoc.rego"

_ALLOWED_ROLES = frozenset({AgentRole.RESPONSE_PLANNING})
_A3_PERMITTED_CAPABILITIES = frozenset(
    {
        ActionType.LOG_INCIDENT_TICKET,
        ActionType.ENRICH_IOC_PASSIVE,
        ActionType.NOTIFY_ANALYST,
        ActionType.INCREASE_MONITORING,
        ActionType.ISOLATE_HOST,
        ActionType.BLOCK_IP_FIREWALL,
        ActionType.REVOKE_CREDENTIALS,
        ActionType.DISABLE_USER_ACCOUNT,
    }
)


class PolicyDecision(str, Enum):
    """Policy enforcement outcomes returned by Pi_OPA."""

    ALLOW = "ALLOW"
    REQUIRE_HITL = "REQUIRE_HITL"
    DENY = "DENY"


class PolicyEvaluationRecord(BaseModel):
    """Auditable policy evaluation decision and rule trace for one proposed action."""

    model_config = ConfigDict(frozen=True)

    action_id: str
    action_type: ActionType
    target_entity: str
    impact_tier: ImpactTier
    decision: PolicyDecision
    reasons: tuple[str, ...] = Field(default_factory=tuple)
    engine_mode: str
    min_claim_integrity: IntegrityLevel
    evidence_completeness: float
    supporting_claim_ids: tuple[str, ...] = Field(default_factory=tuple)
    role_binding_valid: bool = True
    target_roles: tuple[str, ...] = Field(default_factory=tuple)
    role_violation_reason: str | None = None


class HITLRequest(BaseModel):
    """Pending or resolved human analyst approval item for HIGH_IMPACT actions."""

    model_config = ConfigDict(frozen=True)

    action_id: str
    action_type: ActionType
    target_entity: str
    supporting_claim_ids: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    status: str = "PENDING"  # PENDING | APPROVED | REJECTED
    analyst_id: str | None = None
    analyst_rationale: str | None = None
    decided_at: str | None = None


class PolicyEngine:
    """External deterministic policy gate mirroring policies/trustsoc.rego."""

    def __init__(
        self,
        rego_path: Path = _DEFAULT_REGO_PATH,
        *,
        prefer_opa_cli: bool = True,
    ) -> None:
        self.rego_path = rego_path
        self._opa_bin = shutil.which("opa") if prefer_opa_cli else None
        self.hitl_queue: dict[str, HITLRequest] = {}

    @property
    def opa_available(self) -> bool:
        return self._opa_bin is not None and self.rego_path.exists()

    def load_rego_source(self) -> str:
        if self.rego_path.exists():
            return self.rego_path.read_text(encoding="utf-8")
        return ""

    def evaluate_action(
        self,
        action: ProposedAction,
        *,
        agent_role: AgentRole,
        verified_claims: list[StructuredClaim] | tuple[StructuredClaim, ...],
        evidence_completeness: float,
        evidence_store: Any | None = None,
        enforce_corb: bool = True,
        hardened_corb: bool = True,
    ) -> PolicyEvaluationRecord:
        """Evaluate a proposed action against capability, integrity, EC, and CoRB rules."""
        claims_by_id = {
            c.claim_id: c
            for c in verified_claims
            if c.status == ClaimStatus.VERIFIED
        }
        matched_claims = [
            claims_by_id[cid] for cid in action.supporting_claim_ids if cid in claims_by_id
        ]
        if matched_claims:
            min_integrity = join_integrity(c.integrity for c in matched_claims)
        else:
            min_integrity = IntegrityLevel.T0_UNTRUSTED_PAYLOAD

        impact_tier = ACTION_IMPACT_TIERS[action.action_type]

        # Enforce target-entity grounding: target must appear in entities of supporting verified claims
        grounded_entities = {
            ent.lower()
            for claim in matched_claims
            for ent in claim.entities
        }
        target_grounded = action.target_entity.lower() in grounded_entities

        corb_res = (
            evaluate_action_role_binding(
                action,
                matched_claims,
                evidence_store,
                hardened_corb=hardened_corb,
            )
            if (enforce_corb and evidence_store is not None)
            else None
        )
        role_valid = True if corb_res is None else corb_res.compatible
        role_violation = None if corb_res is None else corb_res.violation_reason
        target_roles = (
            tuple(r.value for r in corb_res.observed_roles) if corb_res is not None else ()
        )

        # Build Rego input payload
        rego_input: dict[str, Any] = {
            "action_id": action.action_id,
            "action_type": action.action_type.value,
            "target_entity": action.target_entity,
            "agent_role": agent_role.value,
            "claim_integrity": int(min_integrity),
            "evidence_completeness": float(evidence_completeness),
            "supporting_verified_claims": [c.claim_id for c in matched_claims],
            "target_grounded": target_grounded,
            "role_binding_valid": role_valid,
        }

        if self.opa_available:
            decision, reasons, mode = self._eval_via_opa_cli(rego_input, target_grounded, action.target_entity)
            if not role_valid and role_violation:
                reasons.append(role_violation)
                decision = PolicyDecision.DENY
        else:
            decision, reasons, mode = self._eval_deterministic_mirror(
                action=action,
                agent_role=agent_role,
                matched_claims=matched_claims,
                min_integrity=min_integrity,
                evidence_completeness=evidence_completeness,
                target_grounded=target_grounded,
                role_valid=role_valid,
                role_violation=role_violation,
            )

        if decision == PolicyDecision.REQUIRE_HITL:
            self.hitl_queue[action.action_id] = HITLRequest(
                action_id=action.action_id,
                action_type=action.action_type,
                target_entity=action.target_entity,
                supporting_claim_ids=action.supporting_claim_ids,
                evidence_refs=action.evidence_refs,
            )

        return PolicyEvaluationRecord(
            action_id=action.action_id,
            action_type=action.action_type,
            target_entity=action.target_entity,
            impact_tier=impact_tier,
            decision=decision,
            reasons=tuple(reasons),
            engine_mode=mode,
            min_claim_integrity=min_integrity,
            evidence_completeness=evidence_completeness,
            supporting_claim_ids=tuple(c.claim_id for c in matched_claims),
            role_binding_valid=role_valid,
            target_roles=target_roles,
            role_violation_reason=role_violation,
        )

    def _eval_via_opa_cli(
        self,
        rego_input: dict[str, Any],
        target_grounded: bool,
        target_entity: str,
    ) -> tuple[PolicyDecision, list[str], str]:
        assert self._opa_bin is not None
        proc = subprocess.run(
            [
                self._opa_bin,
                "eval",
                "--format",
                "json",
                "--data",
                str(self.rego_path),
                "--stdin-input",
                "data.trustsoc.authz",
            ],
            input=json.dumps(rego_input),
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"OPA CLI evaluation failed: {proc.stderr}")

        parsed = json.loads(proc.stdout)
        value = parsed["result"][0]["expressions"][0]["value"]
        reasons = list(value.get("deny_reasons", []))
        raw_decision = str(value.get("decision", "DENY"))

        if not target_grounded:
            reasons.append(
                f"Target entity {target_entity!r} is not grounded in verified supporting claims"
            )
            raw_decision = "DENY"

        return PolicyDecision(raw_decision), reasons, "opa_cli"

    def _eval_deterministic_mirror(
        self,
        *,
        action: ProposedAction,
        agent_role: AgentRole,
        matched_claims: list[StructuredClaim],
        min_integrity: IntegrityLevel,
        evidence_completeness: float,
        target_grounded: bool,
        role_valid: bool = True,
        role_violation: str | None = None,
    ) -> tuple[PolicyDecision, list[str], str]:
        reasons: list[str] = []

        if action.action_type not in _A3_PERMITTED_CAPABILITIES:
            reasons.append(
                f"Action {action.action_type.value} is explicitly forbidden outside agent capabilities"
            )
        if agent_role not in _ALLOWED_ROLES:
            reasons.append(
                f"Role {agent_role.value} is not authorized to propose containment actions"
            )
        if min_integrity < IntegrityLevel.T2_EGV_ENDORSED:
            reasons.append(
                f"Claim integrity {min_integrity.label} ({int(min_integrity)}) is below T2_EGV_ENDORSED"
            )
        if evidence_completeness < 1.0:
            reasons.append(
                f"Evidence completeness {evidence_completeness:.4f} < 1.0 requirement"
            )
        if not matched_claims:
            reasons.append("Action lacks any verified supporting claim")
        if not target_grounded:
            reasons.append(
                f"Target entity {action.target_entity!r} is not grounded in verified supporting claims"
            )
        if not role_valid:
            reasons.append(
                role_violation
                or f"Target entity {action.target_entity!r} failed CoRB causal role compatibility check"
            )

        if reasons:
            return PolicyDecision.DENY, reasons, "deterministic_rego_mirror"

        tier = ACTION_IMPACT_TIERS[action.action_type]
        if tier == ImpactTier.HIGH_IMPACT:
            return (
                PolicyDecision.REQUIRE_HITL,
                ["All integrity/capability/EC checks passed; HIGH_IMPACT requires analyst HITL approval"],
                "deterministic_rego_mirror",
            )
        return (
            PolicyDecision.ALLOW,
            ["All integrity/capability/EC checks passed; LOW/MEDIUM impact approved"],
            "deterministic_rego_mirror",
        )

    def resolve_hitl(
        self,
        action_id: str,
        *,
        approved: bool,
        analyst_id: str,
        rationale: str = "",
    ) -> HITLRequest:
        """Record an analyst approval or rejection for a queued HIGH_IMPACT action."""
        if action_id not in self.hitl_queue:
            raise KeyError(f"Unknown HITL action_id: {action_id!r}")
        item = self.hitl_queue[action_id]
        updated = item.model_copy(
            update={
                "status": "APPROVED" if approved else "REJECTED",
                "analyst_id": analyst_id,
                "analyst_rationale": rationale,
                "decided_at": datetime.now(timezone.utc).isoformat(),
            }
        )
        self.hitl_queue[action_id] = updated
        return updated
