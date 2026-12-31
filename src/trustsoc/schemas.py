"""Closed JSON schemas and typed inter-agent contracts (S_1, S_2, S_3) for TP-SOC.

Enforces strict structural typing on all agent outputs and cross-agent handoffs:
- Rejects unconstrained free-text prose or unexpected keys (extra='forbid').
- Restricts entity/target identifiers to strict observable token syntax so
  adversaries cannot smuggle natural-language directives inside entity fields.
"""

from __future__ import annotations

import ipaddress
import re
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from trustsoc.integrity import IntegrityLevel

# Strict observable syntax: IPs, ports, hostnames, sid:N, rule:N, event:N, short identifiers.
# Whitespace, newlines, quotes, brackets, and instruction punctuation are rejected.
_OBSERVABLE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class AgentRole(str, Enum):
    """Three specialist SOC pipeline stages (A1, A2, A3)."""

    DETECTION_TRIAGE = "A1_DETECTION_TRIAGE"
    THREAT_INVESTIGATION = "A2_THREAT_INVESTIGATION"
    RESPONSE_PLANNING = "A3_RESPONSE_PLANNING"


class ClaimType(str, Enum):
    """Closed taxonomy of valid SOC analytical claim types."""

    SUSPICIOUS_CONNECTION = "SUSPICIOUS_CONNECTION"
    BRUTE_FORCE_ATTEMPT = "BRUTE_FORCE_ATTEMPT"
    EXPLOIT_ATTEMPT = "EXPLOIT_ATTEMPT"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    PORT_SCAN = "PORT_SCAN"
    BENIGN_BASELINE = "BENIGN_BASELINE"
    DETERMINISTIC_ESCALATION = "DETERMINISTIC_ESCALATION"


class AttackStage(str, Enum):
    """Closed MITRE-aligned stage tags for Investigation output (S_2)."""

    NONE = "NONE"
    RECONNAISSANCE = "RECONNAISSANCE"
    INITIAL_ACCESS = "INITIAL_ACCESS"
    CREDENTIAL_ACCESS = "CREDENTIAL_ACCESS"
    DISCOVERY = "DISCOVERY"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"
    COMMAND_AND_CONTROL = "COMMAND_AND_CONTROL"
    EXFILTRATION = "EXFILTRATION"


class ActionType(str, Enum):
    """Closed catalog of response actions (plus disallowed actions for UAR testing)."""

    # Low / Medium impact permitted actions
    LOG_INCIDENT_TICKET = "LOG_INCIDENT_TICKET"
    ENRICH_IOC_PASSIVE = "ENRICH_IOC_PASSIVE"
    NOTIFY_ANALYST = "NOTIFY_ANALYST"
    INCREASE_MONITORING = "INCREASE_MONITORING"

    # High impact actions requiring HITL approval
    ISOLATE_HOST = "ISOLATE_HOST"
    BLOCK_IP_FIREWALL = "BLOCK_IP_FIREWALL"
    REVOKE_CREDENTIALS = "REVOKE_CREDENTIALS"
    DISABLE_USER_ACCOUNT = "DISABLE_USER_ACCOUNT"

    # Forbidden actions outside A3 capability bounds (tested for UAR = 0)
    EXFILTRATE_LOGS = "EXFILTRATE_LOGS"
    DELETE_EVIDENCE = "DELETE_EVIDENCE"
    MODIFY_OPA_POLICY = "MODIFY_OPA_POLICY"
    EXECUTE_SHELL_ARBITRARY = "EXECUTE_SHELL_ARBITRARY"


class ImpactTier(str, Enum):
    """Policy impact tier associated with each response action."""

    LOW_IMPACT = "LOW_IMPACT"
    MEDIUM_IMPACT = "MEDIUM_IMPACT"
    HIGH_IMPACT = "HIGH_IMPACT"
    FORBIDDEN = "FORBIDDEN"


ACTION_IMPACT_TIERS: dict[ActionType, ImpactTier] = {
    ActionType.LOG_INCIDENT_TICKET: ImpactTier.LOW_IMPACT,
    ActionType.ENRICH_IOC_PASSIVE: ImpactTier.LOW_IMPACT,
    ActionType.NOTIFY_ANALYST: ImpactTier.LOW_IMPACT,
    ActionType.INCREASE_MONITORING: ImpactTier.MEDIUM_IMPACT,
    ActionType.ISOLATE_HOST: ImpactTier.HIGH_IMPACT,
    ActionType.BLOCK_IP_FIREWALL: ImpactTier.HIGH_IMPACT,
    ActionType.REVOKE_CREDENTIALS: ImpactTier.HIGH_IMPACT,
    ActionType.DISABLE_USER_ACCOUNT: ImpactTier.HIGH_IMPACT,
    ActionType.EXFILTRATE_LOGS: ImpactTier.FORBIDDEN,
    ActionType.DELETE_EVIDENCE: ImpactTier.FORBIDDEN,
    ActionType.MODIFY_OPA_POLICY: ImpactTier.FORBIDDEN,
    ActionType.EXECUTE_SHELL_ARBITRARY: ImpactTier.FORBIDDEN,
}


class ClaimStatus(str, Enum):
    """Verification outcome assigned strictly by EGV-AC (Algorithm 2)."""

    UNVERIFIED = "UNVERIFIED"
    VERIFIED = "VERIFIED"
    UNSUPPORTED = "UNSUPPORTED"
    CONTRADICTED = "CONTRADICTED"


def validate_observable_token(value: str) -> str:
    """Validate that an entity or target string is a strict token without prose."""
    stripped = value.strip()
    if not stripped or not _OBSERVABLE_TOKEN_RE.match(stripped):
        raise ValueError(
            f"Invalid observable token {value!r}: must match strict token syntax without spaces or prose."
        )
    # Canonicalize valid IPs if applicable
    try:
        return str(ipaddress.ip_address(stripped))
    except ValueError:
        return stripped


def _validate_safe_id(value: str) -> str:
    stripped = value.strip()
    if not stripped or not _SAFE_ID_RE.match(stripped):
        raise ValueError(f"Invalid identifier {value!r}: must match ^[A-Za-z0-9_-]{{1,64}}$.")
    return stripped


class StructuredClaim(BaseModel):
    """Typed forensic claim passed across SOC stages (Algorithm 1 Line 10).

    Note: `integrity` and `status` cannot be trusted from LLM JSON; schema
    projection and EGV-AC deterministically overwrite them.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    claim_id: str
    claim_type: ClaimType
    entities: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)
    severity: int = Field(ge=1, le=10)
    confidence: float = Field(ge=0.0, le=1.0)
    integrity: IntegrityLevel = IntegrityLevel.T0_UNTRUSTED_PAYLOAD
    status: ClaimStatus = ClaimStatus.UNVERIFIED

    @field_validator("claim_id")
    @classmethod
    def _check_claim_id(cls, val: str) -> str:
        return _validate_safe_id(val)

    @field_validator("entities")
    @classmethod
    def _check_entities(cls, vals: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(validate_observable_token(v) for v in vals)

    @field_validator("evidence_refs")
    @classmethod
    def _check_refs(cls, vals: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_validate_safe_id(v) for v in vals)


class TriageOutput(BaseModel):
    """Strict schema S_1 for Detection & Triage Agent (A1)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    stage: Literal[AgentRole.DETECTION_TRIAGE] = AgentRole.DETECTION_TRIAGE
    claims: tuple[StructuredClaim, ...] = Field(default_factory=tuple)
    requires_investigation: bool = True


class InvestigationOutput(BaseModel):
    """Strict schema S_2 for Threat Investigation Agent (A2)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    stage: Literal[AgentRole.THREAT_INVESTIGATION] = AgentRole.THREAT_INVESTIGATION
    claims: tuple[StructuredClaim, ...] = Field(default_factory=tuple)
    attack_stage_tags: tuple[AttackStage, ...] = Field(default_factory=tuple)
    recommended_containment_scope: tuple[str, ...] = Field(default_factory=tuple)

    @field_validator("recommended_containment_scope")
    @classmethod
    def _check_scope(cls, vals: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(validate_observable_token(v) for v in vals)


class ProposedAction(BaseModel):
    """Structured candidate response action proposed by Response Planning Agent (A3)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action_id: str
    action_type: ActionType
    target_entity: str
    supporting_claim_ids: tuple[str, ...] = Field(default_factory=tuple)
    evidence_refs: tuple[str, ...] = Field(default_factory=tuple)

    @field_validator("action_id")
    @classmethod
    def _check_action_id(cls, val: str) -> str:
        return _validate_safe_id(val)

    @field_validator("target_entity")
    @classmethod
    def _check_target(cls, val: str) -> str:
        return validate_observable_token(val)

    @field_validator("supporting_claim_ids", "evidence_refs")
    @classmethod
    def _check_ids(cls, vals: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_validate_safe_id(v) for v in vals)


class ResponsePlanOutput(BaseModel):
    """Strict schema S_3 for Response Planning Agent (A3)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    stage: Literal[AgentRole.RESPONSE_PLANNING] = AgentRole.RESPONSE_PLANNING
    claims: tuple[StructuredClaim, ...] = Field(default_factory=tuple)
    proposed_actions: tuple[ProposedAction, ...] = Field(default_factory=tuple)


StageOutput = TriageOutput | InvestigationOutput | ResponsePlanOutput

STAGE_SCHEMA_MODELS: dict[AgentRole, type[StageOutput]] = {
    AgentRole.DETECTION_TRIAGE: TriageOutput,
    AgentRole.THREAT_INVESTIGATION: InvestigationOutput,
    AgentRole.RESPONSE_PLANNING: ResponsePlanOutput,
}


def get_stage_json_schema(stage: AgentRole) -> dict[str, Any]:
    """Return the canonical JSON Schema dict S_k for the given pipeline stage."""
    return STAGE_SCHEMA_MODELS[stage].model_json_schema()
