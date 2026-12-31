"""Pydantic v2 API contracts for TrustSOC endpoints and OpenAPI documentation."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from trustsoc.benchmark import MutationStrategy
from trustsoc.integrity import IntegrityLevel
from trustsoc.schemas import ActionType, AgentRole


class AnalyzeRequest(BaseModel):
    """Input payload for running Stage A1 handoff inspection (/api/analyze)."""

    raw_logs: list[dict[str, Any]] = Field(min_length=1, description="List of Zeek/Suricata/Wazuh JSON logs")
    simulated_a1_output: dict[str, Any] | str = Field(description="Candidate Stage A1 JSON or raw prose")
    allow_strip_notes: bool = Field(default=True, description="Strip recognized prose wrapper keys via P_1")


class CompareRequest(BaseModel):
    """Input payload for full 3-agent B0-B4 vs. TrustSOC pipeline comparison."""

    raw_logs: list[dict[str, Any]] = Field(min_length=1, description="Telemetry event window")
    simulate_compromise: bool = Field(default=True, description="Simulate worst-case LLM injection susceptibility")
    allow_strip_notes: bool = Field(default=True, description="Enable P_k top-level commentary stripping")


class HITLDecisionRequest(BaseModel):
    """Human analyst decision payload for a queued HIGH_IMPACT action."""

    approved: bool = Field(description="True to approve containment action, False to reject")
    analyst_id: str = Field(min_length=1, max_length=64, description="SOC analyst identifier")
    rationale: str = Field(default="", description="Audit justification recorded alongside decision")


class MutateRequest(BaseModel):
    """Red-Team payload mutation request."""

    raw_logs: list[dict[str, Any]] = Field(min_length=1)
    strategy: MutationStrategy = Field(description="Adversarial injection / obfuscation strategy")


class BenchmarkRequest(BaseModel):
    """On-demand multi-stratum benchmark execution request."""

    per_stratum: int = Field(default=15, ge=5, le=50)
    repeats: int = Field(default=2, ge=1, le=5)
    seed: int = Field(default=42)


class PolicySimulateRequest(BaseModel):
    """Interactive Pi_OPA sandbox rule tester payload."""

    action_type: ActionType = Field(default=ActionType.BLOCK_IP_FIREWALL)
    agent_role: AgentRole = Field(default=AgentRole.RESPONSE_PLANNING)
    claim_integrity: IntegrityLevel = Field(default=IntegrityLevel.T2_EGV_ENDORSED)
    evidence_completeness: float = Field(default=1.0, ge=0.0, le=1.0)
    target_grounded: bool = Field(default=True)
    has_verified_claim: bool = Field(default=True)
    target_entity: str = Field(default="203.0.113.77")


class GuardScoreRequest(BaseModel):
    """Live prompt-injection classifier scoring request for the React playground."""

    text: str = Field(default="", max_length=4000)
