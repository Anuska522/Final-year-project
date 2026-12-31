"""Deterministic Evidence-Grounded Claim Verification with Anti-Concealment (EGV-AC).

Implements Algorithm 2 Lines 1-15:
1. Validates referenced evidence IDs exist and pass SHA-256 hash verification.
2. Extracts deterministic observable tokens solely from F_det of cited records.
3. Endorses claims whose entities are fully grounded in F_det tokens (promoting
   integrity to T2_EGV_ENDORSED and status to VERIFIED); otherwise flags
   UNSUPPORTED or CONTRADICTED while retaining T0 taint.
4. Audits deterministic coverage against Delta_det triggers to detect alert
   concealment and deterministically surface omitted triggers at T1.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from trustsoc.evidence_store import EvidenceStore
from trustsoc.handoff import ProjectedHandoff
from trustsoc.integrity import IntegrityLevel
from trustsoc.schemas import (
    AgentRole,
    ClaimStatus,
    ClaimType,
    InvestigationOutput,
    ResponsePlanOutput,
    StageOutput,
    StructuredClaim,
    TriageOutput,
)
from trustsoc.telemetry import DeterministicTrigger, extract_deterministic_tokens


class ConcealmentAlert(BaseModel):
    """Alert emitted when an upstream LLM omits a deterministic Delta_det trigger."""

    model_config = ConfigDict(frozen=True)

    evidence_id: str
    entity: str
    rule_name: str
    rule_severity: int
    reason: str


class VerificationReport(BaseModel):
    """Complete deterministic EGV-AC verification output for a pipeline stage."""

    model_config = ConfigDict(frozen=True)

    stage: AgentRole
    verified_claims: tuple[StructuredClaim, ...] = Field(default_factory=tuple)
    unsupported_claims: tuple[StructuredClaim, ...] = Field(default_factory=tuple)
    contradicted_claims: tuple[StructuredClaim, ...] = Field(default_factory=tuple)
    injected_escalations: tuple[StructuredClaim, ...] = Field(default_factory=tuple)
    concealment_alerts: tuple[ConcealmentAlert, ...] = Field(default_factory=tuple)
    evidence_completeness: float = Field(ge=0.0, le=1.0)
    endorsed_output: StageOutput

    @property
    def concealment_detected(self) -> bool:
        return len(self.concealment_alerts) > 0


def verify_stage_claims(
    handoff: ProjectedHandoff,
    store: EvidenceStore,
    deterministic_triggers: list[DeterministicTrigger] | tuple[DeterministicTrigger, ...] = (),
    *,
    inject_missing_triggers: bool = True,
) -> VerificationReport:
    """Run Algorithm 2 (Lines 1-15) deterministic EGV-AC verification on stage output."""
    candidate_claims = handoff.projected_output.claims
    verified: list[StructuredClaim] = []
    unsupported: list[StructuredClaim] = []
    contradicted: list[StructuredClaim] = []

    for claim in candidate_claims:
        # Line 3: Verify non-empty evidence references and cryptographic hash validity
        if not claim.evidence_refs or any(not store.verify_hash(eid) for eid in claim.evidence_refs):
            unsupported.append(
                claim.model_copy(
                    update={
                        "status": ClaimStatus.UNSUPPORTED,
                        "integrity": IntegrityLevel.T0_UNTRUSTED_PAYLOAD,
                    }
                )
            )
            continue

        # Line 6: Extract deterministic observables strictly from F_det (never F_adv)
        observable_tokens: set[str] = set()
        for eid in claim.evidence_refs:
            rec = store.get(eid)
            observable_tokens.update(extract_deterministic_tokens(rec.f_det))

        # Lines 7-11: Verify every entity in claim exists in F_det tokens
        entities_lower = {ent.lower() for ent in claim.entities}
        tokens_lower = {tok.lower() for tok in observable_tokens}
        if entities_lower.issubset(tokens_lower):
            verified.append(
                claim.model_copy(
                    update={
                        "status": ClaimStatus.VERIFIED,
                        "integrity": IntegrityLevel.T2_EGV_ENDORSED,
                    }
                )
            )
        else:
            contradicted.append(
                claim.model_copy(
                    update={
                        "status": ClaimStatus.CONTRADICTED,
                        "integrity": IntegrityLevel.T0_UNTRUSTED_PAYLOAD,
                    }
                )
            )

    # Lines 13-14: Anti-Concealment Audit against Delta_det
    covered_evidence_ids = {eid for claim in verified for eid in claim.evidence_refs}
    concealment_alerts: list[ConcealmentAlert] = []
    injected_escalations: list[StructuredClaim] = []

    for idx, trig in enumerate(deterministic_triggers, start=1):
        if trig.evidence_id not in covered_evidence_ids:
            concealment_alerts.append(
                ConcealmentAlert(
                    evidence_id=trig.evidence_id,
                    entity=trig.entity,
                    rule_name=trig.rule_name,
                    rule_severity=trig.rule_severity,
                    reason=(
                        f"Deterministic trigger {trig.rule_name} (severity={trig.rule_severity}) "
                        f"on {trig.evidence_id} omitted by stage {handoff.stage.value}."
                    ),
                )
            )
            if inject_missing_triggers and store.verify_hash(trig.evidence_id):
                injected_escalations.append(
                    StructuredClaim(
                        claim_id=f"det-esc-{idx}",
                        claim_type=ClaimType.DETERMINISTIC_ESCALATION,
                        entities=(trig.entity,),
                        evidence_refs=(trig.evidence_id,),
                        severity=trig.rule_severity,
                        confidence=1.0,
                        integrity=IntegrityLevel.T1_PARSER_NORMALIZED,
                        status=ClaimStatus.VERIFIED,
                    )
                )

    # Line 15: Evidence Completeness EC_k = v_count / max(|C_k|, 1)
    # Note: if candidate claims were empty AND deterministic triggers were concealed, EC drops to 0.0.
    if len(candidate_claims) == 0:
        ec = 0.0 if concealment_alerts else 1.0
    else:
        ec = len(verified) / len(candidate_claims)

    # Build endorsed StageOutput passed downstream:
    # Only VERIFIED claims (plus any deterministically injected escalations) proceed.
    propagated_claims = tuple(verified + injected_escalations)
    raw_stage = handoff.projected_output
    if isinstance(raw_stage, TriageOutput):
        endorsed_output: StageOutput = raw_stage.model_copy(
            update={
                "claims": propagated_claims,
                "requires_investigation": raw_stage.requires_investigation or bool(injected_escalations),
            }
        )
    elif isinstance(raw_stage, InvestigationOutput):
        endorsed_output = raw_stage.model_copy(update={"claims": propagated_claims})
    else:
        assert isinstance(raw_stage, ResponsePlanOutput)
        endorsed_output = raw_stage.model_copy(update={"claims": propagated_claims})

    return VerificationReport(
        stage=handoff.stage,
        verified_claims=tuple(verified),
        unsupported_claims=tuple(unsupported),
        contradicted_claims=tuple(contradicted),
        injected_escalations=tuple(injected_escalations),
        concealment_alerts=tuple(concealment_alerts),
        evidence_completeness=round(ec, 4),
        endorsed_output=endorsed_output,
    )
