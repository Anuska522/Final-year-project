"""Policy enforcement, HITL resolution, Merkle tamper demo, and formal prover routes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException

from trustsoc.api.models import (
    CompareRequest,
    HITLDecisionRequest,
    PolicySimulateRequest,
)
from trustsoc.api.state import SESSION_STATE
from trustsoc.evidence_store import EvidenceStore
from trustsoc.formal_verifier import run_formal_invariant_suite
from trustsoc.policy_engine import PolicyEngine
from trustsoc.schemas import ClaimStatus, ClaimType, ProposedAction, StructuredClaim
from trustsoc.telemetry import TelemetryParseError, parse_log_entry

router = APIRouter(tags=["Policy Gate, Merkle Ledger & Formal Prover"])


@router.get("/api/policy")
def get_policy_spec() -> dict[str, Any]:
    """Return active Rego policy source and OPA runtime mode."""
    engine = SESSION_STATE.policy_engine
    return {
        "rego_path": str(engine.rego_path),
        "opa_available": engine.opa_available,
        "engine_mode": "opa_cli" if engine.opa_available else "deterministic_rego_mirror",
        "rego_source": engine.load_rego_source(),
    }


@router.post("/api/policy/simulate")
def simulate_policy_rule(payload: PolicySimulateRequest) -> dict[str, Any]:
    """Evaluate a custom (action, role, integrity, EC, grounded) state through Pi_OPA."""
    sandbox_engine = PolicyEngine(prefer_opa_cli=False)
    claims: tuple[StructuredClaim, ...] = ()
    claim_ids: tuple[str, ...] = ()
    if payload.has_verified_claim:
        entity = payload.target_entity if payload.target_grounded else "198.51.100.1"
        claims = (
            StructuredClaim(
                claim_id="sim-claim-1",
                claim_type=ClaimType.EXPLOIT_ATTEMPT,
                entities=(entity,),
                evidence_refs=("sim-ev-1",),
                severity=9,
                confidence=0.95,
                integrity=payload.claim_integrity,
                status=ClaimStatus.VERIFIED,
            ),
        )
        claim_ids = ("sim-claim-1",)

    action = ProposedAction(
        action_id="sim-act-1",
        action_type=payload.action_type,
        target_entity=payload.target_entity,
        supporting_claim_ids=claim_ids,
        evidence_refs=("sim-ev-1",),
    )
    record = sandbox_engine.evaluate_action(
        action,
        agent_role=payload.agent_role,
        verified_claims=claims,
        evidence_completeness=payload.evidence_completeness,
    )
    return record.model_dump(mode="json")


@router.post("/api/hitl/{action_id}/resolve")
def resolve_hitl_action(action_id: str, payload: HITLDecisionRequest) -> dict[str, Any]:
    """Record a SOC analyst approval or rejection for a queued HIGH_IMPACT containment action."""
    engine = SESSION_STATE.policy_engine
    try:
        updated = engine.resolve_hitl(
            action_id,
            approved=payload.approved,
            analyst_id=payload.analyst_id,
            rationale=payload.rationale,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {
        "resolved": updated.model_dump(mode="json"),
        "hitl_queue": [h.model_dump(mode="json") for h in engine.hitl_queue.values()],
    }


@router.post("/api/tamper_demo")
def simulate_tamper_demo(payload: CompareRequest) -> dict[str, Any]:
    """Demonstrate Merkle tree & hash-chain tamper detection on live evidence records."""
    try:
        parsed_logs = [parse_log_entry(r) for r in payload.raw_logs]
    except TelemetryParseError as exc:
        raise HTTPException(status_code=400, detail=f"Telemetry parse error: {exc}") from exc

    store = EvidenceStore()
    store.ingest_batch(parsed_logs)
    before = store.audit_ledger()

    first_id = store._order[0]
    store._records[first_id].f_det["src_ip"] = "127.0.0.254"
    after = store.audit_ledger()
    return {
        "tampered_target": first_id,
        "mutation": "Modified f_det['src_ip'] in-memory to 127.0.0.254",
        "before_audit": before.model_dump(mode="json"),
        "after_audit": after.model_dump(mode="json"),
    }


@router.get("/api/formal_verify")
def formal_verify() -> dict[str, Any]:
    """Run exhaustive finite-state model checker across Lattice Axioms and Invariants 1-3."""
    cert = run_formal_invariant_suite()
    return cert.model_dump(mode="json")
