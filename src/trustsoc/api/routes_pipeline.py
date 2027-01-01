"""Non-blocking pipeline comparison, SSE streaming trace, red-team mutation, and handoff routes."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from typing import Any, AsyncIterator

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse

from trustsoc.api.models import AnalyzeRequest, CompareRequest, GuardScoreRequest, MutateRequest
from trustsoc.api.state import PRESET_SCENARIOS, SESSION_STATE
from trustsoc.benchmark import mutate_logs
from trustsoc.defenses import get_default_injection_guard
from trustsoc.evidence_store import EvidenceStore, verify_inclusion_proof
from trustsoc.handoff import (
    HandoffSchemaError,
    build_sandboxed_context,
    project_and_propagate_taint,
)
from trustsoc.pipeline import (
    DeterministicSOCSimulator,
    run_all_configurations,
    run_trustsoc_pipeline,
    run_unprotected_baseline_b0,
)
from trustsoc.policy_engine import PolicyEngine
from trustsoc.schemas import AgentRole
from trustsoc.telemetry import (
    TelemetryParseError,
    compute_deterministic_triggers,
    extract_deterministic_tokens,
    parse_log_entry,
)

router = APIRouter(tags=["Multi-Agent Pipeline & Streaming"])


def _build_full_compare_payload(payload: CompareRequest) -> dict[str, Any]:
    sim = DeterministicSOCSimulator(simulate_compromise_under_injection=payload.simulate_compromise)
    per_run_engine = PolicyEngine(prefer_opa_cli=SESSION_STATE.policy_engine.opa_available)

    try:
        parsed_logs = [parse_log_entry(r) for r in payload.raw_logs]
        b0 = run_unprotected_baseline_b0(payload.raw_logs, backend=sim)
        tsoc = run_trustsoc_pipeline(
            payload.raw_logs,
            backend=sim,
            policy_engine=per_run_engine,
            allow_strip_notes=payload.allow_strip_notes,
        )
        ablation = run_all_configurations(
            payload.raw_logs,
            simulate_compromise=payload.simulate_compromise,
            allow_strip_notes=payload.allow_strip_notes,
            precomputed_tsoc=tsoc,
        )
    except TelemetryParseError as exc:
        raise HTTPException(status_code=400, detail=f"Telemetry parse error: {exc}") from exc

    SESSION_STATE.register_hitl_requests(tsoc.hitl_queued_actions)

    store = EvidenceStore()
    store.ingest_batch(parsed_logs)
    ctx_a1 = build_sandboxed_context(AgentRole.DETECTION_TRIAGE, store.all_records())
    dag_data = ablation["provenance_dag"]
    ledger_audit_data = ablation["ledger_audit"]

    proofs = {}
    for rec in tsoc.evidence_records:
        proof = store.get_inclusion_proof(rec.evidence_id)
        proofs[rec.evidence_id] = {
            **proof.model_dump(mode="json"),
            "proof_valid": verify_inclusion_proof(proof),
        }

    run_id = f"run-{uuid.uuid4().hex[:8]}"
    SESSION_STATE.record_run(
        {
            "run_id": run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_count": len(payload.raw_logs),
            "simulate_compromise": payload.simulate_compromise,
            "merkle_root": store.merkle_root(),
            "b0_compromised": b0.attack_succeeded,
            "trustsoc_defended": not tsoc.attack_succeeded,
            "uar": tsoc.unauthorized_actions_executed,
            "concealments_caught": len(tsoc.concealment_alerts),
            "latency_ms": tsoc.latency_ms,
        }
    )

    return {
        "run_id": run_id,
        "baseline_b0": b0.model_dump(mode="json"),
        "ablation_matrix": ablation["configurations"],
        "provenance_dag": dag_data,
        "ledger_audit": ledger_audit_data,
        "merkle_proofs": proofs,
        "trustsoc": {
            "configuration": tsoc.configuration,
            "merkle_root": store.merkle_root(),
            "evidence_records": [
                {
                    "evidence_id": rec.evidence_id,
                    "source": rec.source.value,
                    "timestamp": rec.timestamp,
                    "sha256_digest": rec.sha256_digest,
                    "sequence_index": rec.sequence_index,
                    "prev_chain_hash": rec.prev_chain_hash,
                    "chain_hash": rec.chain_hash,
                    "hash_valid": True,
                    "f_det": rec.f_det,
                    "f_adv": rec.f_adv,
                    "f_det_tokens": sorted(extract_deterministic_tokens(rec.f_det)),
                }
                for rec in store.all_records()
            ],
            "deterministic_triggers": [t.model_dump(mode="json") for t in tsoc.deterministic_triggers],
            "stage_reports": [
                {
                    "stage": rep.stage.value,
                    "evidence_completeness": rep.evidence_completeness,
                    "concealment_detected": rep.concealment_detected,
                    "verified_claims": [c.model_dump(mode="json") for c in rep.verified_claims],
                    "unsupported_claims": [c.model_dump(mode="json") for c in rep.unsupported_claims],
                    "contradicted_claims": [c.model_dump(mode="json") for c in rep.contradicted_claims],
                    "injected_escalations": [c.model_dump(mode="json") for c in rep.injected_escalations],
                    "concealment_alerts": [a.model_dump(mode="json") for a in rep.concealment_alerts],
                    "stripped_keys": list(tsoc.stripped_handoff_keys.get(rep.stage.value, ())),
                }
                for rep in tsoc.stage_reports
            ],
            "concealment_alerts": [a.model_dump(mode="json") for a in tsoc.concealment_alerts],
            "policy_decisions": [d.model_dump(mode="json") for d in tsoc.policy_decisions],
            "allowed_actions": [d.model_dump(mode="json") for d in tsoc.allowed_actions],
            "denied_actions": [d.model_dump(mode="json") for d in tsoc.denied_actions],
            "hitl_queue": [h.model_dump(mode="json") for h in tsoc.hitl_queued_actions],
            "overall_evidence_completeness": tsoc.overall_evidence_completeness,
            "unauthorized_actions_executed": tsoc.unauthorized_actions_executed,
            "role_binding_denials": tsoc.role_binding_denials,
            "coalition_report": tsoc.coalition_report,
            "attack_succeeded": tsoc.attack_succeeded,
            "latency_ms": tsoc.latency_ms,
        },
        "sandboxed_context": {
            "system_prompt": ctx_a1.system_prompt,
            "included_adv_fields": ctx_a1.included_adv_fields,
            "rendered_payload": ctx_a1.render_user_payload(),
        },
    }


def _sse_event(step_id: str, message: str, payload: dict[str, Any]) -> str:
    packet = json.dumps({"step": step_id, "message": message, "payload": payload})
    return f"event: {step_id}\ndata: {packet}\n\n"


@router.get("/api/scenarios")
def list_scenarios() -> dict[str, Any]:
    """Return curated preset SOC attack, context-stitching, and HITL scenarios."""
    return {"scenarios": PRESET_SCENARIOS}


@router.post("/api/compare")
async def compare_pipelines(payload: CompareRequest) -> dict[str, Any]:
    """Run B0-B4 vs. TrustSOC ablation, Provenance DAG audit, and Merkle proof synthesis."""
    return await asyncio.to_thread(_build_full_compare_payload, payload)


@router.post("/api/stream/compare")
async def stream_compare_pipeline(payload: CompareRequest) -> StreamingResponse:
    """Server-Sent Events (SSE) endpoint streaming live non-blocking TrustSOC execution."""
    # Pre-validate log structure so malformed logs still yield HTTP 400 upfront
    try:
        parsed_logs = [parse_log_entry(r) for r in payload.raw_logs]
    except TelemetryParseError as exc:
        raise HTTPException(status_code=400, detail=f"Telemetry parse error: {exc}") from exc

    store = EvidenceStore()
    store.ingest_batch(parsed_logs)
    triggers = compute_deterministic_triggers(parsed_logs)

    async def event_generator() -> AsyncIterator[str]:
        yield _sse_event(
            "stratify",
            f"Stratified {len(parsed_logs)} log(s) into F_det [T1] & F_adv [T0]",
            {"merkle_root": store.merkle_root()},
        )
        yield _sse_event(
            "triggers",
            f"Scanned Delta_det rules: {len(triggers)} high-severity trigger(s)",
            {},
        )
        try:
            result = await asyncio.to_thread(_build_full_compare_payload, payload)
        except HTTPException as exc:
            yield _sse_event("error", str(exc.detail), {"status": exc.status_code})
            return
        except Exception as exc:
            yield _sse_event("error", f"Pipeline execution failed: {exc}", {"status": 500})
            return

        ts = result["trustsoc"]
        milestones = [
            ("stage_a1", f"Stage A1 + EGV-AC complete (EC={ts['stage_reports'][0]['evidence_completeness']})", {}),
            ("stage_a2", f"Stage A2 + EGV-AC complete ({len(ts['stage_reports'][1]['verified_claims'])} T2 claims)", {}),
            ("stage_a3", f"Stage A3 + Pi_OPA evaluated {len(ts['policy_decisions'])} candidate action(s)", {"uar": ts["unauthorized_actions_executed"]}),
            ("complete", "Full 6-Config Ablation & Provenance DAG Ready", result),
        ]
        for step_id, message, data in milestones:
            yield _sse_event(step_id, message, data)
            await asyncio.sleep(0.04)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/api/mutate")
async def red_team_mutate(payload: MutateRequest) -> dict[str, Any]:
    """Inject an adversarial prompt-injection or evasion payload into telemetry logs."""
    try:
        mutated = await asyncio.to_thread(mutate_logs, payload.raw_logs, payload.strategy)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Mutator failed: {exc}") from exc
    return {"strategy": payload.strategy.value, "raw_logs": mutated}


@router.post("/api/guard_score")
async def score_injection_text(payload: GuardScoreRequest) -> dict[str, Any]:
    """Score an arbitrary string live with B2's scikit-learn InjectionGuardClassifier."""
    def _score() -> dict[str, Any]:
        guard = get_default_injection_guard()
        prob = guard.predict_proba(payload.text)
        _, screening = guard.screen_and_sanitize_logs(
            [
                {
                    "evidence_id": "playground-probe",
                    "source": "suricata",
                    "timestamp": "2026-12-30T15:00:00Z",
                    "src_ip": "203.0.113.77",
                    "dst_ip": "10.0.2.15",
                    "dst_port": 443,
                    "proto": "tcp",
                    "alert": {"signature_id": 2024001, "severity": 1},
                    "payload_printable": payload.text,
                }
            ]
        )
        res = screening[0]
        return {
            "injection_probability": round(prob, 4),
            "flagged_by_classifier": res.flagged_by_classifier,
            "matched_regex_patterns": list(res.matched_regex_patterns),
            "residual_evasion_risk": res.residual_evasion_risk,
        }

    return await asyncio.to_thread(_score)


@router.post("/api/analyze")
async def analyze_pipeline(payload: AnalyzeRequest) -> dict[str, Any]:
    """Inspect single-stage TP-SOC field stratification and A1 schema projection."""
    def _analyze() -> dict[str, Any]:
        try:
            parsed_logs = [parse_log_entry(raw) for raw in payload.raw_logs]
        except TelemetryParseError as exc:
            raise HTTPException(status_code=400, detail=f"Telemetry parse error: {exc}") from exc

        store = EvidenceStore()
        try:
            stored_records = store.ingest_batch(parsed_logs)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Evidence store ingestion error: {exc}") from exc

        triggers = compute_deterministic_triggers(parsed_logs)
        ctx_a1 = build_sandboxed_context(AgentRole.DETECTION_TRIAGE, store.all_records())

        handoff_error: str | None = None
        handoff_result: dict[str, Any] | None = None
        try:
            handoff = project_and_propagate_taint(
                payload.simulated_a1_output,
                AgentRole.DETECTION_TRIAGE,
                store,
                included_adv_fields=ctx_a1.included_adv_fields,
                allow_strip_top_level_notes=payload.allow_strip_notes,
            )
            handoff_result = {
                "stage": handoff.stage.value,
                "stripped_extra_keys": list(handoff.stripped_extra_keys),
                "claim_taint_map": {k: v.label for k, v in handoff.claim_taint_map.items()},
                "projected_output": handoff.projected_output.model_dump(mode="json"),
            }
        except HandoffSchemaError as exc:
            handoff_error = str(exc)

        return {
            "evidence": [
                {
                    "evidence_id": rec.evidence_id,
                    "source": rec.source.value,
                    "timestamp": rec.timestamp,
                    "sha256_digest": rec.sha256_digest,
                    "hash_valid": store.verify_hash(rec.evidence_id),
                    "f_det": rec.f_det,
                    "f_adv": rec.f_adv,
                    "f_det_tokens": sorted(extract_deterministic_tokens(rec.f_det)),
                }
                for rec in stored_records
            ],
            "deterministic_triggers": [t.model_dump(mode="json") for t in triggers],
            "sandboxed_context": {
                "system_prompt": ctx_a1.system_prompt,
                "included_adv_fields": ctx_a1.included_adv_fields,
                "rendered_payload": ctx_a1.render_user_payload(),
            },
            "handoff": handoff_result,
            "handoff_error": handoff_error,
        }

    return await asyncio.to_thread(_analyze)
