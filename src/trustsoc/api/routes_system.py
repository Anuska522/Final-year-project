"""System architecture catalog, health telemetry, run history, and benchmark routes."""

from __future__ import annotations

import asyncio
import platform
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter

from trustsoc.api.models import BenchmarkRequest
from trustsoc.api.state import SESSION_STATE
from trustsoc.benchmark import generate_benchmark_corpus
from trustsoc.evaluation import run_benchmark_evaluation

router = APIRouter(tags=["System Telemetry, History & Benchmarks"])

_ROOT_DIR = Path(__file__).resolve().parents[3]


@router.get("/api/health")
def system_health() -> dict[str, Any]:
    """Live backend diagnostics, warmed ML guard state, and uptime."""
    history = SESSION_STATE.get_history()
    return {
        "status": "healthy",
        "service": "TrustSOC FastAPI Core",
        "version": "0.4.0",
        "python_version": platform.python_version(),
        "uptime_seconds": round(time.time() - SESSION_STATE.started_at, 2),
        "opa_cli_available": SESSION_STATE.policy_engine.opa_available,
        "engine_mode": "opa_cli" if SESSION_STATE.policy_engine.opa_available else "deterministic_rego_mirror",
        "ml_guard_ready": SESSION_STATE.guard_warmed_up,
        "hitl_pending_count": SESSION_STATE.pending_hitl_count(),
        "recorded_runs": len(history),
    }


@router.get("/api/history")
def get_run_history() -> dict[str, Any]:
    """Return recent pipeline comparison runs recorded in this server session."""
    return {"runs": SESSION_STATE.get_history()}


@router.get("/api/system/architecture")
def get_architecture_catalog() -> dict[str, Any]:
    """Return formal backend modules, lattice specification, and generated research artifacts."""
    artifacts_dir = _ROOT_DIR / "artifacts"
    artifact_files = []
    if artifacts_dir.exists():
        for p in sorted(artifacts_dir.iterdir()):
            if p.is_file():
                artifact_files.append({"name": p.name, "bytes": p.stat().st_size})

    latex_preview = ""
    tex_file = artifacts_dir / "eval_table.tex"
    if tex_file.exists():
        latex_preview = tex_file.read_text(encoding="utf-8")

    return {
        "architecture_layers": [
            {
                "layer": "Layer 1: Telemetry Stratification",
                "module": "trustsoc.telemetry",
                "guarantees": "Separates typed observables F_det [T1] from untrusted strings F_adv [T0]; computes Delta_det.",
            },
            {
                "layer": "Layer 2: Cryptographic Ledger",
                "module": "trustsoc.evidence_store",
                "guarantees": "Append-only SHA-256 records + prev-hash chain + RFC-6962-style O(log n) Merkle inclusion proofs.",
            },
            {
                "layer": "Layer 3: Cross-Agent Taint Protocol (TP-SOC)",
                "module": "trustsoc.handoff & trustsoc.schemas",
                "guarantees": "Isolated M_1/M_2/M_3 memories, fence breakout neutralization, closed S_k schemas, prose stripping P_k.",
            },
            {
                "layer": "Layer 4: Deterministic Verifier (EGV-AC)",
                "module": "trustsoc.verifier",
                "guarantees": "Promotes only F_det-grounded hash-verified claims to T2; surfaces omitted Delta_det triggers.",
            },
            {
                "layer": "Layer 5: Capability & HITL Gate (Pi_OPA)",
                "module": "trustsoc.policy_engine + policies/trustsoc.rego",
                "guarantees": "Enforces role caps, T2 threshold, EC==1.0, target grounding, and mandatory HITL on HIGH_IMPACT.",
            },
            {
                "layer": "Layer 6: Provenance DAG & Model Checker",
                "module": "trustsoc.provenance_graph & trustsoc.formal_verifier",
                "guarantees": "NetworkX T0-to-Action non-interference cut verification + 2,402-state exhaustive prover.",
            },
        ],
        "artifacts": artifact_files,
        "latex_table_preview": latex_preview,
    }


@router.post("/api/benchmark")
async def run_live_benchmark(payload: BenchmarkRequest) -> dict[str, Any]:
    """Execute multi-stratum evaluation across B0-B4 and TrustSOC with statistical tests."""
    def _run() -> dict[str, Any]:
        corpus = generate_benchmark_corpus(per_stratum=payload.per_stratum, seed=payload.seed)
        report = run_benchmark_evaluation(corpus, repeats=payload.repeats, base_seed=payload.seed)
        compact = report.model_copy(update={"scenario_rows": ()})
        return compact.model_dump(mode="json")

    return await asyncio.to_thread(_run)
