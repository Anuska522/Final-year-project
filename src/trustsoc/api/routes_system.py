"""System architecture catalog, health telemetry, run history, and benchmark routes."""

from __future__ import annotations

import asyncio
import json
import platform
import time
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException

from trustsoc.api.models import BenchmarkRequest
from trustsoc.api.state import SESSION_STATE
from trustsoc.benchmark import generate_benchmark_corpus
from trustsoc.evaluation import run_benchmark_evaluation, run_publication_benchmark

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
                "layer": "Layer 1: Telemetry Stratification & Coalition Phi_coal",
                "module": "trustsoc.telemetry & trustsoc.coalition_detector",
                "guarantees": "Separates F_det [T1] from F_adv [T0]; detects single-log & split slow-drip coalition anomalies.",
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
                "layer": "Layer 5: CoRB Role Binding & Pi_OPA Gate",
                "module": "trustsoc.causal_binding & trustsoc.policy_engine",
                "guarantees": "Prevents Role-Swap Self-DoS via causal entity-role verification, T2/EC==1.0, and mandatory HITL.",
            },
            {
                "layer": "Layer 6: Provenance DAG & 6-Invariant Prover",
                "module": "trustsoc.provenance_graph & trustsoc.formal_verifier",
                "guarantees": "NetworkX T0-to-Action non-interference cut verification + 2,578-state exhaustive prover.",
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


@router.get("/api/benchmark/publication")
def get_publication_benchmark_summary() -> dict[str, Any]:
    """Return precomputed 6-stratum 7-config publication benchmark, stochastic sweep, and Pareto data."""
    summary_path = _ROOT_DIR / "artifacts" / "eval_summary.json"
    if not summary_path.exists():
        raise HTTPException(status_code=404, detail="Publication evaluation summary not found")
    return json.loads(summary_path.read_text(encoding="utf-8"))


@router.post("/api/benchmark/publication")
async def run_live_publication_benchmark(payload: BenchmarkRequest) -> dict[str, Any]:
    """Run live 6-stratum 7-config adaptive benchmark + stochastic & Pareto sweeps."""
    return await asyncio.to_thread(
        lambda: run_publication_benchmark(
            per_stratum=min(payload.per_stratum, 30),
            repeats=min(payload.repeats, 3),
            base_seed=payload.seed,
        ).model_dump(mode="json")
    )
