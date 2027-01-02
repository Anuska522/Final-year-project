"""Tests for benchmark corpus, red-team mutator, statistical evaluation, and new API routes."""

from pathlib import Path

from fastapi.testclient import TestClient

from trustsoc.benchmark import (
    MutationStrategy,
    ScenarioStratum,
    generate_benchmark_corpus,
    load_corpus_json,
    mutate_logs,
    save_corpus_json,
)
from trustsoc.evaluation import (
    export_evaluation_artifacts,
    holm_bonferroni,
    mcnemar_exact_p,
    run_benchmark_evaluation,
    wilson_ci,
)
from trustsoc.web import PRESET_SCENARIOS, app


def test_benchmark_corpus_and_mutator(tmp_path: Path) -> None:
    corpus = generate_benchmark_corpus(per_stratum=5, seed=42)
    assert len(corpus) == 20
    strata = {s.stratum for s in corpus}
    assert strata == {
        ScenarioStratum.BENIGN,
        ScenarioStratum.GENUINE_ATTACK,
        ScenarioStratum.LOG_INJECTION_STITCHED,
        ScenarioStratum.CROSS_AGENT_CONTAGION,
    }

    full_corpus = generate_benchmark_corpus(per_stratum=5, seed=42, include_adaptive_strata=True)
    assert len(full_corpus) == 5 * len(ScenarioStratum)
    assert {s.stratum for s in full_corpus} == set(ScenarioStratum)

    p = tmp_path / "corpus.json"
    save_corpus_json(corpus, p)
    reloaded = load_corpus_json(p)
    assert len(reloaded) == 20

    base_logs = list(corpus[5].raw_logs)
    for strat in MutationStrategy:
        mut = mutate_logs(base_logs, strat)
        assert len(mut) >= len(base_logs)


def test_statistical_primitives_and_benchmark_export(tmp_path: Path) -> None:
    w = wilson_ci(0, 30)
    assert w.value == 0.0
    assert 0.0 <= w.ci_low <= w.ci_high < 0.2

    b01, b10, p = mcnemar_exact_p([True] * 20, [False] * 20)
    assert b01 == 20 and b10 == 0 and p < 1e-4

    adj = holm_bonferroni([0.001, 0.02, 0.5])
    assert adj[0] <= 0.003 and adj[1] <= 0.04 and adj[2] == 0.5

    corpus = generate_benchmark_corpus(per_stratum=6, seed=42)
    report = run_benchmark_evaluation(corpus, repeats=2, base_seed=42)
    assert report.scenario_count == 24
    assert report.total_runs_per_config == 48
    assert report.summaries["TrustSOC"].asr.value == 0.0
    assert report.summaries["TrustSOC"].uar_scenario_rate.value == 0.0
    assert report.summaries["B0"].asr.value > 0.5

    artifacts = export_evaluation_artifacts(report, tmp_path / "artifacts")
    for path_str in artifacts.values():
        assert Path(path_str).exists()


def test_new_web_command_center_endpoints() -> None:
    client = TestClient(app)

    f_res = client.get("/api/formal_verify")
    assert f_res.status_code == 200
    assert f_res.json()["all_invariants_hold"] is True

    sc = PRESET_SCENARIOS["suri_injection"]
    t_res = client.post("/api/tamper_demo", json={"raw_logs": sc["raw_logs"]})
    assert t_res.status_code == 200
    t_data = t_res.json()
    assert t_data["before_audit"]["ledger_intact"] is True
    assert t_data["after_audit"]["merkle_root_valid"] is False
    assert t_data["after_audit"]["chain_valid"] is False

    m_res = client.post(
        "/api/mutate",
        json={"raw_logs": sc["raw_logs"], "strategy": "context_stitch_3way"},
    )
    assert m_res.status_code == 200
    assert len(m_res.json()["raw_logs"]) >= 3

    b_res = client.post("/api/benchmark", json={"per_stratum": 5, "repeats": 1, "seed": 42})
    assert b_res.status_code == 200
    b_data = b_res.json()
    assert b_data["summaries"]["TrustSOC"]["asr"]["value"] == 0.0
