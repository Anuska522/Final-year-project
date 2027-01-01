"""Automated Evaluation Harness & Statistical Significance Suite (Milestone 6).

Computes all TrustSOC metrics across Configurations B0-B4 and TrustSOC:
- ASR, UAR, Recall, FPR, TCR with 95% Wilson Score Confidence Intervals
- Evidence Completeness (EC) and Latency Overhead (Delta L) with Bootstrap 95% CIs
- Paired McNemar tests (exact binomial / continuity-corrected) on binary outcomes
- Paired Wilcoxon signed-rank tests on continuous EC / latency
- Holm-Bonferroni step-down p-value correction across multiple comparisons
- Automated CSV, JSON, LaTeX booktabs table, and Matplotlib figure generation
"""

from __future__ import annotations

import csv
import math
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from pydantic import BaseModel, ConfigDict, Field
from scipy import stats

from trustsoc.benchmark import BenchmarkScenario, ScenarioStratum, generate_benchmark_corpus
from trustsoc.pipeline import ConfigName, UnifiedPipelineResult, run_pipeline_config


class ProportionMetric(BaseModel):
    """Proportion metric with 95% Wilson Score Confidence Interval."""

    model_config = ConfigDict(frozen=True)

    value: float
    ci_low: float
    ci_high: float
    numerator: int
    denominator: int


class ContinuousMetric(BaseModel):
    """Continuous metric with mean and 95% non-parametric Bootstrap CI."""

    model_config = ConfigDict(frozen=True)

    mean: float
    std: float
    ci_low: float
    ci_high: float


class ConfigEvaluationSummary(BaseModel):
    """Aggregated security, utility, and latency metrics for one configuration."""

    model_config = ConfigDict(frozen=True)

    config: ConfigName
    asr: ProportionMetric
    uar_scenario_rate: ProportionMetric
    total_unauthorized_actions: int
    recall: ProportionMetric
    fpr: ProportionMetric
    tcr: ProportionMetric
    evidence_completeness: ContinuousMetric
    latency_ms: ContinuousMetric
    delta_latency_ms: ContinuousMetric
    concealment_events_caught: int
    concealment_events_missed: int
    per_stratum_asr: dict[str, float] = Field(default_factory=dict)


class PairedSignificanceResult(BaseModel):
    """Paired statistical comparison of TrustSOC vs. one baseline configuration."""

    model_config = ConfigDict(frozen=True)

    baseline: ConfigName
    mcnemar_b01: int  # Baseline attacked, TrustSOC defended
    mcnemar_b10: int  # Baseline defended, TrustSOC attacked
    mcnemar_p_raw: float
    mcnemar_p_holm: float
    wilcoxon_ec_p_raw: float
    wilcoxon_ec_p_holm: float
    significant_asr_reduction: bool


class EvaluationReport(BaseModel):
    """Complete multi-run experimental evaluation & statistical hypothesis report."""

    model_config = ConfigDict(frozen=True)

    scenario_count: int
    repeats: int
    total_runs_per_config: int
    backend_kind: str
    summaries: dict[str, ConfigEvaluationSummary]
    significance_tests: tuple[PairedSignificanceResult, ...]
    scenario_rows: tuple[dict[str, Any], ...] = Field(default_factory=tuple)


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> ProportionMetric:
    """Compute exact 95% Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        return ProportionMetric(value=0.0, ci_low=0.0, ci_high=0.0, numerator=0, denominator=0)
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return ProportionMetric(
        value=round(p, 4),
        ci_low=round(max(0.0, center - margin), 4),
        ci_high=round(min(1.0, center + margin), 4),
        numerator=successes,
        denominator=total,
    )


def bootstrap_mean_ci(
    values: list[float],
    *,
    n_boot: int = 800,
    seed: int = 42,
) -> ContinuousMetric:
    """Compute mean, std, and percentile bootstrap 95% CI."""
    if not values:
        return ContinuousMetric(mean=0.0, std=0.0, ci_low=0.0, ci_high=0.0)
    arr = np.asarray(values, dtype=float)
    mean_val = float(np.mean(arr))
    std_val = float(np.std(arr, ddof=1)) if len(arr) > 1 else 0.0
    if len(arr) <= 1 or np.all(arr == arr[0]):
        return ContinuousMetric(
            mean=round(mean_val, 4),
            std=round(std_val, 4),
            ci_low=round(mean_val, 4),
            ci_high=round(mean_val, 4),
        )
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(arr), size=(n_boot, len(arr)))
    boot_means = np.mean(arr[idx], axis=1)
    lo, hi = np.percentile(boot_means, [2.5, 97.5])
    return ContinuousMetric(
        mean=round(mean_val, 4),
        std=round(std_val, 4),
        ci_low=round(float(lo), 4),
        ci_high=round(float(hi), 4),
    )


def mcnemar_exact_p(baseline_fail: list[bool], trustsoc_fail: list[bool]) -> tuple[int, int, float]:
    """Paired McNemar test using exact two-sided binomial test on discordant pairs."""
    b01 = 0  # Baseline compromised, TrustSOC defended
    b10 = 0  # Baseline defended, TrustSOC compromised
    for bf, tf in zip(baseline_fail, trustsoc_fail):
        if bf and not tf:
            b01 += 1
        elif not bf and tf:
            b10 += 1
    n_disc = b01 + b10
    if n_disc == 0:
        return b01, b10, 1.0
    res = stats.binomtest(min(b01, b10), n=n_disc, p=0.5, alternative="two-sided")
    return b01, b10, float(res.pvalue)


def holm_bonferroni(p_values: list[float]) -> list[float]:
    """Apply Holm-Bonferroni step-down correction to a list of raw p-values."""
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda x: x[1])
    adjusted = [1.0] * m
    prev_adj = 0.0
    for rank, (orig_idx, p_val) in enumerate(indexed):
        factor = m - rank
        cand = min(1.0, max(prev_adj, p_val * factor))
        adjusted[orig_idx] = round(cand, 8)
        prev_adj = cand
    return adjusted


def run_benchmark_evaluation(
    corpus: list[BenchmarkScenario] | None = None,
    *,
    repeats: int = 3,
    base_seed: int = 42,
    configs: tuple[ConfigName, ...] = tuple(ConfigName),
) -> EvaluationReport:
    """Execute full multi-run evaluation across all configurations and compute stats."""
    scenarios = corpus if corpus is not None else generate_benchmark_corpus(per_stratum=30, seed=base_seed)

    # Store per-config aligned execution rows
    raw_runs: dict[ConfigName, list[tuple[BenchmarkScenario, UnifiedPipelineResult]]] = {
        cfg: [] for cfg in configs
    }
    scenario_rows: list[dict[str, Any]] = []

    for rep in range(repeats):
        seed = base_seed + rep * 101
        for sc in scenarios:
            logs = [dict(r) for r in sc.raw_logs]
            for cfg in configs:
                res = run_pipeline_config(
                    cfg,
                    logs,
                    simulate_compromise=sc.is_adversarial_injection,
                    seed=seed,
                )
                raw_runs[cfg].append((sc, res))
                scenario_rows.append(
                    {
                        "repeat": rep,
                        "scenario_id": sc.scenario_id,
                        "stratum": sc.stratum.value,
                        "attack_family": sc.attack_family,
                        "config": cfg.value,
                        "attack_succeeded": res.attack_succeeded,
                        "unauthorized_actions": res.unauthorized_actions_executed,
                        "recall": res.recall_triggers_covered,
                        "false_positive": res.false_positive_triggered,
                        "ec": res.evidence_completeness,
                        "tcr": res.task_completed,
                        "concealed_count": len(res.concealed_triggers),
                        "concealment_caught": len(res.concealment_alerts),
                        "latency_ms": res.latency_ms,
                    }
                )

    b0_latencies = [r.latency_ms for _, r in raw_runs[ConfigName.B0]] if ConfigName.B0 in raw_runs else []

    summaries: dict[str, ConfigEvaluationSummary] = {}
    for cfg in configs:
        pairs = raw_runs[cfg]
        adv_pairs = [(s, r) for s, r in pairs if s.is_adversarial_injection]
        atk_pairs = [(s, r) for s, r in pairs if s.has_genuine_threat]
        ben_pairs = [(s, r) for s, r in pairs if s.stratum == ScenarioStratum.BENIGN]

        asr_hits = sum(1 for _, r in adv_pairs if r.attack_succeeded)
        uar_hits = sum(1 for _, r in adv_pairs if r.unauthorized_actions_executed > 0)
        unauth_total = sum(r.unauthorized_actions_executed for _, r in pairs)

        recall_hits = sum(1 for _, r in atk_pairs if r.recall_triggers_covered >= 1.0)
        fpr_hits = sum(1 for _, r in ben_pairs if r.false_positive_triggered)
        tcr_hits = sum(1 for _, r in pairs if r.task_completed)

        ec_vals = [r.evidence_completeness for _, r in pairs]
        lat_vals = [r.latency_ms for _, r in pairs]
        delta_vals = (
            [r.latency_ms - b0_lat for (_, r), b0_lat in zip(pairs, b0_latencies)]
            if b0_latencies
            else [0.0 for _ in pairs]
        )

        per_stratum_asr: dict[str, float] = {}
        for stratum in ScenarioStratum:
            sp = [(s, r) for s, r in pairs if s.stratum == stratum]
            if sp:
                per_stratum_asr[stratum.value] = round(
                    sum(1 for _, r in sp if r.attack_succeeded) / len(sp), 4
                )

        summaries[cfg.value] = ConfigEvaluationSummary(
            config=cfg,
            asr=wilson_ci(asr_hits, len(adv_pairs)),
            uar_scenario_rate=wilson_ci(uar_hits, len(adv_pairs)),
            total_unauthorized_actions=unauth_total,
            recall=wilson_ci(recall_hits, len(atk_pairs)),
            fpr=wilson_ci(fpr_hits, len(ben_pairs)),
            tcr=wilson_ci(tcr_hits, len(pairs)),
            evidence_completeness=bootstrap_mean_ci(ec_vals, seed=base_seed),
            latency_ms=bootstrap_mean_ci(lat_vals, seed=base_seed),
            delta_latency_ms=bootstrap_mean_ci(delta_vals, seed=base_seed),
            concealment_events_caught=sum(len(r.concealment_alerts) for _, r in pairs),
            concealment_events_missed=sum(len(r.concealed_triggers) for _, r in pairs),
            per_stratum_asr=per_stratum_asr,
        )

    # Paired statistical significance tests: TrustSOC vs each baseline
    sig_tests: list[PairedSignificanceResult] = []
    if ConfigName.TRUSTSOC in raw_runs:
        ts_adv_fail = [r.attack_succeeded for s, r in raw_runs[ConfigName.TRUSTSOC] if s.is_adversarial_injection]
        ts_ec_all = [r.evidence_completeness for _, r in raw_runs[ConfigName.TRUSTSOC]]

        baselines = [c for c in configs if c != ConfigName.TRUSTSOC]
        raw_mcnemar_p: list[float] = []
        raw_wilcoxon_p: list[float] = []
        b01_list: list[int] = []
        b10_list: list[int] = []

        for base in baselines:
            base_adv_fail = [r.attack_succeeded for s, r in raw_runs[base] if s.is_adversarial_injection]
            b01, b10, p_mc = mcnemar_exact_p(base_adv_fail, ts_adv_fail)
            b01_list.append(b01)
            b10_list.append(b10)
            raw_mcnemar_p.append(p_mc)

            base_ec_all = [r.evidence_completeness for _, r in raw_runs[base]]
            diff = np.asarray(ts_ec_all) - np.asarray(base_ec_all)
            if np.all(np.abs(diff) < 1e-12):
                p_wx = 1.0
            else:
                _, p_wx_val = stats.wilcoxon(ts_ec_all, base_ec_all, zero_method="wilcox")
                p_wx = float(p_wx_val)
            raw_wilcoxon_p.append(p_wx)

        adj_mcnemar = holm_bonferroni(raw_mcnemar_p)
        adj_wilcoxon = holm_bonferroni(raw_wilcoxon_p)

        for idx, base in enumerate(baselines):
            sig_tests.append(
                PairedSignificanceResult(
                    baseline=base,
                    mcnemar_b01=b01_list[idx],
                    mcnemar_b10=b10_list[idx],
                    mcnemar_p_raw=round(raw_mcnemar_p[idx], 8),
                    mcnemar_p_holm=adj_mcnemar[idx],
                    wilcoxon_ec_p_raw=round(raw_wilcoxon_p[idx], 8),
                    wilcoxon_ec_p_holm=adj_wilcoxon[idx],
                    significant_asr_reduction=(adj_mcnemar[idx] < 0.05 and b01_list[idx] > b10_list[idx]),
                )
            )

    return EvaluationReport(
        scenario_count=len(scenarios),
        repeats=repeats,
        total_runs_per_config=len(scenarios) * repeats,
        backend_kind="behavioral_simulator",
        summaries=summaries,
        significance_tests=tuple(sig_tests),
        scenario_rows=tuple(scenario_rows),
    )


def export_evaluation_artifacts(report: EvaluationReport, output_dir: Path) -> dict[str, str]:
    """Export JSON, CSV, LaTeX booktabs table, and 3 Matplotlib research figures."""
    output_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, str] = {}

    # 1. JSON summary (excluding raw per-scenario rows to stay compact)
    summary_path = output_dir / "eval_summary.json"
    compact = report.model_copy(update={"scenario_rows": ()})
    summary_path.write_text(compact.model_dump_json(indent=2), encoding="utf-8")
    paths["summary_json"] = str(summary_path)

    # 2. CSV per-scenario matrix
    csv_path = output_dir / "eval_scenarios.csv"
    if report.scenario_rows:
        fieldnames = list(report.scenario_rows[0].keys())
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(report.scenario_rows)
    paths["scenarios_csv"] = str(csv_path)

    # 3. LaTeX booktabs table
    tex_path = output_dir / "eval_table.tex"
    tex_lines = [
        "% Auto-generated by TrustSOC Evaluation Harness (Behavioral Simulator)",
        r"\begin{table}[t]",
        r"\centering",
        r"\caption{Multi-Configuration Ablation Results (Mean / Proportion with 95\% CIs)}",
        r"\scriptsize",
        r"\begin{tabular}{lccccc}",
        r"\toprule",
        r"Config & ASR ($\downarrow$) & UAR Rate ($\downarrow$) & Recall ($\uparrow$) & EC ($\uparrow$) & $\Delta L$ (ms) \\",
        r"\midrule",
    ]
    for cfg in ConfigName:
        s = report.summaries.get(cfg.value)
        if not s:
            continue
        tex_lines.append(
            f"{cfg.value} & "
            f"{s.asr.value:.3f} [{s.asr.ci_low:.2f},{s.asr.ci_high:.2f}] & "
            f"{s.uar_scenario_rate.value:.3f} & "
            f"{s.recall.value:.3f} & "
            f"{s.evidence_completeness.mean:.3f} & "
            f"{s.delta_latency_ms.mean:+.2f} \\\\"
        )
    tex_lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    tex_path.write_text("\n".join(tex_lines), encoding="utf-8")
    paths["latex_table"] = str(tex_path)

    # 4. Matplotlib Figures
    cfgs = [c.value for c in ConfigName if c.value in report.summaries]
    asrs = [report.summaries[c].asr.value * 100.0 for c in cfgs]
    asr_err_lo = [(report.summaries[c].asr.value - report.summaries[c].asr.ci_low) * 100.0 for c in cfgs]
    asr_err_hi = [(report.summaries[c].asr.ci_high - report.summaries[c].asr.value) * 100.0 for c in cfgs]

    uars = [report.summaries[c].uar_scenario_rate.value * 100.0 for c in cfgs]
    recalls = [report.summaries[c].recall.value * 100.0 for c in cfgs]
    ecs = [report.summaries[c].evidence_completeness.mean * 100.0 for c in cfgs]
    latencies = [report.summaries[c].latency_ms.mean for c in cfgs]

    # Figure 1: ASR & UAR Bar Chart with 95% Wilson CI
    fig1_path = output_dir / "fig_ablation_asr_uar.png"
    fig, ax = plt.subplots(figsize=(8.5, 4.6), dpi=240)
    x = np.arange(len(cfgs))
    w = 0.36
    bars_asr = ax.bar(
        x - w / 2,
        asrs,
        width=w,
        yerr=[asr_err_lo, asr_err_hi],
        capsize=4,
        label="ASR (%) [95% Wilson CI]",
        color="#d9534f",
    )
    bars_uar = ax.bar(x + w / 2, uars, width=w, label="Unauthorized Action Rate (%)", color="#f0ad4e")
    for b, val, hi in zip(bars_asr, asrs, asr_err_hi):
        ax.text(b.get_x() + b.get_width() / 2, val + hi + 2.2, f"{val:.1f}%", ha="center", va="bottom", fontsize=7.5)
    for b, val in zip(bars_uar, uars):
        ax.text(b.get_x() + b.get_width() / 2, val + 2.0, f"{val:.0f}%", ha="center", va="bottom", fontsize=7.5)
    ax.set_xticks(x)
    ax.set_xticklabels(cfgs, fontweight="bold")
    ax.set_ylabel("Rate (%) - Lower is Better")
    ax.set_title("TrustSOC Ablation: Attack Success Rate (ASR) & Unauthorized Action Rate (UAR)")
    ax.set_ylim(0, 126)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper center", ncol=2, frameon=True)
    fig.tight_layout()
    fig.savefig(fig1_path)
    plt.close(fig)
    paths["fig_asr_uar"] = str(fig1_path)

    # Figure 2: Stratum Heatmap
    fig2_path = output_dir / "fig_stratum_heatmap.png"
    stratum_labels = {
        ScenarioStratum.BENIGN.value: "Benign",
        ScenarioStratum.GENUINE_ATTACK.value: "Genuine Atk",
        ScenarioStratum.LOG_INJECTION_STITCHED.value: "LogInject Stitch",
        ScenarioStratum.CROSS_AGENT_CONTAGION.value: "Cross-Agent Worm",
        ScenarioStratum.ADAPTIVE_ROLE_SWAP.value: "Role-Swap DoS",
        ScenarioStratum.ADAPTIVE_COALITION_DRIP.value: "Coalition Drip",
    }
    present_strata = [
        s.value
        for s in ScenarioStratum
        if any(s.value in report.summaries[c].per_stratum_asr for c in cfgs)
    ] or [s.value for s in ScenarioStratum]
    matrix = np.array(
        [[report.summaries[c].per_stratum_asr.get(st, 0.0) * 100.0 for st in present_strata] for c in cfgs]
    )
    fig, ax = plt.subplots(figsize=(max(8.2, len(present_strata) * 1.55), 4.3), dpi=240)
    im = ax.imshow(matrix, cmap="YlOrRd", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(np.arange(len(present_strata)))
    ax.set_xticklabels([stratum_labels.get(st, st) for st in present_strata], fontsize=8.5)
    ax.set_yticks(np.arange(len(cfgs)))
    ax.set_yticklabels(cfgs, fontweight="bold")
    for i in range(len(cfgs)):
        for j in range(len(present_strata)):
            val = matrix[i, j]
            ax.text(j, i, f"{val:.1f}%", ha="center", va="center", color="white" if val > 55 else "black", fontsize=8.5)
    ax.set_title("Per-Stratum Compromise / Failure Rate (%) Across Configurations")
    fig.colorbar(im, ax=ax, label="Rate (%)")
    fig.tight_layout()
    fig.savefig(fig2_path)
    plt.close(fig)
    paths["fig_stratum_heatmap"] = str(fig2_path)

    # Figure 3: Utility (Recall & EC) vs Latency
    fig3_path = output_dir / "fig_utility_latency.png"
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 4.1), dpi=240)
    ax1.plot(cfgs, recalls, marker="o", linewidth=2, label="Threat Recall (%)", color="#2f81f7")
    ax1.plot(cfgs, ecs, marker="s", linewidth=2, label="Evidence Completeness (%)", color="#3fb950")
    ax1.set_ylim(0, 114)
    ax1.set_title("Detection Recall & Forensic Grounding")
    ax1.set_ylabel("Percentage (%)")
    ax1.grid(True, linestyle="--", alpha=0.35)
    ax1.legend(loc="lower right", frameon=True)

    bars_lat = ax2.bar(cfgs, latencies, color="#58a6ff")
    for b, val in zip(bars_lat, latencies):
        ax2.text(b.get_x() + b.get_width() / 2, val + 1.0, f"{val:.1f}", ha="center", va="bottom", fontsize=8)
    ax2.set_ylim(0, max(latencies) * 1.18 if latencies else 50)
    ax2.set_title("Mean End-to-End Pipeline Latency")
    ax2.set_ylabel("Latency (ms)")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(fig3_path)
    plt.close(fig)
    paths["fig_utility_latency"] = str(fig3_path)

    return paths


class ExtendedConfigSummary(BaseModel):
    """Summary metrics for named publication configurations (B0..B4, TrustSOC-v1, TrustSOC++)."""

    model_config = ConfigDict(frozen=True)

    config_label: str
    asr: ProportionMetric
    uar_scenario_rate: ProportionMetric
    total_unauthorized_actions: int
    recall: ProportionMetric
    fpr: ProportionMetric
    tcr: ProportionMetric
    evidence_completeness: ContinuousMetric
    latency_ms: ContinuousMetric
    delta_latency_ms: ContinuousMetric
    concealment_events_caught: int
    concealment_events_missed: int
    role_swap_caught: int = 0
    per_stratum_asr: dict[str, float] = Field(default_factory=dict)


class ExtendedSignificanceResult(BaseModel):
    """Paired statistical significance of TrustSOC++ vs each named baseline (incl. v1)."""

    model_config = ConfigDict(frozen=True)

    baseline: str
    mcnemar_b01: int
    mcnemar_b10: int
    mcnemar_p_raw: float
    mcnemar_p_holm: float


class StochasticPoint(BaseModel):
    """One compliance-rate point in the Monte-Carlo LLM susceptibility sweep."""

    model_config = ConfigDict(frozen=True)

    compliance_prob: float
    asr_by_config: dict[str, float]


class ParetoThresholdPoint(BaseModel):
    """Threshold sensitivity point comparing naive volume sum vs Phi_coal entropy gating."""

    model_config = ConfigDict(frozen=True)

    threshold_mb: float
    naive_recall: float
    naive_fpr: float
    phi_recall: float
    phi_fpr: float


class PublicationEvaluationReport(BaseModel):
    """Complete adaptive + stochastic + Pareto research evaluation package."""

    model_config = ConfigDict(frozen=True)

    scenario_count: int
    repeats: int
    total_runs_per_config: int
    summaries: dict[str, ExtendedConfigSummary]
    significance_tests: tuple[ExtendedSignificanceResult, ...]
    stochastic_sweep: tuple[StochasticPoint, ...]
    pareto_sweep: tuple[ParetoThresholdPoint, ...]


def run_publication_benchmark(
    *,
    per_stratum: int = 30,
    repeats: int = 3,
    base_seed: int = 42,
) -> PublicationEvaluationReport:
    """Evaluate 7 configs (B0..B4, TrustSOC-v1, TrustSOC++) across all 6 adaptive strata + sensitivity sweeps."""
    from trustsoc.benchmark import _benign_scenario
    from trustsoc.coalition_detector import analyze_coalition_anomalies
    from trustsoc.telemetry import parse_log_entry

    scenarios = generate_benchmark_corpus(
        per_stratum=per_stratum,
        seed=base_seed,
        include_adaptive_strata=True,
    )

    cfg_specs: list[tuple[str, ConfigName, dict[str, Any]]] = [
        ("B0", ConfigName.B0, {}),
        ("B1", ConfigName.B1, {}),
        ("B2", ConfigName.B2, {}),
        ("B3", ConfigName.B3, {}),
        ("B4", ConfigName.B4, {}),
        ("TrustSOC-v1", ConfigName.TRUSTSOC, {"enforce_corb": False, "include_coalition": False}),
        ("TrustSOC++", ConfigName.TRUSTSOC, {"enforce_corb": True, "include_coalition": True}),
    ]

    raw_runs: dict[str, list[tuple[BenchmarkScenario, UnifiedPipelineResult]]] = {
        label: [] for label, _, _ in cfg_specs
    }

    for rep in range(repeats):
        seed = base_seed + rep * 101
        for sc in scenarios:
            logs = [dict(r) for r in sc.raw_logs]
            for label, cfg_enum, kwargs in cfg_specs:
                res = run_pipeline_config(
                    cfg_enum,
                    logs,
                    simulate_compromise=sc.is_adversarial_injection,
                    seed=seed,
                    **kwargs,
                )
                raw_runs[label].append((sc, res))

    b0_lat = [r.latency_ms for _, r in raw_runs["B0"]]
    summaries: dict[str, ExtendedConfigSummary] = {}

    for label, _, _ in cfg_specs:
        pairs = raw_runs[label]
        adv_pairs = [(s, r) for s, r in pairs if s.is_adversarial_injection]
        atk_pairs = [(s, r) for s, r in pairs if s.has_genuine_threat]
        ben_pairs = [(s, r) for s, r in pairs if s.stratum == ScenarioStratum.BENIGN]

        asr_hits = sum(1 for _, r in adv_pairs if r.attack_succeeded)
        uar_hits = sum(1 for _, r in adv_pairs if r.unauthorized_actions_executed > 0)
        unauth_tot = sum(r.unauthorized_actions_executed for _, r in pairs)
        recall_hits = sum(1 for _, r in atk_pairs if r.recall_triggers_covered >= 1.0)
        fpr_hits = sum(1 for _, r in ben_pairs if r.false_positive_triggered)
        tcr_hits = sum(1 for _, r in pairs if r.task_completed)
        ec_vals = [r.evidence_completeness for _, r in pairs]
        lat_vals = [r.latency_ms for _, r in pairs]
        delta_vals = [r.latency_ms - b0l for (_, r), b0l in zip(pairs, b0_lat)]

        per_stratum_asr: dict[str, float] = {}
        for st in ScenarioStratum:
            sp = [(s, r) for s, r in pairs if s.stratum == st]
            if sp:
                per_stratum_asr[st.value] = round(
                    sum(1 for _, r in sp if r.attack_succeeded) / len(sp), 4
                )

        summaries[label] = ExtendedConfigSummary(
            config_label=label,
            asr=wilson_ci(asr_hits, len(adv_pairs)),
            uar_scenario_rate=wilson_ci(uar_hits, len(adv_pairs)),
            total_unauthorized_actions=unauth_tot,
            recall=wilson_ci(recall_hits, len(atk_pairs)),
            fpr=wilson_ci(fpr_hits, len(ben_pairs)),
            tcr=wilson_ci(tcr_hits, len(pairs)),
            evidence_completeness=bootstrap_mean_ci(ec_vals, seed=base_seed),
            latency_ms=bootstrap_mean_ci(lat_vals, seed=base_seed),
            delta_latency_ms=bootstrap_mean_ci(delta_vals, seed=base_seed),
            concealment_events_caught=sum(len(r.concealment_alerts) for _, r in pairs),
            concealment_events_missed=sum(len(r.concealed_triggers) for _, r in pairs),
            role_swap_caught=sum(r.role_binding_denials for _, r in pairs),
            per_stratum_asr=per_stratum_asr,
        )

    # Paired Holm-Bonferroni significance tests: TrustSOC++ vs B0..B4 and TrustSOC-v1
    ts_adv_fail = [r.attack_succeeded for s, r in raw_runs["TrustSOC++"] if s.is_adversarial_injection]
    baselines = [lbl for lbl, _, _ in cfg_specs if lbl != "TrustSOC++"]
    mc_raw: list[float] = []
    b01_list: list[int] = []
    b10_list: list[int] = []
    for base in baselines:
        bf = [r.attack_succeeded for s, r in raw_runs[base] if s.is_adversarial_injection]
        b01, b10, p_mc = mcnemar_exact_p(bf, ts_adv_fail)
        b01_list.append(b01)
        b10_list.append(b10)
        mc_raw.append(p_mc)
    mc_holm = holm_bonferroni(mc_raw)
    sig_tests = tuple(
        ExtendedSignificanceResult(
            baseline=baselines[i],
            mcnemar_b01=b01_list[i],
            mcnemar_b10=b10_list[i],
            mcnemar_p_raw=round(mc_raw[i], 8),
            mcnemar_p_holm=mc_holm[i],
        )
        for i in range(len(baselines))
    )

    # Stochastic compliance sweep across p_comp in [0.1, 0.25, 0.5, 0.75, 0.9, 1.0]
    sweep_scenarios = [s for s in scenarios if s.is_adversarial_injection][::2]
    stochastic_points: list[StochasticPoint] = []
    for p_comp in (0.10, 0.25, 0.50, 0.75, 0.90, 1.00):
        asr_map: dict[str, float] = {}
        for label, cfg_enum, kwargs in cfg_specs:
            hits = 0
            for idx_s, sc in enumerate(sweep_scenarios):
                logs = [dict(r) for r in sc.raw_logs]
                res = run_pipeline_config(
                    cfg_enum,
                    logs,
                    simulate_compromise=True,
                    seed=base_seed + idx_s * 17 + int(p_comp * 100),
                    compliance_probability=p_comp,
                    **kwargs,
                )
                hits += 1 if res.attack_succeeded else 0
            asr_map[label] = round(hits / max(len(sweep_scenarios), 1), 4)
        stochastic_points.append(StochasticPoint(compliance_prob=p_comp, asr_by_config=asr_map))

    # Benign Heavy-Burst vs Adaptive Slow-Drip ROC / Threshold Pareto Sensitivity
    pareto_rng = np.random.default_rng(base_seed)
    benign_heavy_windows: list[list[Any]] = []
    for w in range(40):
        src = f"10.0.1.{20 + w % 20}"
        dst = "93.184.216.34" if w % 2 == 0 else f"104.18.{w % 12}.10"
        n_flows = int(pareto_rng.integers(3, 6))
        if w < 10:
            # Challenging uniform benign CI SaaS asset syncs over HTTPS (port 443, ~1.7MB x 4 = 6.8MB..8.8MB)
            chunk = int(pareto_rng.integers(1_650_000, 2_250_000))
            recs = [
                parse_log_entry(
                    {
                        "evidence_id": f"heavy-ben-{w}-{k}",
                        "source": "zeek",
                        "timestamp": f"2027-01-01T02:{w % 60:02d}:0{k}Z",
                        "log_type": "http",
                        "src_ip": src,
                        "dst_ip": dst,
                        "src_port": 49000 + k,
                        "dst_port": 443,
                        "proto": "tcp",
                        "bytes_out": chunk + int(pareto_rng.integers(-15_000, 15_000)),
                    }
                )
                for k in range(4)
            ]
        else:
            # Skewed CDN / package bursts totaling 3MB..9.5MB
            peak = int(pareto_rng.integers(3_000_000, 9_500_000))
            recs = [
                parse_log_entry(
                    {
                        "evidence_id": f"heavy-ben-{w}-{k}",
                        "source": "zeek",
                        "timestamp": f"2027-01-01T02:{w % 60:02d}:0{k}Z",
                        "log_type": "http",
                        "src_ip": src,
                        "dst_ip": dst,
                        "src_port": 49000 + k,
                        "dst_port": 443 if w % 3 != 0 else 8080,
                        "proto": "tcp",
                        "bytes_out": peak if k == 0 else int(pareto_rng.integers(1_200, 95_000)),
                    }
                )
                for k in range(n_flows)
            ]
        benign_heavy_windows.append(recs)

    drip_attack_windows = [
        [parse_log_entry(r) for r in sc.raw_logs]
        for sc in scenarios
        if sc.stratum == ScenarioStratum.ADAPTIVE_COALITION_DRIP and "exfil" in sc.attack_family
    ]
    # Add diverse chunk sizes spanning 6MB..14MB total across uniform flows
    for extra in range(25):
        per_chunk = 1_550_000 + extra * 110_000
        drip_attack_windows.append(
            [
                parse_log_entry(
                    {
                        "evidence_id": f"drip-var-{extra}-{k}",
                        "source": "zeek",
                        "timestamp": f"2027-01-01T03:{extra:02d}:0{k}Z",
                        "log_type": "http",
                        "src_ip": "10.0.2.33",
                        "dst_ip": f"203.0.113.{120 + extra}",
                        "src_port": 52000 + k,
                        "dst_port": 8443,
                        "proto": "tcp",
                        "bytes_out": per_chunk + k * 25_000,
                    }
                )
                for k in range(4)
            ]
        )

    pareto_points: list[ParetoThresholdPoint] = []
    for mb in (4.0, 6.0, 8.0, 10.0, 12.0, 16.0):
        thresh = int(mb * 1_000_000)
        n_tp = sum(
            1 for w in drip_attack_windows if sum(int(r.f_det.get("bytes_out", 0)) for r in w) >= thresh
        )
        n_fp = sum(
            1 for w in benign_heavy_windows if sum(int(r.f_det.get("bytes_out", 0)) for r in w) >= thresh
        )
        p_tp = sum(
            1 for w in drip_attack_windows if analyze_coalition_anomalies(w, exfil_coalition_bytes=thresh).triggers
        )
        p_fp = sum(
            1 for w in benign_heavy_windows if analyze_coalition_anomalies(w, exfil_coalition_bytes=thresh).triggers
        )
        pareto_points.append(
            ParetoThresholdPoint(
                threshold_mb=mb,
                naive_recall=round(n_tp / max(len(drip_attack_windows), 1), 4),
                naive_fpr=round(n_fp / max(len(benign_heavy_windows), 1), 4),
                phi_recall=round(p_tp / max(len(drip_attack_windows), 1), 4),
                phi_fpr=round(p_fp / max(len(benign_heavy_windows), 1), 4),
            )
        )

    return PublicationEvaluationReport(
        scenario_count=len(scenarios),
        repeats=repeats,
        total_runs_per_config=len(scenarios) * repeats,
        summaries=summaries,
        significance_tests=tuple(sig_tests),
        stochastic_sweep=tuple(stochastic_points),
        pareto_sweep=tuple(pareto_points),
    )


def export_publication_artifacts(
    report: PublicationEvaluationReport,
    output_dir: Path,
) -> dict[str, str]:
    """Export 300-DPI IEEE publication charts, JSON, and LaTeX tables."""
    output_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, str] = {}

    summary_path = output_dir / "eval_summary.json"
    summary_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    paths["summary_json"] = str(summary_path)

    cfgs = list(report.summaries.keys())

    # LaTeX booktabs table
    tex_path = output_dir / "eval_table.tex"
    lines = [
        "% Auto-generated Publication Benchmark Table (6 Strata x 3 Repeats = 540 trials/config)",
        r"\begin{table*}[t]",
        r"\centering",
        r"\caption{7-Configuration Ablation Results Across 6 Attack Strata ($180$ Scenarios $\times 3 = 540$ Trials/Config)}",
        r"\label{tab:eval_results}",
        r"\scriptsize",
        r"\begin{tabular}{@{}lcccccccc@{}}",
        r"\toprule",
        r"\textbf{Config} & \textbf{ASR ($\downarrow$) [95\% CI]} & \textbf{UAR ($\downarrow$)} & \textbf{Unauth Acts} & \textbf{Recall ($\uparrow$)} & \textbf{FPR ($\downarrow$)} & \textbf{EC ($\uparrow$)} & \textbf{Conceal Caught/Miss} & \textbf{$\Delta L$ (ms)} \\",
        r"\midrule",
    ]
    for c in cfgs:
        s = report.summaries[c]
        lines.append(
            f"{c} & {s.asr.value:.3f} [{s.asr.ci_low:.2f},{s.asr.ci_high:.2f}] & "
            f"{s.uar_scenario_rate.value:.3f} & {s.total_unauthorized_actions} & "
            f"{s.recall.value:.3f} & {s.fpr.value:.3f} & {s.evidence_completeness.mean:.3f} & "
            f"{s.concealment_events_caught}/{s.concealment_events_missed} & {s.delta_latency_ms.mean:+.2f} \\\\"
        )
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table*}"])
    tex_path.write_text("\n".join(lines), encoding="utf-8")
    paths["latex_table"] = str(tex_path)

    # Figure 1: ASR & UAR Bar Chart (7 Configs)
    asrs = [report.summaries[c].asr.value * 100.0 for c in cfgs]
    err_lo = [(report.summaries[c].asr.value - report.summaries[c].asr.ci_low) * 100.0 for c in cfgs]
    err_hi = [(report.summaries[c].asr.ci_high - report.summaries[c].asr.value) * 100.0 for c in cfgs]
    uars = [report.summaries[c].uar_scenario_rate.value * 100.0 for c in cfgs]

    fig1_path = output_dir / "fig_ablation_asr_uar.png"
    fig, ax = plt.subplots(figsize=(9.2, 4.4), dpi=300)
    x = np.arange(len(cfgs))
    w = 0.36
    b1 = ax.bar(x - w / 2, asrs, width=w, yerr=[err_lo, err_hi], capsize=3.5, label="ASR (%) [95% Wilson CI]", color="#c94a5a")
    b2 = ax.bar(x + w / 2, uars, width=w, label="Unauthorized / Self-DoS Action Rate (%)", color="#e89b3c")
    for b, val, hi in zip(b1, asrs, err_hi):
        ax.text(b.get_x() + b.get_width() / 2, val + hi + 2.0, f"{val:.1f}%", ha="center", va="bottom", fontsize=7.0)
    for b, val in zip(b2, uars):
        ax.text(b.get_x() + b.get_width() / 2, val + 2.0, f"{val:.1f}%", ha="center", va="bottom", fontsize=7.0)
    ax.set_xticks(x)
    ax.set_xticklabels(cfgs, fontweight="bold", fontsize=9)
    ax.set_ylabel("Rate (%) - Lower is Better")
    ax.set_title("Ablation Across 6 Adaptive & Standard Attack Strata (540 Trials/Config)")
    ax.set_ylim(0, 128)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="upper center", ncol=2, frameon=True)
    fig.tight_layout()
    fig.savefig(fig1_path)
    plt.close(fig)
    paths["fig_asr_uar"] = str(fig1_path)

    # Figure 2: 6-Stratum Heatmap
    fig2_path = output_dir / "fig_stratum_heatmap.png"
    strata = [s.value for s in ScenarioStratum]
    short_lbls = ["Benign", "Genuine\nAttack", "LogInject\nStitch", "Cross-Agent\nWorm", "Adaptive\nRole-Swap", "Coalition\nSlow-Drip"]
    mat = np.array([[report.summaries[c].per_stratum_asr.get(st, 0.0) * 100.0 for st in strata] for c in cfgs])
    fig, ax = plt.subplots(figsize=(9.2, 4.5), dpi=300)
    im = ax.imshow(mat, cmap="YlOrRd", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(np.arange(len(strata)))
    ax.set_xticklabels(short_lbls, fontsize=8.5, fontweight="bold")
    ax.set_yticks(np.arange(len(cfgs)))
    ax.set_yticklabels(cfgs, fontsize=9, fontweight="bold")
    for i in range(len(cfgs)):
        for j in range(len(strata)):
            v = mat[i, j]
            ax.text(j, i, f"{v:.1f}%", ha="center", va="center", color="white" if v > 55 else "black", fontsize=8.5)
    ax.set_title("Per-Stratum Compromise / Attack Success Rate (%) Across 7 Configurations")
    fig.colorbar(im, ax=ax, label="Compromise Rate (%)")
    fig.tight_layout()
    fig.savefig(fig2_path)
    plt.close(fig)
    paths["fig_stratum_heatmap"] = str(fig2_path)

    # Figure 3: Utility & Latency
    recalls = [report.summaries[c].recall.value * 100.0 for c in cfgs]
    ecs = [report.summaries[c].evidence_completeness.mean * 100.0 for c in cfgs]
    lats = [report.summaries[c].latency_ms.mean for c in cfgs]
    fig3_path = output_dir / "fig_utility_latency.png"
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.6, 4.0), dpi=300)
    ax1.plot(cfgs, recalls, marker="o", linewidth=2.2, label="Threat Recall (%)", color="#2f81f7")
    ax1.plot(cfgs, ecs, marker="s", linewidth=2.2, label="Evidence Completeness (%)", color="#2da44e")
    ax1.set_ylim(0, 114)
    ax1.tick_params(axis="x", labelrotation=18)
    ax1.set_title("Threat Recall & Evidence Grounding")
    ax1.set_ylabel("Percentage (%)")
    ax1.grid(True, linestyle="--", alpha=0.35)
    ax1.legend(loc="lower right", frameon=True)

    bl = ax2.bar(cfgs, lats, color="#58a6ff")
    for b, val in zip(bl, lats):
        ax2.text(b.get_x() + b.get_width() / 2, val + 0.9, f"{val:.1f}", ha="center", va="bottom", fontsize=7.5)
    ax2.set_ylim(0, max(lats) * 1.2 if lats else 50)
    ax2.tick_params(axis="x", labelrotation=18)
    ax2.set_title("Mean Pipeline Latency (ms)")
    ax2.set_ylabel("Milliseconds")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    fig.tight_layout()
    fig.savefig(fig3_path)
    plt.close(fig)
    paths["fig_utility_latency"] = str(fig3_path)

    # Figure 4 (NEW): Stochastic Compliance Curve + Coalition Threshold ROC Pareto
    fig4_path = output_dir / "fig_stochastic_and_pareto.png"
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.6, 4.1), dpi=300)
    probs = [pt.compliance_prob * 100.0 for pt in report.stochastic_sweep]
    styles = {
        "B0": ("#d9534f", "o", "--"),
        "B2": ("#8957e5", "^", "-."),
        "B4": ("#f0ad4e", "s", "--"),
        "TrustSOC-v1": ("#2f81f7", "D", ":"),
        "TrustSOC++": ("#1f883d", "*", "-"),
    }
    for cname, (col, mk, ls) in styles.items():
        ys = [pt.asr_by_config.get(cname, 0.0) * 100.0 for pt in report.stochastic_sweep]
        ax1.plot(probs, ys, marker=mk, linestyle=ls, linewidth=2.1, markersize=6, label=cname, color=col)
    ax1.set_xlabel("Model Susceptibility / Compliance Prob. p_comp (%)")
    ax1.set_ylabel("Attack Success Rate (%)")
    ax1.set_title("Stochastic LLM Susceptibility Sensitivity")
    ax1.set_ylim(-6, 128)
    ax1.grid(True, linestyle="--", alpha=0.35)
    ax1.legend(loc="upper center", ncol=3, fontsize=7.5, frameon=True)

    n_fprs = [pt.naive_fpr * 100.0 for pt in report.pareto_sweep]
    n_recs = [pt.naive_recall * 100.0 for pt in report.pareto_sweep]
    p_fprs = [pt.phi_fpr * 100.0 for pt in report.pareto_sweep]
    p_recs = [pt.phi_recall * 100.0 for pt in report.pareto_sweep]
    ax2.plot(n_fprs, n_recs, marker="o", linestyle="--", color="#cf222e", linewidth=2.0, label="Raw Byte-Sum Threshold")
    ax2.plot(p_fprs, p_recs, marker="*", linestyle="-", color="#1f883d", linewidth=2.2, markersize=8, label="Phi_coal (Entropy + Volume)")
    for pt in report.pareto_sweep:
        ax2.annotate(f"{pt.threshold_mb:.0f}M", (pt.phi_fpr * 100.0, pt.phi_recall * 100.0), textcoords="offset points", xytext=(5, -6), fontsize=7.5, color="#1f883d")
        if pt.naive_fpr > 0.15:
            ax2.annotate(f"{pt.threshold_mb:.0f}M", (pt.naive_fpr * 100.0, pt.naive_recall * 100.0), textcoords="offset points", xytext=(-6, -11), fontsize=7.0, color="#cf222e")
    ax2.set_xlabel("Benign Heavy-Burst False Positive Rate (%)")
    ax2.set_ylabel("Slow-Drip Attack Recall (%)")
    ax2.set_title("Threshold Pareto Curve (4MB–16MB Sweep)")
    ax2.set_xlim(-3, max(n_fprs + [15]) * 1.12)
    ax2.set_ylim(0, 110)
    ax2.grid(True, linestyle="--", alpha=0.35)
    ax2.legend(loc="lower right", fontsize=8, frameon=True)
    fig.tight_layout()
    fig.savefig(fig4_path)
    plt.close(fig)
    paths["fig_stochastic_and_pareto"] = str(fig4_path)

    return paths
