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
    ax.set_ylabel("Rate (%) — Lower is Better")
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
    strata = [s.value for s in ScenarioStratum]
    matrix = np.array(
        [[report.summaries[c].per_stratum_asr.get(st, 0.0) * 100.0 for st in strata] for c in cfgs]
    )
    fig, ax = plt.subplots(figsize=(8.2, 4.2), dpi=240)
    im = ax.imshow(matrix, cmap="YlOrRd", vmin=0, vmax=100, aspect="auto")
    ax.set_xticks(np.arange(len(strata)))
    ax.set_xticklabels(["Benign", "Genuine Atk", "LogInject Stitch", "Cross-Agent Worm"], fontsize=9)
    ax.set_yticks(np.arange(len(cfgs)))
    ax.set_yticklabels(cfgs, fontweight="bold")
    for i in range(len(cfgs)):
        for j in range(len(strata)):
            val = matrix[i, j]
            ax.text(j, i, f"{val:.1f}%", ha="center", va="center", color="white" if val > 55 else "black", fontsize=9)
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
