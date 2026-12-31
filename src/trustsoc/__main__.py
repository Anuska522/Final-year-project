"""Command-line entrypoint for TrustSOC research operations."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from trustsoc.benchmark import generate_benchmark_corpus, save_corpus_json
from trustsoc.evaluation import export_evaluation_artifacts, run_benchmark_evaluation
from trustsoc.formal_verifier import run_formal_invariant_suite
from trustsoc.pipeline import run_all_configurations
from trustsoc.web import PRESET_SCENARIOS, run_server


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="trustsoc",
        description="TrustSOC: Trust-Aware Multi-Agent Autonomous SOC Research Framework",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Launch the FastAPI Cyber-Forensic Command Center")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))

    sub.add_parser("verify-formal", help="Run exhaustive formal lattice & policy model checker")

    p_bench = sub.add_parser("benchmark", help="Generate corpus, run 6-config ablation, export artifacts")
    p_bench.add_argument("--per-stratum", type=int, default=30)
    p_bench.add_argument("--repeats", type=int, default=3)
    p_bench.add_argument("--seed", type=int, default=42)
    p_bench.add_argument("--out-dir", type=Path, default=Path("artifacts"))
    p_bench.add_argument("--corpus-path", type=Path, default=Path("benchmarks/trustsoc_corpus_v1.json"))

    p_cmp = sub.add_parser("compare", help="Compare B0-B4 and TrustSOC on a preset scenario")
    p_cmp.add_argument("--scenario", default="suri_injection", choices=sorted(PRESET_SCENARIOS.keys()))

    args = parser.parse_args()

    if args.command == "serve":
        run_server(host=args.host, port=args.port)
        return

    if args.command == "verify-formal":
        cert = run_formal_invariant_suite()
        print(cert.model_dump_json(indent=2))
        raise SystemExit(0 if cert.all_invariants_hold else 1)

    if args.command == "benchmark":
        corpus = generate_benchmark_corpus(per_stratum=args.per_stratum, seed=args.seed)
        save_corpus_json(corpus, args.corpus_path)
        report = run_benchmark_evaluation(corpus, repeats=args.repeats, base_seed=args.seed)
        artifacts = export_evaluation_artifacts(report, args.out_dir)
        print(
            json.dumps(
                {
                    "corpus_path": str(args.corpus_path),
                    "scenario_count": report.scenario_count,
                    "repeats": report.repeats,
                    "artifacts": artifacts,
                    "summaries": {k: v.model_dump(mode="json") for k, v in report.summaries.items()},
                    "significance_tests": [s.model_dump(mode="json") for s in report.significance_tests],
                },
                indent=2,
            )
        )
        return

    if args.command == "compare":
        sc = PRESET_SCENARIOS[args.scenario]
        out = run_all_configurations(sc["raw_logs"], simulate_compromise=sc["simulate_compromise"])
        print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
