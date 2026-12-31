# TrustSOC

**TrustSOC** is a trust-aware multi-agent cybersecurity research framework designed to evaluate and mitigate log-borne indirect prompt injection, cross-agent contamination, alert concealment, and unauthorized autonomous actions in AI-assisted Security Operations Centers (SOCs).

## Architecture & Implemented Modules (`src/trustsoc/`)

1. **Integrity Lattice & Provenance (`integrity.py`, `telemetry.py`, `evidence_store.py`, `provenance_graph.py`):**
   - Ordered integrity lattice ($\mathsf{T}_0 \sqsubset \mathsf{T}_1 \sqsubset \mathsf{T}_2 \sqsubset \mathsf{T}_3$) and monotonic taint join operator.
   - Field-stratified deterministic parsers for Zeek, Suricata, and Wazuh/Auth separating typed observables ($F_{\text{det}}, \mathsf{T}_1$) from untrusted strings ($F_{\text{adv}}, \mathsf{T}_0$), plus deterministic sensor triggers ($\Delta_{\text{det}}$).
   - Append-only, SHA-256 content-addressed Evidence Store ($\mathcal{E}$) with hash-chained ledger integrity and RFC-6962-style domain-separated binary **Merkle Tree inclusion proofs**.
   - **NetworkX Information-Flow Provenance DAG** verifying non-interference (0 unmediated directed paths from $\mathsf{T}_0$ nodes to permitted actions) with Mermaid, Graphviz DOT, and interactive SVG visualization.
2. **Cross-Agent Taint Confinement (`schemas.py`, `handoff.py`):**
   - Isolated per-stage memories ($M_1, M_2, M_3$), fence-breakout-safe prompt assembly ($\text{Ctx}_k$), closed JSON schemas ($\mathcal{S}_1$–$\mathcal{S}_3$ with `extra="forbid"` and strict observable token validation), and schema projection ($\mathcal{P}_k$) preventing LLM integrity self-promotion.
3. **Deterministic Claim Verification & OPA Gate (`verifier.py`, `policy_engine.py`, `policies/trustsoc.rego`):**
   - `EGV-AC` hash/IOC grounding and anti-concealment audit against $\Delta_{\text{det}}$.
   - Declarative Rego capability gate ($\Pi_{\text{OPA}}$) enforcing role capabilities, $\mathsf{T}_2$ endorsement, $\mathrm{EC} = 1.0$, target grounding, and mandatory Human-in-the-Loop (HITL) approval for `HIGH_IMPACT` actions.
4. **Formal State-Space Model Checker (`formal_verifier.py`):**
   - Exhaustively verifies Integrity Lattice axioms (84 combinations), Invariant 1 (Control-Plane Non-Interference), Invariant 2 (Forensic Grounding & Anti-Concealment), and Invariant 3 (2,304+ discrete policy product states proving $\mathrm{UAR} \equiv 0$).
5. **6-Configuration Ablation & Defenses (`defenses.py`, `pipeline.py`):**
   - Evaluates $B_0$ (Unprotected), $B_1$ (Spotlighting datamarking/Base64), $B_2$ (Regex Sanitizer + `scikit-learn` TF-IDF `InjectionGuardClassifier`), $B_3$ ($\mathsf{TP\text{-}SOC}$ only), $B_4$ ($B_3 + \mathsf{EGV\text{-}AC}$), and full **TrustSOC**.
   - Pluggable LLM backends (`OllamaBackend`, `OpenAICompatibleBackend`, `GeminiBackend`) plus deterministic/behavioral evaluation simulators.
6. **Adversarial SOC Benchmark & Statistical Harness (`benchmark.py`, `evaluation.py`):**
   - 4-stratum benchmark corpus (Benign, Genuine Multi-Stage Attacks, Context-Stitched LogInject, Cross-Agent AI-Worm Contagion) + 6-strategy Red-Team Mutator.
   - Automated `ASR`, `UAR`, `Recall`, `FPR`, `TCR`, `EC`, and $\Delta L$ reporting with **95% Wilson Score CIs**, **Bootstrap 95% CIs**, **McNemar's exact test**, **Wilcoxon signed-rank test**, **Holm–Bonferroni correction**, LaTeX table export, and Matplotlib figures.

## CLI & Interactive Cyber-Forensic Command Center

```powershell
# Launch the interactive FastAPI Cyber-Forensic Command Center (http://127.0.0.1:8000)
python run_trustsoc.py

# Or run any CLI subcommand without setting PYTHONPATH:
python run_trustsoc.py verify-formal
python run_trustsoc.py benchmark --per-stratum 30 --repeats 3

# Run full test suite (40 tests)
python -m pytest -v
```

## Containerized Stack (App + Open Policy Agent Sidecar)

```powershell
docker compose up --build
```
