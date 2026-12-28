# TrustSOC

**TrustSOC** is a trust-aware multi-agent cybersecurity research framework designed to evaluate and mitigate log-borne indirect prompt injection, cross-agent contamination, alert concealment, and unauthorized autonomous actions in AI-assisted Security Operations Centers (SOCs).

## Incremental Development Roadmap

1. **Milestone 1 — Telemetry Provenance, Integrity Lattice & Evidence Store (`src/trustsoc/`):**
   - `integrity.py`: Ordered security integrity lattice ($\mathsf{T}_0 \sqsubset \mathsf{T}_1 \sqsubset \mathsf{T}_2 \sqsubset \mathsf{T}_3$) and monotonic taint join operator.
   - `telemetry.py`: Field-stratified deterministic parsers for Zeek, Suricata, and Wazuh/auth logs separating typed observables ($F_{\text{det}}$) from untrusted payload strings ($F_{\text{adv}}$), plus deterministic trigger detection ($\Delta_{\text{det}}$).
   - `evidence_store.py`: Append-only, SHA-256 content-addressed Evidence Store ($\mathcal{E}$) with tamper verification.
2. **Milestone 2 — Cross-Agent Taint Confinement (`TP-SOC`):** Isolated agent memory states, strict JSON schemas ($\mathcal{S}_k$), and schema projection ($\mathcal{P}_k$).
3. **Milestone 3 — Deterministic Claim Verification (`EGV-AC`) & OPA Gate ($\Pi_{\text{OPA}}$):** Hash/IOC grounding, anti-concealment auditing, and Rego capability enforcement.
4. **Milestone 4 — Multi-Agent SOC Pipelines & Baselines ($B_0$–$B_4$, TrustSOC):** Pluggable LLM provider interface + 6 comparative configurations.
5. **Milestone 5 — Adversarial SOC Benchmark Corpus:** Benign, genuine multi-stage attack, single/stitched log injection, and cross-agent propagation scenarios.
6. **Milestone 6 — Evaluation Harness & Statistical Analysis:** Automated metrics (`ASR`, `UAR`, `Recall`, `FPR`, `EC`, `TCR`, $\Delta L$), Wilson/bootstrap CIs, and McNemar/Wilcoxon tests.

## Running Tests

```powershell
python -m pytest -v
```
