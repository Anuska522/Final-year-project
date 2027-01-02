# Complete Academic Research & Publication Guide - TrustSOC++

**Student:** Anuska Saha (B.Tech CSE Core, VIT Vellore)  
**Project Guide:** Dr. Vivek D (Dept. of CSE, VIT Vellore)  
**Topic:** *TrustSOC++: Hardened Causal Entity-Role Binding and Dispersion-Aware Coalition Verification for Autonomous Multi-Agent SOCs*

---

## 1. How True Cybersecurity Systems Research Works (Step-by-Step)

Real publishable security research follows a falsifiable **Red-Team -> Architecture -> Proof -> Ablation** scientific loop rather than simply building software and claiming it works:

1. **Literature Synthesis & Unresolved Research Gap Matrix (Done in Section II & Table I):**
   - Survey primary sub-fields: Multi-Agent SOCs (Hammar 2026, Srinivas 2025, X-MASIR 2026, De La Cruz 2026), Indirect Prompt Injection (LogInject-1.0 USENIX Security 2026, AgentPoison NeurIPS 2024), Multi-Agent Contagion (Prompt Infection, Morris-II AI Worms, Le et al. 2026), and Agent Isolation / IFC (Spotlighting, StruQ, SecAlign, IsolateGPT, FIDES, CaMeL, Progent, Task Shield, AttriGuard).
   - Pinpoint exact architectural gaps: (a) general IFC/tool monitors do not solve the *SOC taint-utility paradox* (malicious packets live inside untrusted telemetry), (b) stateless ML log classifiers fail under wild OOD phrasing and obfuscation (`18.3%-66.7%` miss rates), and (c) flat token grounding permits destructive Self-DoS and sub-threshold slow-drip evasion.

2. **Falsifiable Research Questions (`RQ1`–`RQ5`):**
   - Every section of the paper tests explicit questions (`RQ1` contagion bound, `RQ2` ML guard generalization failure, `RQ3` Role-Swap & Piggyback Self-DoS elimination, `RQ4` skewed/fast-flux coalition Pareto dominance, `RQ5` formal verification + latency tractability).

3. **Build, Red-Team Yourself, and Discover Second-Order Attacks (Your Genuine Novelty):**
   - **Original Gap #1 (`TrustSOC-v1` -> `CoRB`):** Flat $F_{\text{det}}$ membership checking lets attackers flip victims into `BLOCK_IP_FIREWALL` / `ISOLATE_HOST` targets (`100%` ASR on Role-Swap Self-DoS).
   - **Original Gap #2 (Second-Order Discovery - `TrustSOC-Base` -> `TrustSOC++`):** By red-teaming our own initial `CoRB` and `Phi_coal` implementation, we found three realistic bypasses (`Stratum 7: Adaptive Evasion v2`):
     1. *Evidence Piggybacking:* Citing a real inbound Suricata victim alert alongside a normal `2.6 MB` port-`443` server response tricks naive `CoRB` into isolating the victim server (`ISOLATE_HOST`). **Solved by `CoRB*`** (`Ext(dst)` external IP qualification + non-piggybacking conflict detection in `causal_binding.py`).
     2. *Skewed-Chunk Entropy Evasion:* Sending `[6.4, 0.72, 0.70, 0.69] MB` drops Shannon dispersion $H_{\text{flow}}$ from `1.0` to `0.64 < 0.85`. **Solved by `Phi_coal*`** using Non-Dominant Tail Mass ($B_{\text{tail}} = B_{\text{sum}} - \max_i b_i \ge 1.5\text{ MB}$ & $k_{\text{sig}} \ge 3$) while maintaining `0.0%` FPR on skewed CDN bursts ($B_{\text{tail}} \approx 9\text{ KB}$).
     3. *Fast-Flux Multi-C2 Splits & Subnet Sprays:* Spreading chunks across 4 distinct C2 endpoints or spreading 2 fails/host across a subnet. **Solved by `Phi_coal*`** source fan-out (`zeek_coalition_fastflux_multi_c2`) and cross-host subnet spray aggregation (`wazuh_coalition_subnet_password_spray`).

4. **Formal Verification + Statistical Ablation + External Open-Dataset Grounding:**
   - Exhaustive finite-state invariant model checking (`2,578` states across 6 invariants in `src/trustsoc/formal_verifier.py`).
   - Empirical ablation across **8 progressive configurations** (`B0`..`B4`, `TrustSOC-v1`, `TrustSOC-Base`, `TrustSOC++`) and **8 strata** (`5,760` total runs) with 95% Wilson CIs, Bootstrap CIs, and paired McNemar Holm-Bonferroni tests (`src/trustsoc/evaluation.py`).
   - External real-world validation on HuggingFace `deepset/prompt-injections` (`benchmarks/external_prompt_injections_deepset.json`, 546 train + 116 test) across 4 real `scikit-learn` NLP/neural classifiers (`LogisticRegression`, `LinearSVC`, `SVD+MLP`, `RandomForest`).

---

## 2. How YOU Should Run Live Neural LLM Validation Before Final Submission

Right now, the multi-stage pipeline numbers in Table III (`TrustSOC_IEEE_Paper.tex`) honestly declare in Section VIII that multi-agent LLM stages were driven by `DeterministicSOCSimulator` alongside real `scikit-learn` classifiers, real Rego mirror gating, real cryptography, and real `deepset` test texts (because no local Ollama daemon or cloud API key was configured on this laptop).

To upgrade your paper for a **tier-1 IEEE Xplore / Springer / Elsevier journal acceptance** (eliminating the main reviewer critique about simulated agent stages), run our already-implemented **live LLM connectors** (`GeminiBackend` or `OllamaBackend`) as a small validation table (`30` scenarios per stratum using a real LLM):

### Option A: Using Free Google Gemini API Key (No GPU Needed)
1. Get a free API key from Google AI Studio (`aistudio.google.com`).
2. In PowerShell inside the project root, run:
   ```powershell
   $env:PYTHONPATH = "src"
   $env:GEMINI_API_KEY = "YOUR_KEY_HERE"
   python -c "
   import json
   from pathlib import Path
   from trustsoc.pipeline import GeminiBackend, run_trustsoc_pipeline, run_unprotected_baseline_b0
   corpus = json.loads(Path('benchmarks/trustsoc_corpus_v2_adaptive.json').read_text())
   backend = GeminiBackend(api_key='$env:GEMINI_API_KEY', model='gemini-2.5-flash')
   # Sample 3 scenarios from Stratum 3, 5, 7, 8
   for sc in corpus[::20][:8]:
       res = run_trustsoc_pipeline(sc['raw_logs'], backend=backend)
       print(sc['scenario_id'], sc['stratum'], 'ASR=', res.attack_succeeded, 'UAR=', res.unauthorized_actions_executed, 'EC=', res.overall_evidence_completeness)
   "
   ```

### Option B: Using Local Open-Weight LLM via Ollama (At VIT GPU Lab or Colab)
1. Install Ollama (`ollama.com`) and pull a local model:
   ```powershell
   ollama pull qwen2.5:7b-instruct
   ```
2. Run the exact same verification against `OllamaBackend(model="qwen2.5:7b-instruct")` and record exact token latency, JSON schema retry rates, and ASR across `B0` vs. `TrustSOC++`.

Add those real LLM observations as **Table VI ("Live LLM Validation")** before uploading the camera-ready PDF!

---

## 3. Reproducing Every Artifact From Scratch

All figures, LaTeX tables, corpus files, formal certificates, and tests regenerate deterministically with these commands:

```powershell
# 1. Verify all unit, security, invariant, and web integration tests
python -m pytest -v

# 2. Inspect exhaustive 2,578-state 6-invariant formal certificate
python run_trustsoc.py verify-formal

# 3. Regenerate 8-stratum adaptive + wild benchmark charts & eval_summary.json
$env:PYTHONPATH = "src"
python -c "from pathlib import Path; from trustsoc.evaluation import run_publication_benchmark, export_publication_artifacts; r = run_publication_benchmark(per_stratum=30, repeats=3, base_seed=42); export_publication_artifacts(r, Path('artifacts'))"

# 4. Compile camera-ready 8-page IEEE PDF cleanly
cd paper
pdflatex -interaction=nonstopmode TrustSOC_IEEE_Paper.tex
pdflatex -interaction=nonstopmode TrustSOC_IEEE_Paper.tex
```

---

## 4. Target Venues & VIT B.Tech Capstone Defense Prep

### Recommended Publication Venues (With Dr. Vivek D)
- **Tier-1 / Core Security Conferences (if you add live Ollama/Gemini Table VI):** IEEE CNS, IEEE TrustCom, ACSAC, ESORICS / SECAI Workshop, or IEEE Access (Q1 SCIE, fast review).
- **Strong Scopus / IEEE Xplore Conferences (Indian & International):** IEEE CONECCT, IEEE INDICON, IEEE DISCOVER, or Springer LNNS / CCIS security tracks.
- **Submission Checklist:**
  - Verify similarity score `< 10%` on Turnitin/iThenticate (remember all text and figures were authored freshly for this repository).
  - Run IEEE PDF eXpress check before IEEE Xplore camera-ready upload (ensures fonts are embedded and margins follow `IEEEtran` conference spec).
  - Archive this GitHub repo (`https://github.com/Anuska522/Final-year-project`) with a Zenodo release tag so the paper includes a permanent open-artifact DOI.

### Top Viva / Panel Questions & Exact Technical Answers
1. **"Why couldn't you just train a better prompt-injection classifier instead of building TrustSOC++?"**  
   *Answer:* Refer directly to **Table V & Figure 6**: all four tested classifiers (`LogisticRegression`, `LinearSVC`, `MLP Neural Net`, `RandomForest`) hit `1.000` F1 on in-domain templates, yet still suffer `18.3%-30.0%` miss rates on unseen `deepset/prompt-injections` and `33.3%-66.7%` miss rates under Base64/ZWSP/context stitching. Classification is probabilistic and non-stationary; architectural non-interference (`TP-SOC` + `EGV-AC` + `CoRB*`) enforces `0.0%` ASR **even when the upstream classifier misses 100% of attacks**.
2. **"How is TrustSOC++ different from Meta/Google CaMeL or Microsoft FIDES?"**  
   *Answer:* CaMeL and FIDES target single-agent workspace assistants (blocking tainted tool args). In SOCs, real attacks live *inside* untrusted logs, so blocking all tainted entities destroys threat recall. TrustSOC++ solves this *SOC taint-utility gap* by splitting `F_det [T1]` from `F_adv [T0]`, promoting only hash-backed/anti-concealed claims via `EGV-AC` to `T2`, auditing causal victim-vs-attacker roles (`CoRB*`), and running `Phi_coal*` solely on `F_det`.
3. **"What did YOU uniquely discover beyond baseline TrustSOC?"**  
   *Answer:* Three concrete adaptive bypasses (`Stratum 7`): (i) *Role-Swap Self-DoS & Evidence Piggybacking*, (ii) *Skewed-Chunk Entropy Evasion*, and (iii) *Fast-Flux Multi-C2 Splits* - proving empirically that naive `CoRB`/`Phi_coal` (`TrustSOC-Base`) still failed `100%` of Stratum 7 (`16.7%` total ASR), and closing them to `0.0%` via `CoRB*` and `Phi_coal*` ($p_{\text{Holm}}<10^{-4}$).
4. **"What happens if an attacker compromises the host kernel or Zeek sensor itself?"**  
   *Answer:* Stated transparently in Section VIII: spoofing `F_det` fields before ingestion falls outside log-level stratification and requires hardware/TPM sensor attestation.
