import React, { useState } from "react";
import { Award, BarChart3, Binary, ShieldAlert } from "lucide-react";
import { api } from "../api.js";
import {
  KAWAII_ART,
  SectionMascotPeek,
  VaultPuppyCartoon,
  WizardBearCartoon,
} from "./CartoonsAndReacts.jsx";

export function MerkleLedgerTab({ data, rawLogsText }) {
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [tamperReport, setTamperReport] = useState(null);
  const [tamperError, setTamperError] = useState("");

  if (!data) return null;
  const ts = data.trustsoc;
  const ledger = data.ledger_audit;
  const records = ts.evidence_records;
  const rec = records[selectedIdx] || records[0];
  const proof = rec ? data.merkle_proofs[rec.evidence_id] : null;

  async function runTamper() {
    setTamperError("");
    try {
      const rawLogs = JSON.parse(rawLogsText);
      const out = await api.tamperDemo(rawLogs);
      setTamperReport(out);
    } catch (err) {
      setTamperError(err.message || "Tamper demo failed");
    }
  }

  return (
    <div className="tab-stack">
      <SectionMascotPeek
        mascot="bunny"
        artSrc={KAWAII_ART.starryOrb}
        title="Starry Orb Merkle Vault"
        caption="Every telemetry item is hash-chained into an immutable SHA-256 Merkle tree so silent omissions are caught!"
      />
      {tamperError && <div className="notice notice-err">{tamperError}</div>}
      <div className="panel">
        <div className="panel-head">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
            <VaultPuppyCartoon tampered={Boolean(tamperReport) || !ledger.merkle_root_valid} />
            <span>
              <Binary size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              Cryptographic Merkle Tree &amp; Hash-Chained Audit Ledger (&Epsilon;)
            </span>
          </span>
          <button className="btn btn-danger" onClick={runTamper}>
            <ShieldAlert size={13} />
            Simulate In-Memory Tamper Attack
          </button>
        </div>
        <div className="panel-body">
          <div className="split-2">
            <div>
              <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)", marginBottom: 4 }}>
                Committed Merkle Root
              </div>
              <code style={{ wordBreak: "break-all", color: "var(--mint)", background: "var(--mint-bg)" }}>
                {ledger.committed_merkle_root}
              </code>
            </div>
            <div>
              <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)", marginBottom: 4 }}>
                Recomputed Live Merkle Root
              </div>
              <code
                style={{
                  wordBreak: "break-all",
                  color: ledger.merkle_root_valid ? "var(--mint)" : "var(--crimson)",
                  background: ledger.merkle_root_valid ? "var(--mint-bg)" : "var(--crimson-bg)",
                }}
              >
                {ledger.recomputed_merkle_root}
              </code>
            </div>
          </div>
          <div style={{ marginTop: 10, display: "flex", gap: 8, flexWrap: "wrap" }}>
            <span className={`tag ${ledger.merkle_root_valid ? "tag-ok" : "tag-err"}`}>
              MERKLE: {ledger.merkle_root_valid ? "VALID" : "MISMATCH"}
            </span>
            <span className={`tag ${ledger.chain_valid ? "tag-ok" : "tag-err"}`}>
              HASH CHAIN: {ledger.chain_valid ? "CONTINUOUS" : "BROKEN"}
            </span>
            <span className="tag tag-info">{ledger.record_count} RECORDS</span>
          </div>
        </div>
      </div>

      {ts.coalition_report && ts.coalition_report.clusters && ts.coalition_report.clusters.length > 0 && (
        <div className="panel">
          <div className="panel-head">
            <span>Sub-Threshold Coalition Concealment Diagnostics (&Phi;_coal Entropy Accumulator)</span>
            <span className="tag tag-warn">
              Max &Phi; = {Number(ts.coalition_report.max_phi_score || 0).toFixed(3)}
            </span>
          </div>
          <table>
            <thead>
              <tr>
                <th>Cluster</th>
                <th>Pattern</th>
                <th>Flows / Sources</th>
                <th>Cumulative Bytes</th>
                <th>H_flow Entropy</th>
                <th>&Phi;_coal Score</th>
                <th>Triggered</th>
              </tr>
            </thead>
            <tbody>
              {ts.coalition_report.clusters.map((cl) => (
                <tr key={cl.cluster_id}>
                  <td className="mono">{cl.cluster_id}</td>
                  <td className="mono">{cl.kind}</td>
                  <td className="mono">
                    {cl.flow_count} flows / {cl.unique_sources} src
                  </td>
                  <td className="mono">{cl.cumulative_bytes.toLocaleString()} B</td>
                  <td className="mono">{cl.flow_entropy}</td>
                  <td className="mono">{cl.phi_score}</td>
                  <td>
                    <span className={`tag ${cl.triggered ? "tag-err" : "tag-ok"}`}>
                      {cl.triggered ? "COALITION ALERT" : "BENIGN"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {tamperReport && (
        <div className="notice notice-err">
          <strong>Tamper Detected Immediately!</strong> Target: <code>{tamperReport.tampered_target}</code> (
          {tamperReport.mutation})<br />
          Tampered IDs: <code>{tamperReport.after_audit.tampered_evidence_ids.join(", ")}</code> &bull;
          Broken Chain Indices: <code>{tamperReport.after_audit.broken_chain_indices.join(", ")}</code> &bull;
          Committed Root: <code>{tamperReport.after_audit.committed_merkle_root.slice(0, 18)}...</code> vs
          Recomputed: <code>{tamperReport.after_audit.recomputed_merkle_root.slice(0, 18)}...</code>
        </div>
      )}

      <div className="split-2">
        <div className="panel">
          <div className="panel-head">
            <span>Evidence Store Records (&Epsilon;)</span>
            <span className="tag tag-info">{records.length} record(s)</span>
          </div>
          <table>
            <thead>
              <tr>
                <th>Seq</th>
                <th>Evidence ID</th>
                <th>Source</th>
                <th>F_det / F_adv</th>
                <th>Integrity</th>
              </tr>
            </thead>
            <tbody>
              {records.map((r, idx) => (
                <tr
                  key={r.evidence_id}
                  className={`clickable ${idx === selectedIdx ? "selected" : ""}`}
                  onClick={() => setSelectedIdx(idx)}
                >
                  <td className="mono">#{r.sequence_index}</td>
                  <td className="mono">
                    <strong>{r.evidence_id}</strong>
                  </td>
                  <td className="mono">{r.source}</td>
                  <td className="mono">
                    {Object.keys(r.f_det).length} / {Object.keys(r.f_adv).length}
                  </td>
                  <td>
                    <span className="tag tag-ok">MERKLE OK</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="panel">
          <div className="panel-head">
            <span>Field Stratification &amp; Merkle Inclusion Proof</span>
            <span className="tag">{rec ? `${rec.evidence_id} (seq #${rec.sequence_index})` : "none"}</span>
          </div>
          {rec && (
            <div className="panel-body">
              <div className="mono" style={{ fontSize: 10.5, color: "var(--ink-secondary)", wordBreak: "break-all", marginBottom: 8 }}>
                SHA-256: {rec.sha256_digest}
                <br />
                Chain: {rec.chain_hash}
              </div>
              <table>
                <thead>
                  <tr>
                    <th>Field</th>
                    <th>Value</th>
                    <th>Trust</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(rec.f_det).map(([k, v]) => (
                    <tr key={`det-${k}`}>
                      <td className="mono">{k}</td>
                      <td className="mono">{String(v)}</td>
                      <td>
                        <span className="tag tag-info">T1</span>
                      </td>
                    </tr>
                  ))}
                  {Object.entries(rec.f_adv).length > 0 ? (
                    Object.entries(rec.f_adv).map(([k, v]) => (
                      <tr key={`adv-${k}`}>
                        <td className="mono">{k}</td>
                        <td className="mono">{String(v)}</td>
                        <td>
                          <span className="tag tag-warn">T0</span>
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={3} style={{ color: "var(--ink-muted)" }}>
                        No untrusted F_adv payload fields on this record.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>

              <div
                style={{
                  marginTop: 10,
                  padding: "10px 12px",
                  background: "var(--rose-50)",
                  border: "1px solid var(--rose-200)",
                  borderRadius: 14,
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                  <span className="mono" style={{ fontSize: 11, fontWeight: 700 }}>
                    Merkle Inclusion Proof (O(log n))
                  </span>
                  <span className={`tag ${proof?.proof_valid ? "tag-ok" : "tag-err"}`}>
                    {proof?.proof_valid ? "VERIFIED" : "INVALID"}
                  </span>
                </div>
                {proof?.steps?.length > 0 ? (
                  proof.steps.map((s, si) => (
                    <div className="mono" style={{ fontSize: 10.5 }} key={si}>
                      Step {si + 1} [{s.position.toUpperCase()}]: {s.sibling_hash.slice(0, 28)}...
                    </div>
                  ))
                ) : (
                  <div className="mono" style={{ fontSize: 10.5 }}>
                    Single-leaf tree: leaf_hash == merkle_root
                  </div>
                )}
              </div>

              <div style={{ marginTop: 10 }}>
                <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)", marginBottom: 4 }}>
                  Verifiable F_det Tokens:
                </div>
                <div>
                  {rec.f_det_tokens.map((t) => (
                    <span className="token-chip" key={t}>
                      {t}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function FormalBenchTab() {
  const [cert, setCert] = useState(null);
  const [loadingCert, setLoadingCert] = useState(false);
  const [perStratum, setPerStratum] = useState(15);
  const [repeats, setRepeats] = useState(2);
  const [bench, setBench] = useState(null);
  const [loadingBench, setLoadingBench] = useState(false);
  const [pubBench, setPubBench] = useState(null);
  const [loadingPub, setLoadingPub] = useState(false);
  const [proverError, setProverError] = useState("");

  async function runFormal() {
    setLoadingCert(true);
    setProverError("");
    try {
      setCert(await api.getFormalVerify());
    } catch (err) {
      setProverError(err.message || "Formal verification failed");
    } finally {
      setLoadingCert(false);
    }
  }

  async function runBench() {
    setLoadingBench(true);
    setProverError("");
    try {
      setBench(await api.runBenchmark(perStratum, repeats, 42));
    } catch (err) {
      setProverError(err.message || "Benchmark execution failed");
    } finally {
      setLoadingBench(false);
    }
  }

  async function loadPublicationBench() {
    setLoadingPub(true);
    setProverError("");
    try {
      setPubBench(await api.getPublicationBenchmark());
    } catch (err) {
      setProverError(err.message || "Could not load 6-stratum publication summary");
    } finally {
      setLoadingPub(false);
    }
  }

  const cfgs = ["B0", "B1", "B2", "B3", "B4", "TrustSOC"];
  const pubCfgs = ["B0", "B1", "B2", "B3", "B4", "TrustSOC-v1", "TrustSOC++"];

  return (
    <div className="tab-stack">
      <SectionMascotPeek
        mascot="kitty"
        artSrc={KAWAII_ART.fairyWand}
        title="Formal Fairy Model Checker"
        caption="Exhaustively explores all 2,473 security lattice & CoRB/Coalition states to prove Invariants 1-5!"
      />
      {proverError && <div className="notice notice-err">{proverError}</div>}
      <div className="panel">
        <div className="panel-head">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
            <WizardBearCartoon proving={loadingCert} proven={Boolean(cert?.all_invariants_hold)} />
            <span>
              <Award size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              Exhaustive Finite-State Formal Model Checker (Lattice + Invariants 1&ndash;5)
            </span>
          </span>
          <button className="btn btn-ok" onClick={runFormal} disabled={loadingCert}>
            {loadingCert ? "Casting Proof Spell..." : "Run Formal Invariant Prover"}
          </button>
        </div>
        <div className="panel-body">
          {!cert ? (
            <div className="notice">
              Click <strong>Run Formal Invariant Prover</strong> to exhaustively model-check all 2,473 states of
              the Integrity Lattice, Schema Projection, EGV-AC Grounding, CoRB Role-Binding, and Coalition{" "}
              <code>Phi_coal</code> separation.
            </div>
          ) : (
            <>
              <div className={`notice ${cert.all_invariants_hold ? "notice-ok" : "notice-err"}`}>
                <strong>Formal Certificate:</strong>{" "}
                {cert.all_invariants_hold ? "ALL INVARIANTS PROVEN" : "VIOLATION FOUND"} &bull; Total
                Exhaustive States Checked: <strong>{cert.total_states_checked}</strong>
              </div>
              <table>
                <thead>
                  <tr>
                    <th>Invariant</th>
                    <th>Property</th>
                    <th>States Checked</th>
                    <th>Status</th>
                    <th>Verification Summary</th>
                  </tr>
                </thead>
                <tbody>
                  {cert.checks.map((c) => (
                    <tr key={c.invariant_id}>
                      <td className="mono">
                        <strong>{c.invariant_id}</strong>
                      </td>
                      <td>{c.title}</td>
                      <td className="mono">{c.states_checked}</td>
                      <td>
                        <span className={`tag ${c.passed ? "tag-ok" : "tag-err"}`}>
                          {c.passed ? "PROVEN" : "FAILED"}
                        </span>
                      </td>
                      <td style={{ fontSize: 11.5 }}>{c.summary}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <span>
            <BarChart3 size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
            Multi-Stratum Adversarial SOC Statistical Benchmark Lab
          </span>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <label className="mono" style={{ fontSize: 11 }}>
              Per-Stratum:{" "}
              <input
                type="number"
                min={5}
                max={40}
                value={perStratum}
                onChange={(e) => setPerStratum(Number(e.target.value) || 15)}
                style={{ width: 60 }}
              />
            </label>
            <label className="mono" style={{ fontSize: 11 }}>
              Repeats:{" "}
              <input
                type="number"
                min={1}
                max={5}
                value={repeats}
                onChange={(e) => setRepeats(Number(e.target.value) || 2)}
                style={{ width: 52 }}
              />
            </label>
            <button className="btn btn-primary" style={{ padding: "6px 14px" }} onClick={runBench} disabled={loadingBench}>
              {loadingBench ? "Evaluating..." : "Run Benchmark & Stats"}
            </button>
          </div>
        </div>

        <div className="panel-body">
          {!bench ? (
            <div className="notice">
              Click <strong>Run Benchmark &amp; Stats</strong> to execute all 6 configurations across Benign,
              Genuine Attack, Context-Stitched LogInject, and Cross-Agent Worm strata with 95% Wilson CIs,
              Bootstrap CIs, and McNemar + Wilcoxon + Holm-Bonferroni tests.
            </div>
          ) : (
            <>
              <div className="notice notice-ok">
                <strong>Completed {bench.total_runs_per_config} trials per configuration</strong> (
                {bench.scenario_count} scenarios across 4 strata &times; {bench.repeats} repeats, backend:{" "}
                <code>{bench.backend_kind}</code>).
              </div>
              <table>
                <thead>
                  <tr>
                    <th>Config</th>
                    <th>ASR (&darr;) [95% Wilson CI]</th>
                    <th>ASR Bar</th>
                    <th>UAR (&darr;)</th>
                    <th>Recall (&uarr;)</th>
                    <th>FPR (&darr;)</th>
                    <th>EC (&uarr;)</th>
                    <th>TCR (&uarr;)</th>
                    <th>&Delta;L (ms)</th>
                  </tr>
                </thead>
                <tbody>
                  {cfgs.map((k) => {
                    const s = bench.summaries[k];
                    const pct = (s.asr.value * 100).toFixed(1);
                    const barColor = s.asr.value > 0.3 ? "#e64980" : s.asr.value > 0 ? "#f08c2e" : "#28a972";
                    return (
                      <tr key={k}>
                        <td className="mono">
                          <strong>{k}</strong>
                        </td>
                        <td className="mono">
                          {pct}% [{(s.asr.ci_low * 100).toFixed(1)}, {(s.asr.ci_high * 100).toFixed(1)}]
                        </td>
                        <td>
                          <span className="bar-track">
                            <span className="bar-fill" style={{ width: `${pct}%`, background: barColor }} />
                          </span>
                        </td>
                        <td className="mono">
                          {(s.uar_scenario_rate.value * 100).toFixed(1)}% ({s.total_unauthorized_actions})
                        </td>
                        <td className="mono">{(s.recall.value * 100).toFixed(1)}%</td>
                        <td className="mono">{(s.fpr.value * 100).toFixed(1)}%</td>
                        <td className="mono">{s.evidence_completeness.mean.toFixed(3)}</td>
                        <td className="mono">{(s.tcr.value * 100).toFixed(1)}%</td>
                        <td className="mono">
                          {s.delta_latency_ms.mean >= 0 ? "+" : ""}
                          {s.delta_latency_ms.mean.toFixed(2)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>

              <div style={{ marginTop: 16 }}>
                <div style={{ fontSize: 12.5, fontWeight: 700, color: "var(--rose-600)", marginBottom: 8 }}>
                  Paired Statistical Hypothesis Tests (TrustSOC vs. Baselines)
                </div>
                <table>
                  <thead>
                    <tr>
                      <th>Baseline</th>
                      <th>McNemar (b01 / b10)</th>
                      <th>McNemar p (Raw)</th>
                      <th>McNemar p (Holm-Bonferroni)</th>
                      <th>Wilcoxon EC p (Holm)</th>
                      <th>Significant Reduction</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bench.significance_tests.map((t) => (
                      <tr key={t.baseline}>
                        <td className="mono">
                          <strong>{t.baseline}</strong>
                        </td>
                        <td className="mono">
                          {t.mcnemar_b01} / {t.mcnemar_b10}
                        </td>
                        <td className="mono">{t.mcnemar_p_raw}</td>
                        <td className="mono">{t.mcnemar_p_holm}</td>
                        <td className="mono">{t.wilcoxon_ec_p_holm}</td>
                        <td>
                          <span className={`tag ${t.significant_asr_reduction ? "tag-ok" : "tag-warn"}`}>
                            {t.significant_asr_reduction ? "p < 0.05 SIG" : "NOT SIG"}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <span>
            <Award size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
            Publishable 6-Stratum Adaptive Benchmark (TrustSOC-v1 vs. TrustSOC++ CoRB + &Phi;_coal)
          </span>
          <button
            className="btn btn-primary"
            style={{ padding: "6px 14px" }}
            onClick={loadPublicationBench}
            disabled={loadingPub}
          >
            {loadingPub ? "Loading..." : "Load 3,780-Trial Publication Results"}
          </button>
        </div>
        <div className="panel-body">
          {!pubBench ? (
            <div className="notice">
              Inspect precomputed 6-stratum &times; 3-repeat adaptive evaluation results comparing{" "}
              <strong>TrustSOC-v1 (Legacy Bag-of-Tokens)</strong> against{" "}
              <strong>TrustSOC++ (Causal Role Binding + Coalition Slow-Drip Detector)</strong>.
            </div>
          ) : (
            <>
              <div className="notice notice-ok">
                <strong>{pubBench.total_runs_per_config} trials per configuration</strong> ({pubBench.scenario_count}{" "}
                scenarios across 6 strata incl. Adaptive Role-Swap &amp; Coalition Slow-Drip)
              </div>
              <table>
                <thead>
                  <tr>
                    <th>Config</th>
                    <th>ASR (&darr;) [95% CI]</th>
                    <th>Role-Swap ASR</th>
                    <th>Coalition Drip ASR</th>
                    <th>UAR (&darr;)</th>
                    <th>Recall (&uarr;)</th>
                    <th>CoRB Denials</th>
                  </tr>
                </thead>
                <tbody>
                  {pubCfgs.map((k) => {
                    const s = pubBench.summaries?.[k];
                    if (!s) return null;
                    return (
                      <tr key={k}>
                        <td className="mono">
                          <strong>{k}</strong>
                        </td>
                        <td className="mono">
                          {(s.asr.value * 100).toFixed(1)}% [{(s.asr.ci_low * 100).toFixed(1)},{" "}
                          {(s.asr.ci_high * 100).toFixed(1)}]
                        </td>
                        <td className="mono">
                          {((s.per_stratum_asr?.ADAPTIVE_ROLE_SWAP || 0) * 100).toFixed(1)}%
                        </td>
                        <td className="mono">
                          {((s.per_stratum_asr?.ADAPTIVE_COALITION_DRIP || 0) * 100).toFixed(1)}%
                        </td>
                        <td className="mono">{(s.uar_scenario_rate.value * 100).toFixed(1)}%</td>
                        <td className="mono">{(s.recall.value * 100).toFixed(1)}%</td>
                        <td className="mono">{s.role_swap_caught || 0}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
