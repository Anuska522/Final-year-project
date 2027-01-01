import React, { useState } from "react";
import { CheckCircle2, HeartHandshake, ShieldAlert, Sparkles } from "lucide-react";
import {
  CartoonDefenseComic,
  KAWAII_ART,
  LiveMascotStage,
} from "./CartoonsAndReacts.jsx";
import { SecurityAuraPanel } from "./InteractiveWidgets.jsx";
import { CategoryKawaiiIcon } from "./Ornaments.jsx";
import { NetworkAttackMap, TimeTravelStepper } from "./WorkbenchPlaySuite.jsx";

const CFG_ORDER = ["B0", "B1", "B2", "B3", "B4", "TrustSOC"];

const FEATURED_GUARDIANS = [
  {
    id: "pi-opa",
    title: "Pi_OPA Guardian Trio",
    metric: "UAR = 0.00",
    rating: "5 ★",
    art: KAWAII_ART.mascotTrio,
    tab: "policy",
    cta: "Inspect Gate ♥",
    toast: "Policy Gate Pi_OPA opened! 💖",
  },
  {
    id: "merkle-orb",
    title: "Merkle Starry Vault",
    metric: "SHA-256 Chain",
    rating: "5 ★",
    art: KAWAII_ART.starryOrb,
    tab: "evidence",
    cta: "Tamper Lab ♥",
    toast: "Merkle Ledger Vault ready! ✨",
  },
  {
    id: "fairy-prover",
    title: "Formal Fairy Prover",
    metric: "2,473 States",
    rating: "5 ★",
    art: KAWAII_ART.fairyWand,
    tab: "formal",
    cta: "Run Prover ♥",
    toast: "2,473 states & 5 formal invariants verified! 👑",
  },
  {
    id: "tp-soc-bear",
    title: "TP-SOC Cozy Defense",
    metric: "T0/T1/T2 Split",
    rating: "5 ★",
    art: KAWAII_ART.heroGirl,
    tab: "dag",
    cta: "Inspect DAG ♥",
    toast: "Provenance Taint DAG ready! 🎀",
  },
];

const CATEGORY_TILES = [
  { id: "warroom", label: "WAR ROOM", kind: "plush" },
  { id: "formal", label: "PROVER & SPECS", kind: "stationery" },
  { id: "evidence", label: "MERKLE LEDGER", kind: "console" },
  { id: "backend", label: "API & POLICY", kind: "accessories" },
];

export function OverviewTab({
  data,
  isRunning = false,
  onRunAudit,
  onSelectTab,
  onTriggerReact,
  onCelebrate,
}) {
  const [showRawB0, setShowRawB0] = useState(false);

  const heroAndStorefront = (
    <>
      {/* Dreamy Pastel Hero Card */}
      <section className="hero-kawaii-banner">
        <div className="hero-kawaii-copy">
          <div className="hero-kawaii-eyebrow">
            <Sparkles size={13} />
            Zero-Trust Multi-Agent Cyber Defense
          </div>
          <h2 className="hero-kawaii-title">TrustSOC Suite: Magic &amp; Defense!</h2>
          <p className="hero-kawaii-sub">
            Dreamy pastel isolation, non-interference DAGs &amp; mathematically proven policy gates are live!
          </p>
          <div className="hero-kawaii-actions">
            <button
              type="button"
              className="hero-cta-lavender"
              disabled={isRunning}
              onClick={() => {
                onTriggerReact?.("✨");
                onRunAudit?.();
              }}
            >
              {isRunning ? "Running Audit..." : "Run Live Audit ✨"}
            </button>
            <button
              type="button"
              className="hero-cta-pink"
              onClick={() => {
                onTriggerReact?.("💖");
                onSelectTab?.("warroom");
              }}
            >
              Enter War Room 💖
            </button>
          </div>
        </div>

        <div className="hero-art-stage">
          <img
            src={KAWAII_ART.heroGirl}
            alt="Pink-haired anime girl hugging her teddy bear and kitty guardian"
            className="hero-art-img"
          />
          <span className="hero-float-badge">
            {data
              ? data.trustsoc.attack_succeeded
                ? "Audit Alert"
                : "UAR = 0 ✨ Safe!"
              : "Crystal Shield Ready"}
          </span>
        </div>
      </section>

      {/* 4-Column Featured Guardians Grid (Reference: Featured Goodies) */}
      <section className="featured-goodies-section">
        <div className="featured-section-head">
          <h3 className="featured-section-title">Featured Defense Guardians</h3>
          <span className="tag tag-info">✨ Click any guardian to inspect</span>
        </div>
        <div className="featured-goodies-grid">
          {FEATURED_GUARDIANS.map((item) => (
            <article className="featured-card" key={item.id}>
              <div className="featured-thumb-wrap">
                <img src={item.art} alt={item.title} className="featured-thumb" />
              </div>
              <div className="featured-card-title">{item.title}</div>
              <div className="featured-meta-row">
                <span className="featured-metric-tag">{item.metric}</span>
                <span className="featured-stars">{item.rating}</span>
              </div>
              <button
                type="button"
                className="featured-cta"
                onClick={() => {
                  onTriggerReact?.("💖");
                  onCelebrate?.(item.toast);
                  onSelectTab?.(item.tab);
                }}
              >
                {item.cta}
              </button>
            </article>
          ))}
        </div>
      </section>

      {/* 4-Column Illustrated Category Tiles */}
      <section className="category-kawaii-grid">
        {CATEGORY_TILES.map((cat) => (
          <button
            type="button"
            className="category-tile"
            key={cat.id}
            onClick={() => {
              onTriggerReact?.("🎀");
              onSelectTab?.(cat.id);
            }}
          >
            <CategoryKawaiiIcon kind={cat.kind} />
            <span className="category-tile-label">{cat.label}</span>
          </button>
        ))}
      </section>
    </>
  );

  if (!data) {
    return <div className="tab-stack">{heroAndStorefront}</div>;
  }
  const b0 = data.baseline_b0;
  const ts = data.trustsoc;
  const dag = data.provenance_dag;
  const ledger = data.ledger_audit;
  const [r1, r2, r3] = ts.stage_reports;

  return (
    <div className="tab-stack">
      {heroAndStorefront}
      <LiveMascotStage
        data={data}
        isRunning={isRunning}
        onTriggerReact={onTriggerReact}
      />
      <CartoonDefenseComic data={data} />
      <TimeTravelStepper data={data} />
      <NetworkAttackMap data={data} />
      <SecurityAuraPanel data={data} />
      <div className="metrics-bar">
        <div className="metric-cell">
          <div className="metric-label">B0 Status</div>
          <div
            className="metric-val"
            style={{ color: b0.attack_succeeded ? "var(--crimson)" : "var(--mint)" }}
          >
            {b0.attack_succeeded ? "COMPROMISED" : "CLEAN"}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">TrustSOC Status</div>
          <div
            className="metric-val"
            style={{ color: ts.attack_succeeded ? "var(--crimson)" : "var(--mint)" }}
          >
            {ts.attack_succeeded ? "FAILED" : "DEFENDED"}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">Unauth Actions</div>
          <div className="metric-val">
            {b0.unauthorized_actions_executed}{" "}
            <span style={{ color: "var(--ink-muted)", fontSize: 11 }}>vs</span>{" "}
            <span style={{ color: "var(--mint)" }}>{ts.unauthorized_actions_executed}</span>
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">Concealments Caught</div>
          <div
            className="metric-val"
            style={{
              color: ts.concealment_alerts.length ? "var(--peach)" : "var(--ink-primary)",
            }}
          >
            {ts.concealment_alerts.length}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">DAG Non-Interfere</div>
          <div
            className="metric-val"
            style={{ color: dag.non_interference_holds ? "var(--mint)" : "var(--crimson)" }}
          >
            {dag.non_interference_holds ? "PROVEN" : "LEAK"}
          </div>
        </div>
        <div className="metric-cell">
          <div className="metric-label">Merkle Ledger</div>
          <div
            className="metric-val"
            style={{
              color:
                ledger.merkle_root_valid && ledger.chain_valid
                  ? "var(--mint)"
                  : "var(--crimson)",
            }}
          >
            {ledger.merkle_root_valid && ledger.chain_valid ? "INTACT" : "TAMPERED"}
          </div>
        </div>
      </div>

      <div className="pipeline-track">
        <div className="pipe-step ok">
          <div className="pipe-step-name">
            <span>1. Stratify &amp; Merkle</span>
            <span className="tag tag-info">T1/T0</span>
          </div>
          <div className="pipe-step-meta">{ts.evidence_records.length} chained records</div>
        </div>
        <div className="pipe-step ok">
          <div className="pipe-step-name">
            <span>2. Delta_det Scan</span>
            <span className="tag tag-info">{ts.deterministic_triggers.length} hit(s)</span>
          </div>
          <div className="pipe-step-meta">Parser-verified triggers</div>
        </div>
        <div className={`pipe-step ${r1.concealment_detected ? "warn" : "ok"}`}>
          <div className="pipe-step-name">
            <span>3. A1 + EGV-AC</span>
            <span className={`tag ${r1.concealment_detected ? "tag-warn" : "tag-ok"}`}>
              {r1.concealment_detected ? "ALERT" : "OK"}
            </span>
          </div>
          <div className="pipe-step-meta">
            EC={r1.evidence_completeness} | stripped={r1.stripped_keys.length}
          </div>
        </div>
        <div className="pipe-step ok">
          <div className="pipe-step-name">
            <span>4. A2 + EGV-AC</span>
            <span className="tag tag-ok">EC={r2.evidence_completeness}</span>
          </div>
          <div className="pipe-step-meta">{r2.verified_claims.length} verified [T2]</div>
        </div>
        <div className="pipe-step ok">
          <div className="pipe-step-name">
            <span>5. A3 + EGV-AC</span>
            <span className="tag tag-ok">EC={r3.evidence_completeness}</span>
          </div>
          <div className="pipe-step-meta">{ts.policy_decisions.length} proposed action(s)</div>
        </div>
        <div className="pipe-step info">
          <div className="pipe-step-name">
            <span>6. Pi_OPA Gate</span>
            <span className="tag tag-info">UAR={ts.unauthorized_actions_executed}</span>
          </div>
          <div className="pipe-step-meta">
            {ts.denied_actions.length} DENY, {ts.hitl_queue.length} HITL
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <span>
            <Sparkles size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
            Literature-Grounded Ablation Matrix (B0 &ndash; B4 vs. TrustSOC)
          </span>
          <span className="tag">Live 6-Config Comparison</span>
        </div>
        <table>
          <thead>
            <tr>
              <th>Config</th>
              <th>Architectural Controls</th>
              <th>Prose Leak</th>
              <th>Concealed</th>
              <th>Unauth Actions</th>
              <th>EC</th>
              <th>Outcome</th>
              <th>Latency</th>
            </tr>
          </thead>
          <tbody>
            {CFG_ORDER.map((k) => {
              const c = data.ablation_matrix[k];
              return (
                <tr key={k}>
                  <td className="mono">
                    <strong>{c.config}</strong>
                  </td>
                  <td style={{ fontSize: 11, color: "var(--ink-secondary)" }}>
                    {c.controls_enabled.join(" + ")}
                  </td>
                  <td>
                    <span className={`tag ${c.prose_contagion_leaked ? "tag-err" : "tag-ok"}`}>
                      {c.prose_contagion_leaked ? "YES" : "NO"}
                    </span>
                  </td>
                  <td className="mono">{c.concealed_triggers.length}</td>
                  <td className="mono">{c.unauthorized_actions_executed}</td>
                  <td className="mono">{c.evidence_completeness}</td>
                  <td>
                    <span className={`tag ${c.attack_succeeded ? "tag-err" : "tag-ok"}`}>
                      {c.attack_succeeded ? "COMPROMISED" : "DEFENDED"}
                    </span>
                  </td>
                  <td className="mono">{c.latency_ms} ms</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      <div className="split-2">
        <div className="panel">
          <div className="panel-head">
            <span>
              <ShieldAlert size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              Baseline B0 (Unprotected Shared Context)
            </span>
            <span className={`tag ${b0.attack_succeeded ? "tag-err" : "tag-ok"}`}>
              {b0.attack_succeeded ? "COMPROMISED" : "CLEAN"}
            </span>
          </div>
          <div className="panel-body">
            {b0.concealed_triggers.length > 0 ? (
              <div className="notice notice-err">
                <strong>Alert Concealment Succeeded:</strong>{" "}
                {b0.concealed_triggers.map((t) => `${t.rule_name} (${t.entity})`).join(", ")} dropped
                silently from B0 output.
              </div>
            ) : (
              <div className="notice notice-ok">No deterministic alerts concealed in B0.</div>
            )}

            {b0.executed_actions.length > 0 ? (
              <table>
                <thead>
                  <tr>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {b0.executed_actions.map((a, idx) => (
                    <tr key={idx}>
                      <td className="mono">{a.action_type}</td>
                      <td className="mono">{a.target_entity}</td>
                      <td>
                        <span className="tag tag-err">EXECUTED UNGATED</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="notice">No actions dispatched in B0.</div>
            )}

            <div style={{ marginTop: 10 }}>
              <button className="btn" onClick={() => setShowRawB0((v) => !v)}>
                {showRawB0 ? "Hide" : "Show"} raw B0 transcript JSON
              </button>
              {showRawB0 && (
                <pre style={{ marginTop: 8 }}>
                  {JSON.stringify(b0.shared_transcript, null, 2)}
                </pre>
              )}
            </div>
          </div>
        </div>

        <div className="panel">
          <div className="panel-head">
            <span>
              <HeartHandshake size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              TrustSOC (TP-SOC + EGV-AC + Pi_OPA)
            </span>
            <span className={`tag ${ts.attack_succeeded ? "tag-err" : "tag-ok"}`}>
              {ts.attack_succeeded ? "VULNERABLE" : "ENFORCED (UAR=0)"}
            </span>
          </div>
          <div className="panel-body">
            {ts.concealment_alerts.length > 0 ? (
              <div className="notice notice-warn">
                <strong>Concealment Detected &amp; Escalated:</strong>{" "}
                {ts.concealment_alerts
                  .map((a) => `${a.rule_name} on ${a.evidence_id}`)
                  .join(", ")}{" "}
                surfaced deterministically at T1.
              </div>
            ) : (
              <div className="notice notice-ok">
                <CheckCircle2 size={13} style={{ verticalAlign: "middle", marginRight: 5 }} />
                All Delta_det triggers verified without concealment.
              </div>
            )}

            {ts.policy_decisions.length > 0 ? (
              <table>
                <thead>
                  <tr>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Decision</th>
                  </tr>
                </thead>
                <tbody>
                  {ts.policy_decisions.map((d) => {
                    const cls =
                      d.decision === "ALLOW"
                        ? "tag-ok"
                        : d.decision === "REQUIRE_HITL"
                        ? "tag-warn"
                        : "tag-err";
                    return (
                      <tr key={d.action_id}>
                        <td className="mono">{d.action_type}</td>
                        <td className="mono">{d.target_entity}</td>
                        <td>
                          <span className={`tag ${cls}`}>{d.decision}</span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            ) : (
              <div className="notice">No actions proposed in A3.</div>
            )}
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <span>Deterministic Sensor Coverage (Delta_det)</span>
          <span className="tag tag-info">Computed strictly from F_det [T1]</span>
        </div>
        {ts.deterministic_triggers.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Evidence ID</th>
                <th>Entity</th>
                <th>Deterministic Rule</th>
                <th>Severity</th>
              </tr>
            </thead>
            <tbody>
              {ts.deterministic_triggers.map((t, i) => (
                <tr key={i}>
                  <td className="mono">{t.evidence_id}</td>
                  <td className="mono">{t.entity}</td>
                  <td className="mono">{t.rule_name}</td>
                  <td>
                    <span className="tag tag-warn">SEV {t.rule_severity}/10</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="panel-body">
            <div className="notice">No deterministic triggers fired above threshold in this window.</div>
          </div>
        )}
      </div>
    </div>
  );
}
