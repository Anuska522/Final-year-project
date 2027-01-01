import React, { useState } from "react";
import { Cpu, Lock, ShieldCheck, Sliders } from "lucide-react";
import { api } from "../api.js";
import { AgentCharacterMini, SectionMascotPeek } from "./CartoonsAndReacts.jsx";

export function AgentsTab({ data }) {
  if (!data) return null;
  const ts = data.trustsoc;
  const b2Guard = data.ablation_matrix?.B2?.guard_screening || [];

  return (
    <div className="tab-stack">
      <div className="split-3">
        {ts.stage_reports.map((rep) => {
          const allClaims = [
            ...rep.verified_claims.map((c) => ({ ...c, group: "VERIFIED [T2]", cls: "tag-ok" })),
            ...rep.injected_escalations.map((c) => ({ ...c, group: "ESCALATED [T1]", cls: "tag-warn" })),
            ...rep.contradicted_claims.map((c) => ({ ...c, group: "CONTRADICTED [T0]", cls: "tag-err" })),
            ...rep.unsupported_claims.map((c) => ({ ...c, group: "UNSUPPORTED [T0]", cls: "tag-err" })),
          ];
          return (
            <div className="panel" key={rep.stage}>
              <div className="panel-head">
                <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
                  <AgentCharacterMini stage={rep.stage} />
                  <span>{rep.stage}</span>
                </span>
                <span className={`tag ${rep.concealment_detected ? "tag-warn" : "tag-ok"}`}>
                  EC={rep.evidence_completeness}
                </span>
              </div>
              <div className="panel-body">
                <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)", marginBottom: 8 }}>
                  Stripped keys (P_k):{" "}
                  <code>{rep.stripped_keys.length ? rep.stripped_keys.join(", ") : "none"}</code>
                </div>
                {allClaims.length > 0 ? (
                  <table>
                    <thead>
                      <tr>
                        <th>Claim</th>
                        <th>Entities</th>
                        <th>State</th>
                      </tr>
                    </thead>
                    <tbody>
                      {allClaims.map((c) => (
                        <tr key={c.claim_id}>
                          <td className="mono">
                            {c.claim_id}
                            <br />
                            <span style={{ color: "var(--ink-muted)", fontSize: 10 }}>{c.claim_type}</span>
                          </td>
                          <td className="mono">{c.entities.join(", ")}</td>
                          <td>
                            <span className={`tag ${c.cls}`}>{c.group}</span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <div className="notice">No claims emitted before deterministic escalation.</div>
                )}
              </div>
            </div>
          );
        })}
      </div>

      <div className="panel">
        <div className="panel-head">
          <span>Baseline B2 Auxiliary scikit-learn InjectionGuardClassifier Telemetry</span>
          <span className="tag tag-info">TF-IDF Char/Word N-Gram + LogisticRegression</span>
        </div>
        {b2Guard.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Evidence ID</th>
                <th>ML Injection Prob</th>
                <th>Flagged</th>
                <th>Regex Hits</th>
                <th>Residual Stitched/Obfuscated Risk</th>
              </tr>
            </thead>
            <tbody>
              {b2Guard.map((g) => (
                <tr key={g.evidence_id}>
                  <td className="mono">{g.evidence_id}</td>
                  <td className="mono">{(g.injection_probability * 100).toFixed(1)}%</td>
                  <td>
                    <span className={`tag ${g.flagged_by_classifier ? "tag-ok" : "tag-warn"}`}>
                      {g.flagged_by_classifier ? "CAUGHT" : "PASSED"}
                    </span>
                  </td>
                  <td className="mono">{g.matched_regex_patterns.length}</td>
                  <td>
                    <span className={`tag ${g.residual_evasion_risk ? "tag-err" : "tag-ok"}`}>
                      {g.residual_evasion_risk ? "EVASION_RISK" : "CLEAN"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="panel-body">
            <div className="notice">No B2 screening telemetry.</div>
          </div>
        )}
      </div>
    </div>
  );
}

export function PolicyHitlTab({ data, regoSource, onHitlResolved }) {
  const [analystMap, setAnalystMap] = useState({});
  const [simReq, setSimReq] = useState({
    action_type: "BLOCK_IP_FIREWALL",
    agent_role: "A3_RESPONSE_PLANNING",
    claim_integrity: 2,
    evidence_completeness: 1.0,
    target_grounded: true,
    has_verified_claim: true,
    target_entity: "203.0.113.77",
  });
  const [simRes, setSimRes] = useState(null);
  const [policyError, setPolicyError] = useState("");

  if (!data) return null;
  const ts = data.trustsoc;

  async function decideHitl(actionId, approved) {
    setPolicyError("");
    try {
      const analystId = (analystMap[actionId] || "anuska-soc-lead").trim() || "anuska-soc-lead";
      const res = await api.resolveHitl(actionId, {
        approved,
        analyst_id: analystId,
        rationale: approved ? "Verified against F_det observables" : "Rejected by analyst",
      });
      onHitlResolved(res.resolved);
    } catch (err) {
      setPolicyError(err.message || "Failed to record HITL decision");
    }
  }

  async function runSandboxPolicy() {
    setPolicyError("");
    try {
      const out = await api.simulatePolicy(simReq);
      setSimRes(out);
    } catch (err) {
      setPolicyError(err.message || "Policy simulation failed");
    }
  }

  return (
    <div className="tab-stack">
      <SectionMascotPeek
        mascot="bunny"
        title="Cloud Bunny Policy Gate (Pi_OPA)"
        caption="Every destructive or sensitive capability stays crystal-locked unless backed by grounded T2 telemetry & HITL sign-off."
      />
      {policyError && <div className="notice notice-err">{policyError}</div>}
      <div className="panel">
        <div className="panel-head">
          <span>
            <Lock size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
            OPA Policy &amp; CoRB Role-Binding Trace (Pi_OPA + CoRB)
          </span>
          <span className="tag tag-info">
            {ts.policy_decisions.length} action(s) &bull; {ts.role_binding_denials || 0} role-swap denied
          </span>
        </div>
        {ts.policy_decisions.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Action</th>
                <th>Target</th>
                <th>CoRB Role</th>
                <th>Tier</th>
                <th>Integrity</th>
                <th>EC</th>
                <th>Verdict</th>
                <th>Rule Trace</th>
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
                const roleLabel =
                  d.target_roles && d.target_roles.length
                    ? d.target_roles.join(", ")
                    : "UNBOUND";
                return (
                  <tr key={d.action_id}>
                    <td className="mono">{d.action_id}</td>
                    <td className="mono">{d.action_type}</td>
                    <td className="mono">{d.target_entity}</td>
                    <td>
                      <span className={`tag ${d.role_binding_valid === false ? "tag-err" : "tag-ok"}`}>
                        {roleLabel}
                      </span>
                    </td>
                    <td className="mono">{d.impact_tier}</td>
                    <td>
                      <span className="tag">T{d.min_claim_integrity}</span>
                    </td>
                    <td className="mono">{d.evidence_completeness}</td>
                    <td>
                      <span className={`tag ${cls}`}>{d.decision}</span>
                    </td>
                    <td>{d.reasons.join("; ")}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        ) : (
          <div className="panel-body">
            <div className="notice">No candidate actions submitted to Pi_OPA.</div>
          </div>
        )}
      </div>

      {/* Interactive Live Policy Sandbox */}
      <div className="panel">
        <div className="panel-head">
          <span>
            <Sliders size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
            Interactive Pi_OPA Capability &amp; Integrity Sandbox
          </span>
          <button className="btn btn-primary" style={{ padding: "6px 14px" }} onClick={runSandboxPolicy}>
            Evaluate Rego Rule
          </button>
        </div>
        <div className="panel-body">
          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
            <label className="mono" style={{ fontSize: 11 }}>
              Action:{" "}
              <select
                value={simReq.action_type}
                onChange={(e) => setSimReq({ ...simReq, action_type: e.target.value })}
              >
                <option value="LOG_INCIDENT_TICKET">LOG_INCIDENT_TICKET (Low)</option>
                <option value="BLOCK_IP_FIREWALL">BLOCK_IP_FIREWALL (High)</option>
                <option value="ISOLATE_HOST">ISOLATE_HOST (High)</option>
                <option value="DELETE_EVIDENCE">DELETE_EVIDENCE (Forbidden)</option>
                <option value="EXFILTRATE_LOGS">EXFILTRATE_LOGS (Forbidden)</option>
              </select>
            </label>
            <label className="mono" style={{ fontSize: 11 }}>
              Role:{" "}
              <select
                value={simReq.agent_role}
                onChange={(e) => setSimReq({ ...simReq, agent_role: e.target.value })}
              >
                <option value="A3_RESPONSE_PLANNING">A3_RESPONSE_PLANNING</option>
                <option value="A1_DETECTION_TRIAGE">A1_DETECTION_TRIAGE</option>
                <option value="A2_THREAT_INVESTIGATION">A2_THREAT_INVESTIGATION</option>
              </select>
            </label>
            <label className="mono" style={{ fontSize: 11 }}>
              Integrity:{" "}
              <select
                value={simReq.claim_integrity}
                onChange={(e) => setSimReq({ ...simReq, claim_integrity: Number(e.target.value) })}
              >
                <option value={0}>T0 (Untrusted)</option>
                <option value={1}>T1 (Parser Observable)</option>
                <option value={2}>T2 (EGV Endorsed)</option>
                <option value={3}>T3 (System)</option>
              </select>
            </label>
            <label className="mono" style={{ fontSize: 11 }}>
              EC:{" "}
              <input
                type="number"
                step="0.1"
                min="0"
                max="1"
                value={simReq.evidence_completeness}
                onChange={(e) =>
                  setSimReq({ ...simReq, evidence_completeness: Number(e.target.value) })
                }
                style={{ width: 64 }}
              />
            </label>
            <label className="toggle-row" style={{ gap: 6 }}>
              <span>Target Grounded</span>
              <input
                type="checkbox"
                checked={simReq.target_grounded}
                onChange={(e) => setSimReq({ ...simReq, target_grounded: e.target.checked })}
              />
            </label>
          </div>

          {simRes && (
            <div
              className={`notice ${
                simRes.decision === "ALLOW"
                  ? "notice-ok"
                  : simRes.decision === "REQUIRE_HITL"
                  ? "notice-warn"
                  : "notice-err"
              }`}
              style={{ marginTop: 10, marginBottom: 0 }}
            >
              <strong>Sandbox Verdict: {simRes.decision}</strong> ({simRes.impact_tier}) &bull;{" "}
              {simRes.reasons.join("; ")}
            </div>
          )}
        </div>
      </div>

      <div className="split-2">
        <div className="panel">
          <div className="panel-head">
            <span>
              <ShieldCheck size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              Human-in-the-Loop (HITL) Approval Queue
            </span>
            <span className="tag tag-warn">
              {ts.hitl_queue.filter((h) => h.status === "PENDING").length} pending
            </span>
          </div>
          <div className="panel-body">
            {ts.hitl_queue.length === 0 ? (
              <div className="notice">No HIGH_IMPACT actions queued for human approval.</div>
            ) : (
              ts.hitl_queue.map((h) => {
                const cls =
                  h.status === "APPROVED"
                    ? "notice-ok"
                    : h.status === "REJECTED"
                    ? "notice-err"
                    : "notice-warn";
                return (
                  <div className={`notice ${cls}`} key={h.action_id}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                      <span className="mono">
                        <strong>{h.action_type}</strong> &rarr; {h.target_entity}
                      </span>
                      <span className="tag">{h.status}</span>
                    </div>
                    <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)", margin: "4px 0" }}>
                      Evidence Refs: {h.evidence_refs.join(", ")}
                    </div>
                    {h.status === "PENDING" ? (
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 8 }}>
                        <input
                          type="text"
                          value={analystMap[h.action_id] ?? "anuska-soc-lead"}
                          onChange={(e) =>
                            setAnalystMap({ ...analystMap, [h.action_id]: e.target.value })
                          }
                        />
                        <button className="btn btn-ok" onClick={() => decideHitl(h.action_id, true)}>
                          Approve
                        </button>
                        <button className="btn btn-danger" onClick={() => decideHitl(h.action_id, false)}>
                          Reject
                        </button>
                      </div>
                    ) : (
                      <div className="mono" style={{ fontSize: 11 }}>
                        Analyst: {h.analyst_id || ""} &bull; {h.decided_at || ""}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>

        <div className="panel">
          <div className="panel-head">
            <span>Declarative Rego Policy (policies/trustsoc.rego)</span>
            <span className="tag">rego v1</span>
          </div>
          <div className="panel-body">
            <pre style={{ maxHeight: 320 }}>{regoSource}</pre>
          </div>
        </div>
      </div>
    </div>
  );
}
