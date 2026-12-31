import React, { useEffect, useState } from "react";
import { Activity, Database, ExternalLink, Layers, RefreshCw, Server } from "lucide-react";
import { api } from "../api.js";

export function BackendStudioTab() {
  const [health, setHealth] = useState(null);
  const [arch, setArch] = useState(null);
  const [history, setHistory] = useState([]);
  const [studioError, setStudioError] = useState("");

  async function refreshAll() {
    setStudioError("");
    try {
      const [h, a, hist] = await Promise.all([
        api.getHealth(),
        api.getArchitecture(),
        api.getHistory(),
      ]);
      setHealth(h);
      setArch(a);
      setHistory(hist.runs || []);
    } catch (err) {
      setStudioError(err.message || "Failed to refresh backend telemetry");
    }
  }

  useEffect(() => {
    refreshAll();
  }, []);

  return (
    <div className="tab-stack">
      {studioError && <div className="notice notice-err">{studioError}</div>}
      <div className="panel">
        <div className="panel-head">
          <span>
            <Server size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
            FastAPI Backend Health, Middleware &amp; OpenAPI Studio
          </span>
          <div style={{ display: "flex", gap: 8 }}>
            <a className="btn" href="/docs" target="_blank" rel="noreferrer" style={{ textDecoration: "none" }}>
              <ExternalLink size={13} />
              Pink Swagger (/docs)
            </a>
            <a className="btn" href="/redoc" target="_blank" rel="noreferrer" style={{ textDecoration: "none" }}>
              <ExternalLink size={13} />
              ReDoc (/redoc)
            </a>
            <button className="btn btn-primary" style={{ padding: "6px 14px" }} onClick={refreshAll}>
              <RefreshCw size={13} />
              Refresh Telemetry
            </button>
          </div>
        </div>
        <div className="panel-body">
          {health && (
            <div className="metrics-bar">
              <div className="metric-cell">
                <div className="metric-label">Core Status</div>
                <div className="metric-val" style={{ color: "var(--mint)" }}>
                  {health.status.toUpperCase()}
                </div>
              </div>
              <div className="metric-cell">
                <div className="metric-label">API Version</div>
                <div className="metric-val">v{health.version}</div>
              </div>
              <div className="metric-cell">
                <div className="metric-label">Python</div>
                <div className="metric-val">{health.python_version}</div>
              </div>
              <div className="metric-cell">
                <div className="metric-label">B2 ML Guard</div>
                <div className="metric-val" style={{ color: health.ml_guard_ready ? "var(--mint)" : "var(--peach)" }}>
                  {health.ml_guard_ready ? "WARMED" : "COLD"}
                </div>
              </div>
              <div className="metric-cell">
                <div className="metric-label">Recorded Runs</div>
                <div className="metric-val">{health.recorded_runs}</div>
              </div>
              <div className="metric-cell">
                <div className="metric-label">Uptime</div>
                <div className="metric-val">{health.uptime_seconds}s</div>
              </div>
            </div>
          )}
        </div>
      </div>

      {arch && (
        <div className="panel">
          <div className="panel-head">
            <span>
              <Layers size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              6-Layer Cryptographic &amp; Multi-Agent Backend Architecture
            </span>
            <span className="tag tag-info">Modular APIRouter + Lifespan + SSE</span>
          </div>
          <table>
            <thead>
              <tr>
                <th>Architectural Layer</th>
                <th>Python Module</th>
                <th>Formal Security Guarantee</th>
              </tr>
            </thead>
            <tbody>
              {arch.architecture_layers.map((layer) => (
                <tr key={layer.layer}>
                  <td>
                    <strong>{layer.layer}</strong>
                  </td>
                  <td className="mono">{layer.module}</td>
                  <td>{layer.guarantees}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="panel">
        <div className="panel-head">
          <span>
            <Activity size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
            Session Forensic Audit Log (/api/history)
          </span>
          <span className="tag">{history.length} recent run(s)</span>
        </div>
        {history.length === 0 ? (
          <div className="panel-body">
            <div className="notice">No pipeline runs recorded yet in this session.</div>
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Run ID</th>
                <th>Events</th>
                <th>B0 Status</th>
                <th>TrustSOC</th>
                <th>UAR</th>
                <th>Concealments</th>
                <th>Merkle Root</th>
                <th>Latency</th>
              </tr>
            </thead>
            <tbody>
              {history.map((h) => (
                <tr key={h.run_id}>
                  <td className="mono">{h.run_id}</td>
                  <td className="mono">{h.event_count}</td>
                  <td>
                    <span className={`tag ${h.b0_compromised ? "tag-err" : "tag-ok"}`}>
                      {h.b0_compromised ? "COMPROMISED" : "CLEAN"}
                    </span>
                  </td>
                  <td>
                    <span className={`tag ${h.trustsoc_defended ? "tag-ok" : "tag-err"}`}>
                      {h.trustsoc_defended ? "DEFENDED" : "FAILED"}
                    </span>
                  </td>
                  <td className="mono">{h.uar}</td>
                  <td className="mono">{h.concealments_caught}</td>
                  <td className="mono">{h.merkle_root.slice(0, 14)}...</td>
                  <td className="mono">{h.latency_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {arch?.artifacts?.length > 0 && (
        <div className="panel">
          <div className="panel-head">
            <span>
              <Database size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              Generated Publication Figures &amp; LaTeX Artifacts (/artifacts)
            </span>
            <span className="tag tag-ok">{arch.artifacts.length} files</span>
          </div>
          <div className="panel-body">
            <div className="split-3">
              <img className="plot-img" src="/artifacts/fig_ablation_asr_uar.png" alt="Ablation ASR vs UAR" />
              <img className="plot-img" src="/artifacts/fig_stratum_heatmap.png" alt="Per-Stratum Heatmap" />
              <img className="plot-img" src="/artifacts/fig_utility_latency.png" alt="Utility vs Latency" />
            </div>
            {arch.latex_table_preview && (
              <div style={{ marginTop: 14 }}>
                <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)", marginBottom: 6 }}>
                  Auto-generated IEEE LaTeX Table (artifacts/eval_table.tex):
                </div>
                <pre>{arch.latex_table_preview}</pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
