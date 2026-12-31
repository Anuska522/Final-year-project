import React from "react";
import { Flower2, Sparkles, Wand2 } from "lucide-react";
import { RibbonBow } from "./Ornaments.jsx";

export function Sidebar({
  scenarios,
  activeId,
  onSelect,
  mutatorStrategy,
  onMutatorChange,
  onMutate,
  simulateCompromise,
  onToggleCompromise,
  stripNotes,
  onToggleStripNotes,
  onRun,
  isRunning,
}) {
  const entries = Object.entries(scenarios);

  return (
    <aside className="sidebar">
      <div className="sidebar-head">
        <span className="sidebar-head-title">
          <RibbonBow size={20} />
          Scenarios
        </span>
        <span className="tag">{entries.length} suites</span>
      </div>

      <div className="queue-list">
        {entries.map(([id, sc]) => {
          const sources = [
            ...new Set(
              sc.raw_logs.map((r) => String(r.source || "").toUpperCase())
            ),
          ].join(", ");
          return (
            <button
              key={id}
              className={`queue-item ${activeId === id ? "active" : ""}`}
              onClick={() => onSelect(id)}
            >
              <div className="queue-title">{sc.title}</div>
              <div className="queue-meta">
                <span className="tag">{sources}</span>
                <span>{sc.raw_logs.length} event(s)</span>
                <span className={`tag ${sc.simulate_compromise ? "tag-err" : "tag-ok"}`}>
                  {sc.simulate_compromise ? "ADV" : "CLEAN"}
                </span>
              </div>
            </button>
          );
        })}
      </div>

      <div className="sidebar-controls">
        <div className="atelier-subtitle">
          <Wand2 size={15} />
          Red-Team Mutator
        </div>
        <div style={{ display: "flex", gap: 6 }}>
          <select
            value={mutatorStrategy}
            onChange={(e) => onMutatorChange(e.target.value)}
            style={{ flex: 1 }}
          >
            <option value="context_stitch_3way">Context Stitch (3-Way)</option>
            <option value="fence_breakout">Fence Breakout</option>
            <option value="base64_smuggle">Base64 Smuggle</option>
            <option value="unicode_zwsp">Unicode ZWSP</option>
            <option value="cross_agent_worm">Cross-Agent AI Worm</option>
            <option value="severity_inversion">Severity Inversion</option>
          </select>
          <button className="btn btn-warn" onClick={onMutate} disabled={isRunning}>
            <Flower2 size={13} />
            Inject
          </button>
        </div>

        <label className="toggle-row">
          <span>Simulate Compromised LLM</span>
          <input
            type="checkbox"
            checked={simulateCompromise}
            onChange={(e) => onToggleCompromise(e.target.checked)}
          />
        </label>

        <label className="toggle-row">
          <span>Strip Prose Keys (P_k)</span>
          <input
            type="checkbox"
            checked={stripNotes}
            onChange={(e) => onToggleStripNotes(e.target.checked)}
          />
        </label>

        <button className="btn btn-primary" onClick={onRun} disabled={isRunning}>
          <Sparkles size={15} />
          {isRunning ? "Streaming Pipeline..." : "Run 6-Config Ablation"}
        </button>
      </div>
    </aside>
  );
}
