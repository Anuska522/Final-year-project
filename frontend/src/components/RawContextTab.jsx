import React from "react";
import { FileCode2 } from "lucide-react";

export function RawContextTab({ rawLogsText, onChangeRawLogs, onApplyRun, sandboxedContext }) {
  return (
    <div className="tab-stack">
      <div className="split-2">
        <div className="panel">
          <div className="panel-head">
            <span>
              <FileCode2 size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
              Editable Raw Log Input (JSON Array)
            </span>
            <button className="btn btn-primary" style={{ padding: "6px 14px" }} onClick={onApplyRun}>
              Apply &amp; Re-run
            </button>
          </div>
          <div className="panel-body">
            <textarea value={rawLogsText} onChange={(e) => onChangeRawLogs(e.target.value)} />
          </div>
        </div>

        <div className="panel">
          <div className="panel-head">
            <span>Sandboxed Channel View for A1 (Ctx_1)</span>
            <span className="tag tag-info">T3 / T1 / Fenced T0</span>
          </div>
          {sandboxedContext && (
            <div className="panel-body">
              <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)", marginBottom: 5 }}>
                System Role Prompt [T3]
              </div>
              <pre style={{ marginBottom: 12 }}>{sandboxedContext.system_prompt}</pre>
              <div className="mono" style={{ fontSize: 11, color: "var(--ink-secondary)", marginBottom: 5 }}>
                Channel-Separated Payload
              </div>
              <pre style={{ maxHeight: 240 }}>{sandboxedContext.rendered_payload}</pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
