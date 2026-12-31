import React, { useMemo, useState } from "react";
import { GitBranch } from "lucide-react";

const NODE_COLORS = {
  T0: { stroke: "#e64980", fill: "#ffe9f1", text: "#b81d50" },
  T1: { stroke: "#e88b2e", fill: "#fff4e6", text: "#b55e0d" },
  T2: { stroke: "#28a972", fill: "#eafaf2", text: "#167a4f" },
  T3: { stroke: "#9b4dca", fill: "#f7ecff", text: "#7e22ce" },
};

export function ProvenanceDagTab({ dag }) {
  const [selectedNode, setSelectedNode] = useState(null);
  const [showMermaid, setShowMermaid] = useState(false);
  const [showDot, setShowDot] = useState(false);

  const layout = useMemo(() => {
    if (!dag) return null;
    const byLayer = {};
    dag.nodes.forEach((n) => {
      if (!byLayer[n.layer]) byLayer[n.layer] = [];
      byLayer[n.layer].push(n);
    });
    const layers = Object.keys(byLayer)
      .map(Number)
      .sort((a, b) => a - b);
    const maxPerLayer = Math.max(1, ...layers.map((l) => byLayer[l].length));
    const colW = 215;
    const rowH = 74;
    const padX = 24;
    const padY = 24;
    const svgW = Math.max(920, layers.length * colW + padX * 2);
    const svgH = Math.max(300, maxPerLayer * rowH + padY * 2);

    const pos = {};
    layers.forEach((l, li) => {
      const list = byLayer[l];
      const totalH = list.length * rowH;
      const startY = (svgH - totalH) / 2 + 12;
      list.forEach((n, ni) => {
        pos[n.node_id] = { x: padX + li * colW, y: startY + ni * rowH, w: 176, h: 48 };
      });
    });
    return { svgW, svgH, pos };
  }, [dag]);

  if (!dag || !layout) return null;

  return (
    <div className="tab-stack">
      <div className="panel">
        <div className="panel-head">
          <span>
            <GitBranch size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
            Information-Flow Provenance &amp; Taint Non-Interference DAG (NetworkX)
          </span>
          <span className={`tag ${dag.non_interference_holds ? "tag-ok" : "tag-err"}`}>
            {dag.node_count} nodes / {dag.edge_count} edges / {dag.is_dag ? "ACYCLIC" : "CYCLE"}
          </span>
        </div>
        <div className="panel-body">
          <div className={`notice ${dag.non_interference_holds ? "notice-ok" : "notice-err"}`}>
            <strong>Non-Interference Graph Certificate:</strong>{" "}
            {dag.non_interference_holds
              ? "0 unmediated directed paths from untrusted T0 nodes to permitted ALLOW / REQUIRE_HITL actions."
              : "Taint leak path detected!"}
          </div>

          <div className="svg-wrap">
            <svg width={layout.svgW} height={layout.svgH} viewBox={`0 0 ${layout.svgW} ${layout.svgH}`}>
              <defs>
                <marker id="arrowRose" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#cf8da7" />
                </marker>
                <marker id="arrowRed" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
                  <path d="M0,0 L0,6 L7,3 z" fill="#e64980" />
                </marker>
              </defs>

              {dag.edges.map((e, idx) => {
                const s = layout.pos[e.source];
                const t = layout.pos[e.target];
                if (!s || !t) return null;
                const x1 = s.x + s.w;
                const y1 = s.y + s.h / 2;
                const x2 = t.x;
                const y2 = t.y + t.h / 2;
                const cx = (x1 + x2) / 2;
                return (
                  <path
                    key={idx}
                    d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                    fill="none"
                    className={e.blocked_taint_flow ? "flow-dash" : undefined}
                    stroke={e.blocked_taint_flow ? "#e64980" : "#cf8da7"}
                    strokeWidth="2"
                    markerEnd={`url(#${e.blocked_taint_flow ? "arrowRed" : "arrowRose"})`}
                  />
                );
              })}

              {dag.nodes.map((n) => {
                const p = layout.pos[n.node_id];
                const c = NODE_COLORS[n.integrity] || NODE_COLORS.T1;
                const shortLbl = n.label.length > 23 ? `${n.label.slice(0, 21)}..` : n.label;
                return (
                  <g
                    key={n.node_id}
                    className="dag-node"
                    onClick={() => setSelectedNode(n)}
                  >
                    <rect
                      x={p.x}
                      y={p.y}
                      width={p.w}
                      height={p.h}
                      rx="13"
                      fill={c.fill}
                      stroke={c.stroke}
                      strokeWidth="1.6"
                    />
                    <text
                      x={p.x + 10}
                      y={p.y + 19}
                      fill="#47142e"
                      fontFamily="Nunito, sans-serif"
                      fontSize="11"
                      fontWeight="700"
                    >
                      {shortLbl}
                    </text>
                    <text
                      x={p.x + 10}
                      y={p.y + 36}
                      fill={c.text}
                      fontFamily="Nunito, sans-serif"
                      fontSize="9.8"
                      fontWeight="700"
                    >
                      [{n.integrity}] {n.kind}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="notice" style={{ marginTop: 12 }}>
            {selectedNode ? (
              <>
                <strong>{selectedNode.label}</strong>{" "}
                <span className="tag">{selectedNode.integrity}</span>{" "}
                <span className="tag">{selectedNode.kind}</span> &bull;{" "}
                <code>{selectedNode.node_id}</code> &bull; metadata:{" "}
                <code>{JSON.stringify(selectedNode.metadata)}</code>
              </>
            ) : (
              "Click any rose-quartz node in the Provenance DAG above to inspect its integrity label and metadata."
            )}
          </div>

          <div style={{ display: "flex", gap: 10 }}>
            <button className="btn" onClick={() => setShowMermaid((v) => !v)}>
              {showMermaid ? "Hide" : "Show"} Mermaid Source
            </button>
            <button className="btn" onClick={() => setShowDot((v) => !v)}>
              {showDot ? "Hide" : "Show"} Graphviz DOT Source
            </button>
          </div>

          {showMermaid && <pre style={{ marginTop: 10 }}>{dag.mermaid_diagram}</pre>}
          {showDot && <pre style={{ marginTop: 10 }}>{dag.dot_diagram}</pre>}
        </div>
      </div>
    </div>
  );
}
