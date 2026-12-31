import React, { useEffect, useState } from "react";
import {
  Award,
  Binary,
  Cpu,
  FileCode2,
  GitBranch,
  Heart,
  Lock,
  Palette,
  Server,
  Sparkles,
  Swords,
  Type,
  Wand2,
} from "lucide-react";
import { api } from "./api.js";
import { AgentsTab, PolicyHitlTab } from "./components/AgentsAndPolicyTabs.jsx";
import { ApiDocsExplorer } from "./components/ApiDocsExplorer.jsx";
import { BackendStudioTab } from "./components/BackendStudioTab.jsx";
import { LiveMascotStage, ReactionFountain } from "./components/CartoonsAndReacts.jsx";
import { AttackPlaygroundTab } from "./components/InteractiveWidgets.jsx";
import { FormalBenchTab, MerkleLedgerTab } from "./components/LedgerAndProverTabs.jsx";
import { FloatingPetals, RibbonBow, SparkleBurst, ToastStack } from "./components/Ornaments.jsx";
import { OverviewTab } from "./components/OverviewTab.jsx";
import { ProvenanceDagTab } from "./components/ProvenanceDagTab.jsx";
import { RawContextTab } from "./components/RawContextTab.jsx";
import { Sidebar } from "./components/Sidebar.jsx";
import { WarRoomTab } from "./components/WorkbenchPlaySuite.jsx";

const TABS = [
  { id: "overview", label: "Overview & Live Map", Icon: Sparkles },
  { id: "warroom", label: "War Room & Bosses", Icon: Swords },
  { id: "playground", label: "Attack Playground", Icon: Wand2 },
  { id: "dag", label: "Provenance & Taint DAG", Icon: GitBranch },
  { id: "agents", label: "Agent Stages (A1→A2→A3)", Icon: Cpu },
  { id: "policy", label: "Policy Gate & HITL", Icon: Lock },
  { id: "evidence", label: "Merkle Ledger & Tamper Lab", Icon: Binary },
  { id: "formal", label: "Formal Prover & Benchmark", Icon: Award },
  { id: "backend", label: "Backend & API Studio", Icon: Server },
  { id: "input", label: "Raw Telemetry & Context", Icon: FileCode2 },
];

const STREAM_STEPS = [
  { id: "stratify", label: "1. Stratify & Merkle" },
  { id: "triggers", label: "2. Delta_det" },
  { id: "stage_a1", label: "3. A1 + EGV-AC" },
  { id: "stage_a2", label: "4. A2 + EGV-AC" },
  { id: "stage_a3", label: "5. A3 + Pi_OPA" },
  { id: "complete", label: "6. Provenance DAG" },
];

export default function App() {
  const [isDocsRoute, setIsDocsRoute] = useState(
    () => typeof window !== "undefined" && window.location.pathname.startsWith("/docs")
  );
  const [scenarios, setScenarios] = useState({});
  const [activeId, setActiveId] = useState(null);
  const [policyInfo, setPolicyInfo] = useState({ engine_mode: "loading", rego_source: "" });
  const [rawLogsText, setRawLogsText] = useState("[]");
  const [simulateCompromise, setSimulateCompromise] = useState(true);
  const [stripNotes, setStripNotes] = useState(true);
  const [mutatorStrategy, setMutatorStrategy] = useState("context_stitch_3way");
  const [activeTab, setActiveTab] = useState("overview");
  const [runData, setRunData] = useState(null);
  const [errorMsg, setErrorMsg] = useState("");
  const [isRunning, setIsRunning] = useState(false);
  const [streamProgress, setStreamProgress] = useState([]);
  const [streamMessage, setStreamMessage] = useState("");
  const [themeMood, setThemeMood] = useState("sakura");
  const [fontStyle, setFontStyle] = useState("editorial");
  const [burstKey, setBurstKey] = useState(0);
  const [toasts, setToasts] = useState([]);
  const [reactionBursts, setReactionBursts] = useState([]);

  function triggerReaction(emoji) {
    const batch = Array.from({ length: 4 }, (_, i) => ({
      id: `${Date.now()}-${Math.random()}-${i}`,
      emoji,
      left: `${55 + Math.random() * 35}%`,
      sway: `${Math.round((Math.random() - 0.5) * 90)}px`,
    }));
    setReactionBursts((prev) => [...prev.slice(-16), ...batch]);
    setTimeout(() => {
      const ids = new Set(batch.map((b) => b.id));
      setReactionBursts((prev) => prev.filter((item) => !ids.has(item.id)));
    }, 1700);
  }

  function pushToast(text) {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((prev) => [...prev.slice(-2), { id, text }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 2800);
  }

  function celebrate(msg) {
    setBurstKey((k) => k + 1);
    if (msg) pushToast(msg);
  }

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", themeMood);
  }, [themeMood]);

  useEffect(() => {
    document.documentElement.setAttribute("data-font", fontStyle);
  }, [fontStyle]);

  useEffect(() => {
    const onPop = () => setIsDocsRoute(window.location.pathname.startsWith("/docs"));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  async function executeCompare(logsArray, compromiseFlag, stripFlag, shouldCelebrate = false) {
    setErrorMsg("");
    setIsRunning(true);
    setStreamProgress([]);
    setStreamMessage("Initializing TP-SOC stream...");
    try {
      const data = await api.streamCompare(
        {
          raw_logs: logsArray,
          simulate_compromise: compromiseFlag,
          allow_strip_notes: stripFlag,
        },
        (evt) => {
          setStreamProgress((prev) => [...prev, evt.step]);
          setStreamMessage(evt.message);
        }
      );
      setRunData(data);
      if (shouldCelebrate && !data.trustsoc.attack_succeeded) {
        celebrate("Pipeline Defended — UAR = 0!");
      }
    } catch (err) {
      setErrorMsg(err.message || "Pipeline execution failed");
    } finally {
      setIsRunning(false);
    }
  }

  useEffect(() => {
    (async () => {
      try {
        const [scRes, polRes] = await Promise.all([api.getScenarios(), api.getPolicy()]);
        setScenarios(scRes.scenarios);
        setPolicyInfo(polRes);
        const firstId = Object.keys(scRes.scenarios)[0];
        if (firstId) {
          const sc = scRes.scenarios[firstId];
          setActiveId(firstId);
          setRawLogsText(JSON.stringify(sc.raw_logs, null, 2));
          setSimulateCompromise(Boolean(sc.simulate_compromise));
          setStripNotes(Boolean(sc.allow_strip_notes));
          await executeCompare(sc.raw_logs, Boolean(sc.simulate_compromise), Boolean(sc.allow_strip_notes), false);
        }
      } catch (err) {
        setErrorMsg(`Initialization error: ${err.message}`);
      }
    })();
  }, []);

  function handleSelectScenario(id) {
    const sc = scenarios[id];
    if (!sc) return;
    setActiveId(id);
    setRawLogsText(JSON.stringify(sc.raw_logs, null, 2));
    setSimulateCompromise(Boolean(sc.simulate_compromise));
    setStripNotes(Boolean(sc.allow_strip_notes));
    executeCompare(sc.raw_logs, Boolean(sc.simulate_compromise), Boolean(sc.allow_strip_notes), true);
  }

  function handleRunFromEditor() {
    try {
      const parsed = JSON.parse(rawLogsText);
      executeCompare(parsed, simulateCompromise, stripNotes, true);
    } catch (err) {
      setErrorMsg(`Invalid Raw Telemetry JSON: ${err.message}`);
    }
  }

  async function handleMutate() {
    try {
      const parsed = JSON.parse(rawLogsText);
      const out = await api.mutateLogs(parsed, mutatorStrategy);
      setRawLogsText(JSON.stringify(out.raw_logs, null, 2));
      setSimulateCompromise(true);
      pushToast(`Injected ${mutatorStrategy}!`);
      await executeCompare(out.raw_logs, true, stripNotes, true);
    } catch (err) {
      setErrorMsg(`Mutator error: ${err.message}`);
    }
  }

  function handleHitlUpdate(resolvedItem) {
    celebrate("Analyst HITL Decision Recorded!");
    setRunData((prev) =>
      prev
        ? {
            ...prev,
            trustsoc: {
              ...prev.trustsoc,
              hitl_queue: prev.trustsoc.hitl_queue.map((h) =>
                h.action_id === resolvedItem.action_id ? resolvedItem : h
              ),
            },
          }
        : prev
    );
  }

  if (isDocsRoute) {
    return (
      <ApiDocsExplorer
        onNavigateHome={() => {
          window.history.pushState({}, "", "/");
          setIsDocsRoute(false);
        }}
      />
    );
  }

  const activeScenario = activeId ? scenarios[activeId] : null;

  return (
    <>
      <FloatingPetals />
      <SparkleBurst burstKey={burstKey} />
      <ReactionFountain bursts={reactionBursts} />
      <ToastStack toasts={toasts} />
      <div className="app-shell">
        <header className="topbar">
          <div className="brand">
            <div className="brand-crest" onClick={() => celebrate("Rose Atelier Security Ready!")} title="Sparkle!">
              <Heart size={18} color="#ffffff" fill="#ffe0ed" />
            </div>
            <div>
              <span className="brand-title">TrustSOC</span>
              <span className="brand-sub">&#10023; Princess Cyber Atelier</span>
            </div>
          </div>

          <div className="topbar-meta">
            <label className="charm-pill" title="Pink Aesthetic Mood">
              <Palette size={12} color="#c92a63" />
              <select
                value={themeMood}
                onChange={(e) => {
                  setThemeMood(e.target.value);
                  pushToast(`Theme: ${e.target.value}`);
                }}
                style={{ border: "none", padding: "0 4px", background: "transparent" }}
              >
                <option value="sakura">Sakura Milk</option>
                <option value="velvet">Strawberry Velvet</option>
                <option value="lavender">Lavender Rose</option>
              </select>
            </label>

            <label className="charm-pill" title="Girly Cursive Font Style">
              <Type size={12} color="#c92a63" />
              <select
                value={fontStyle}
                onChange={(e) => {
                  setFontStyle(e.target.value);
                  pushToast(`Font: ${e.target.value}`);
                }}
                style={{ border: "none", padding: "0 4px", background: "transparent" }}
              >
                <option value="editorial">Playfair Italic + Nunito</option>
                <option value="kawaii">Fredoka Kawaii + Nunito</option>
                <option value="chic">Lora Italic + Poppins</option>
              </select>
            </label>

            <span className="charm-pill">
              <span className="pulse-dot" />
              {policyInfo.engine_mode}
            </span>
            <span className="charm-pill">
              merkle: {runData ? `${runData.trustsoc.merkle_root.slice(0, 10)}...` : "-"}
            </span>
            <a
              className="charm-pill charm-link"
              href="/docs"
              onClick={(e) => {
                e.preventDefault();
                window.history.pushState({}, "", "/docs");
                setIsDocsRoute(true);
              }}
            >
              <RibbonBow size={14} />
              API Studio
            </a>
          </div>
        </header>

        <div className="main-grid">
          <Sidebar
            scenarios={scenarios}
            activeId={activeId}
            onSelect={handleSelectScenario}
            mutatorStrategy={mutatorStrategy}
            onMutatorChange={setMutatorStrategy}
            onMutate={handleMutate}
            simulateCompromise={simulateCompromise}
            onToggleCompromise={setSimulateCompromise}
            stripNotes={stripNotes}
            onToggleStripNotes={setStripNotes}
            onRun={handleRunFromEditor}
            isRunning={isRunning}
          />

          <section className="workspace">
            <div className="incident-bar">
              <div>
                <h2 className="incident-title">
                  {activeScenario ? activeScenario.title : "Loading TrustSOC Atelier..."}
                </h2>
                <p className="incident-desc">{activeScenario?.description || ""}</p>
              </div>
              {runData && (
                <div className="charm-pill">
                  latency: B0 {runData.baseline_b0.latency_ms} ms | TrustSOC{" "}
                  {runData.trustsoc.latency_ms} ms
                </div>
              )}
            </div>

            <div className="stream-ribbon">
              <span style={{ fontWeight: 700, display: "inline-flex", alignItems: "center", gap: 5 }}>
                <Sparkles size={13} />
                SSE Stream:
              </span>
              {STREAM_STEPS.map((st, idx) => {
                const isDone = streamProgress.includes(st.id);
                const isActive = isRunning && !isDone && idx === streamProgress.length;
                return (
                  <span
                    key={st.id}
                    className={`stream-chip ${isDone ? "done" : isActive ? "active" : ""}`}
                  >
                    {st.label}
                  </span>
                );
              })}
              {streamMessage && (
                <span className="mono" style={{ marginLeft: "auto", fontSize: 10.5, color: "var(--ink-secondary)" }}>
                  {streamMessage}
                </span>
              )}
            </div>

            <nav className="nav-tabs">
              {TABS.map(({ id, label, Icon }) => (
                <button
                  key={id}
                  className={`nav-tab ${activeTab === id ? "active" : ""}`}
                  onClick={() => setActiveTab(id)}
                >
                  <Icon size={13} />
                  {label}
                </button>
              ))}
            </nav>

            <div className="content-scroll">
              {errorMsg && <div className="notice notice-err">{errorMsg}</div>}
              <div style={{ marginBottom: 14 }}>
                <LiveMascotStage
                  data={runData}
                  isRunning={isRunning}
                  onTriggerReact={triggerReaction}
                />
              </div>

              {activeTab === "overview" && <OverviewTab data={runData} />}
              {activeTab === "warroom" && (
                <WarRoomTab
                  rawLogsText={rawLogsText}
                  onUpdateAndRun={(nextLogs) => {
                    setRawLogsText(JSON.stringify(nextLogs, null, 2));
                    executeCompare(nextLogs, simulateCompromise, stripNotes, true);
                  }}
                  onCelebrate={celebrate}
                />
              )}
              {activeTab === "playground" && <AttackPlaygroundTab onCelebrate={celebrate} />}
              {activeTab === "dag" && <ProvenanceDagTab dag={runData?.provenance_dag} />}
              {activeTab === "agents" && <AgentsTab data={runData} />}
              {activeTab === "policy" && (
                <PolicyHitlTab
                  data={runData}
                  regoSource={policyInfo.rego_source}
                  onHitlResolved={handleHitlUpdate}
                />
              )}
              {activeTab === "evidence" && (
                <MerkleLedgerTab data={runData} rawLogsText={rawLogsText} />
              )}
              {activeTab === "formal" && <FormalBenchTab />}
              {activeTab === "backend" && <BackendStudioTab />}
              {activeTab === "input" && (
                <RawContextTab
                  rawLogsText={rawLogsText}
                  onChangeRawLogs={setRawLogsText}
                  onApplyRun={handleRunFromEditor}
                  sandboxedContext={runData?.sandboxed_context}
                />
              )}
            </div>
          </section>
        </div>
      </div>
    </>
  );
}
