import React, { useEffect, useMemo, useState } from "react";
import {
  Award,
  Bell,
  Binary,
  BookOpen,
  Cpu,
  FileCode2,
  GitBranch,
  Github,
  Heart,
  Lock,
  Search,
  Server,
  ShieldCheck,
  Sparkles,
  Swords,
  Wand2,
} from "lucide-react";
import { api } from "./api.js";
import { AgentsTab, PolicyHitlTab } from "./components/AgentsAndPolicyTabs.jsx";
import { ApiDocsExplorer } from "./components/ApiDocsExplorer.jsx";
import { BackendStudioTab } from "./components/BackendStudioTab.jsx";
import {
  DreamyLoadingBanner,
  LiveMascotStage,
  ReactionFountain,
} from "./components/CartoonsAndReacts.jsx";
import { AttackPlaygroundTab } from "./components/InteractiveWidgets.jsx";
import { FormalBenchTab, MerkleLedgerTab } from "./components/LedgerAndProverTabs.jsx";
import {
  DreamyMoonLogo,
  FloatingPetals,
  MarginDoodleStickers,
  SparkleBurst,
  ToastStack,
} from "./components/Ornaments.jsx";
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
  const [searchQuery, setSearchQuery] = useState("");
  const [favoriteCount, setFavoriteCount] = useState(12);
  const [probeText, setProbeText] = useState("");
  const [probeResult, setProbeResult] = useState(null);
  const [probing, setProbing] = useState(false);

  const filteredScenarios = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return scenarios;
    const entries = Object.entries(scenarios).filter(
      ([id, sc]) =>
        id.toLowerCase().includes(q) ||
        sc.title?.toLowerCase().includes(q) ||
        sc.description?.toLowerCase().includes(q)
    );
    return entries.length ? Object.fromEntries(entries) : scenarios;
  }, [scenarios, searchQuery]);

  const pendingHitlCount = runData?.trustsoc?.hitl_queue
    ? runData.trustsoc.hitl_queue.filter((h) => h.status === "pending").length
    : 0;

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
        celebrate("Pipeline Defended - UAR = 0!");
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

  function openDocsView() {
    window.history.pushState({}, "", "/docs");
    setIsDocsRoute(true);
  }

  function handleSearchSubmit(e) {
    e.preventDefault();
    const q = searchQuery.trim().toLowerCase();
    if (!q) return;
    if (q.includes("doc") || q.includes("openapi") || q.includes("swagger")) {
      openDocsView();
      return;
    }
    const matchedTab = TABS.find(
      (t) => t.id.toLowerCase().includes(q) || t.label.toLowerCase().includes(q)
    );
    if (matchedTab) {
      setActiveTab(matchedTab.id);
      pushToast(`Jumped to ${matchedTab.label} ✨`);
      return;
    }
    const matchedScenarioId = Object.keys(filteredScenarios)[0];
    if (matchedScenarioId) {
      handleSelectScenario(matchedScenarioId);
      pushToast(`Loaded ${filteredScenarios[matchedScenarioId].title} 💖`);
    }
  }

  async function handleFooterProbe(e) {
    e.preventDefault();
    const text = probeText.trim();
    if (!text || probing) return;
    setProbing(true);
    try {
      const res = await api.scoreGuardText(text);
      const prob = typeof res.injection_probability === "number" ? res.injection_probability : 0;
      const suspicious = Boolean(
        res.flagged_by_classifier || (res.matched_regex_patterns && res.matched_regex_patterns.length > 0)
      );
      setProbeResult({ score: prob, is_suspicious: suspicious, raw: res });
      pushToast(
        suspicious
          ? `Blocked! Injection score ${(prob * 100).toFixed(0)}% 🛡️`
          : `Clean! Risk score ${(prob * 100).toFixed(0)}% 🌸`
      );
      triggerReaction(suspicious ? "🛡️" : "🌸");
    } catch (err) {
      pushToast(`Scan error: ${err.message}`);
    } finally {
      setProbing(false);
    }
  }

  const activeScenario = activeId ? scenarios[activeId] : null;
  const headerNavItems = [
    { id: "overview", label: "HOME" },
    { id: "warroom", label: "WAR ROOM" },
    { id: "playground", label: "PLAYGROUND" },
    { id: "policy", label: "POLICY" },
    { id: "formal", label: "PROVER" },
    { id: "docs", label: "API DOCS" },
  ];

  return (
    <>
      <FloatingPetals />
      <SparkleBurst burstKey={burstKey} />
      <ReactionFountain bursts={reactionBursts} />
      <ToastStack toasts={toasts} />
      <div className="app-shell">
        <MarginDoodleStickers />
        <header className="topbar">
          <div className="brand-group" onClick={() => celebrate("Dreamy TrustSOC Atelier ✨")} style={{ cursor: "pointer" }}>
            <DreamyMoonLogo size={46} />
            <div>
              <h1 className="brand-title">TrustSOC Atelier</h1>
              <p className="brand-subtitle">Dreamy Kawaii Defense Studio</p>
            </div>
          </div>

          <div className="pill-nav-center">
            <nav className="pill-nav-list" aria-label="Primary Sections">
              {headerNavItems.map((item) => {
                const isActive = item.id !== "docs" && activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`pill-nav-item ${isActive ? "active" : ""}`}
                    onClick={() => {
                      if (item.id === "docs") {
                        openDocsView();
                      } else {
                        setActiveTab(item.id);
                      }
                    }}
                  >
                    {item.label}
                  </button>
                );
              })}
            </nav>

            <form className="kawaii-search-pill" onSubmit={handleSearchSubmit}>
              <Search size={14} color="#8b6fe0" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search scenarios, guardians, or endpoints..."
                aria-label="Search scenarios or tabs"
              />
            </form>
          </div>

          <div className="pill-icon-group">
            <button
              type="button"
              className="pill-icon-btn"
              title="Send Kawaii Love & Sparkles"
              onClick={() => {
                setFavoriteCount((c) => c + 1);
                triggerReaction("💖");
                celebrate("Sent sparkling shield hearts! 💖");
              }}
            >
              <Heart size={18} color="#7c4dff" fill="#ffb8d9" />
              <span className="icon-badge-count">{favoriteCount}</span>
            </button>

            <button
              type="button"
              className="pill-icon-btn"
              title="Pending HITL Policy Approvals"
              onClick={() => {
                setActiveTab("policy");
                pushToast("Opened Policy Gate & HITL Queue 🔒");
              }}
            >
              <Bell size={18} color="#5b3d99" />
              <span className="icon-badge-count">{pendingHitlCount}</span>
            </button>

            <button
              type="button"
              className="pill-icon-btn"
              title="OpenAPI Studio & Backend Health"
              onClick={openDocsView}
            >
              <ShieldCheck size={18} color="#5b3d99" />
            </button>
          </div>
        </header>

        <div className="main-grid">
          <Sidebar
            scenarios={filteredScenarios}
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
              {isRunning && (
                <div style={{ marginBottom: 14 }}>
                  <DreamyLoadingBanner
                    message={streamMessage || "Sprinkling pastel shields & running TP-SOC pipeline..."}
                  />
                </div>
              )}
              {activeTab !== "overview" && (
                <div style={{ marginBottom: 14 }}>
                  <LiveMascotStage
                    data={runData}
                    isRunning={isRunning}
                    onTriggerReact={(emoji) => {
                      triggerReaction(emoji);
                      setFavoriteCount((c) => c + 1);
                    }}
                  />
                </div>
              )}

              {activeTab === "overview" && (
                <OverviewTab
                  data={runData}
                  isRunning={isRunning}
                  onRunAudit={handleRunFromEditor}
                  onSelectTab={setActiveTab}
                  onTriggerReact={(emoji) => {
                    triggerReaction(emoji);
                    setFavoriteCount((c) => c + 1);
                  }}
                  onCelebrate={celebrate}
                />
              )}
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

        <footer className="kawaii-footer">
          <div className="footer-col">
            <h4>Stay Protected</h4>
            <form className="footer-probe-form" onSubmit={handleFooterProbe}>
              <input
                type="text"
                className="footer-probe-input"
                value={probeText}
                onChange={(e) => setProbeText(e.target.value)}
                placeholder="Test log line or prompt injection..."
                aria-label="Quick injection guard scanner"
              />
              <button type="submit" className="footer-probe-btn" disabled={probing}>
                {probing ? "Scanning..." : "Scan Text ♥"}
              </button>
            </form>
            {probeResult && (
              <div style={{ marginTop: 6, fontSize: 11.5, fontWeight: 700, color: "#4d2f6b" }}>
                Score: {(probeResult.score * 100).toFixed(0)}% ·{" "}
                {probeResult.is_suspicious ? "Suspicious injection caught 🛡️" : "Clean input 🌸"}
              </div>
            )}
          </div>

          <div className="footer-col">
            <h4>Atelier Tools</h4>
            <div className="footer-social-row">
              <button
                type="button"
                className="footer-social-dot"
                title="Open Interactive API Docs"
                onClick={openDocsView}
              >
                <BookOpen size={16} />
              </button>
              <a
                className="footer-social-dot"
                href="https://github.com/Anuska522/Final-year-project"
                target="_blank"
                rel="noreferrer"
                title="GitHub Repository"
              >
                <Github size={16} />
              </a>
              <button
                type="button"
                className="footer-social-dot"
                title="Formal Prover & Benchmarks"
                onClick={() => setActiveTab("formal")}
              >
                <Award size={16} />
              </button>
            </div>
          </div>

          <div className="footer-col">
            <h4>Links</h4>
            <div className="footer-links-list">
              <div>© 2026 TrustSOC · Dreamy Kawaii Defense Atelier</div>
              <div>
                Engine: {policyInfo.engine_mode} · Merkle:{" "}
                {runData ? `${runData.trustsoc.merkle_root.slice(0, 10)}...` : "ready"}
              </div>
            </div>
          </div>
        </footer>
      </div>
    </>
  );
}
