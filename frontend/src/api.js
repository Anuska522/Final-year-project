/* Typed fetch & SSE streaming client for TrustSOC FastAPI backend */

async function jsonRequest(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { detail: text };
    }
  }
  if (!res.ok) {
    throw new Error(data?.detail || data?.message || `HTTP ${res.status}`);
  }
  return data;
}

export const api = {
  getScenarios: () => jsonRequest("/api/scenarios"),
  getPolicy: () => jsonRequest("/api/policy"),
  getHealth: () => jsonRequest("/api/health"),
  getHistory: () => jsonRequest("/api/history"),
  getHitlQueue: () => jsonRequest("/api/hitl"),
  getArchitecture: () => jsonRequest("/api/system/architecture"),
  getFormalVerify: () => jsonRequest("/api/formal_verify"),
  getPublicationBenchmark: () => jsonRequest("/api/benchmark/publication"),
  mutateLogs: (raw_logs, strategy) =>
    jsonRequest("/api/mutate", {
      method: "POST",
      body: JSON.stringify({ raw_logs, strategy }),
    }),
  tamperDemo: (raw_logs) =>
    jsonRequest("/api/tamper_demo", {
      method: "POST",
      body: JSON.stringify({ raw_logs }),
    }),
  resolveHitl: (actionId, body) =>
    jsonRequest(`/api/hitl/${encodeURIComponent(actionId)}/resolve`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  runBenchmark: (per_stratum, repeats, seed = 42) =>
    jsonRequest("/api/benchmark", {
      method: "POST",
      body: JSON.stringify({ per_stratum, repeats, seed }),
    }),
  simulatePolicy: (payload) =>
    jsonRequest("/api/policy/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  scoreGuardText: (text) =>
    jsonRequest("/api/guard_score", {
      method: "POST",
      body: JSON.stringify({ text }),
    }),
  async streamCompare(payload, onStep) {
    const res = await fetch("/api/stream/compare", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      const errText = await res.text();
      let detail = `HTTP ${res.status}`;
      try {
        detail = JSON.parse(errText)?.detail || detail;
      } catch {
        if (errText) detail = errText;
      }
      throw new Error(detail);
    }
    if (!res.body) {
      return jsonRequest("/api/compare", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let finalResult = null;

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split("\n\n");
      buffer = blocks.pop() || "";
      for (const block of blocks) {
        const dataLine = block
          .split("\n")
          .find((l) => l.startsWith("data: "));
        if (!dataLine) continue;
        const parsed = JSON.parse(dataLine.slice(6));
        if (parsed.step === "error") {
          throw new Error(parsed.message || "Pipeline stream error");
        }
        onStep?.(parsed);
        if (parsed.step === "complete") {
          finalResult = parsed.payload;
        }
      }
    }
    if (!finalResult) {
      return jsonRequest("/api/compare", {
        method: "POST",
        body: JSON.stringify(payload),
      });
    }
    return finalResult;
  },
};
