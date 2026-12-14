"use client";

import { useEffect, useState } from "react";
import {
  AnalyzerPanel,
  type ScanHistoryItem,
} from "@/components/AnalyzerPanel";
import { ArchitectureFooter } from "@/components/ArchitectureFooter";
import {
  Navbar,
  type EngineConnectionState,
} from "@/components/Navbar";
import { TelemetryPanel } from "@/components/TelemetryPanel";
import { analyzeMessage, fetchHealth } from "@/lib/api";
import type { AnalysisResponse, HealthResponse } from "@/types/analysis";

export default function HomePage() {
  const [text, setText] = useState("");
  const [analyzedText, setAnalyzedText] = useState("");
  const [result, setResult] = useState<AnalysisResponse | null>(null);
  const [latencyMs, setLatencyMs] = useState<number | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [isSlowStart, setIsSlowStart] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [activeHistoryId, setActiveHistoryId] = useState<string | null>(null);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [connectionState, setConnectionState] =
    useState<EngineConnectionState>("checking");

  useEffect(() => {
    let active = true;
    const check = async () => {
      try {
        const data = await fetchHealth();
        if (!active) return;
        setHealth(data);
        setConnectionState(data.models_loaded ? "online" : "warming");
      } catch {
        if (!active) return;
        setConnectionState("offline");
      }
    };
    check();
    return () => {
      active = false;
    };
  }, []);

  const handleAnalyze = async () => {
    setError(null);
    setIsLoading(true);
    setIsSlowStart(false);

    try {
      const { data, latencyMs: elapsed } = await analyzeMessage(text, {
        onSlowResponse: () => setIsSlowStart(true),
      });
      setAnalyzedText(text);
      setResult(data);
      setLatencyMs(elapsed);
      setConnectionState("online");

      const entry: ScanHistoryItem = {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
        timestamp: new Date().toLocaleTimeString([], {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        }),
        text,
        result: data,
        latencyMs: elapsed,
      };
      setHistory((prev) => [entry, ...prev].slice(0, 6));
      setActiveHistoryId(entry.id);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Unexpected error occurred.";
      setError(message);
    } finally {
      setIsLoading(false);
      setIsSlowStart(false);
    }
  };

  const handleSelectHistory = (item: ScanHistoryItem) => {
    setText(item.text);
    setAnalyzedText(item.text);
    setResult(item.result);
    setLatencyMs(item.latencyMs);
    setActiveHistoryId(item.id);
    setError(null);
  };

  return (
    <div className="soc-grid-bg min-h-screen">
      <Navbar connectionState={connectionState} health={health} />

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:py-8">
        <div className="mb-6 flex flex-col justify-between gap-2 sm:flex-row sm:items-end">
          <div>
            <p className="font-mono text-[11px] font-semibold uppercase tracking-widest text-rose-600 dark:text-rose-400">
              Security Operations Workbench
            </p>
            <h1 className="mt-1 text-2xl font-bold tracking-tight text-slate-900 dark:text-zinc-100">
              Social Engineering Threat Analysis
            </h1>
          </div>
          <p className="text-xs text-slate-500 dark:text-zinc-400">
            Real-time NLP + heuristic inspection for phishing, BEC, and pretexting.
          </p>
        </div>

        <div className="grid items-start gap-6 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <AnalyzerPanel
              text={text}
              onChangeText={setText}
              onAnalyze={handleAnalyze}
              isLoading={isLoading}
              isSlowStart={isSlowStart}
              error={error}
              history={history}
              activeHistoryId={activeHistoryId}
              onSelectHistory={handleSelectHistory}
            />
          </div>

          <div className="lg:col-span-7">
            <TelemetryPanel
              analyzedText={analyzedText}
              result={result}
              latencyMs={latencyMs}
            />
          </div>
        </div>

        <ArchitectureFooter />
      </main>

      <footer className="border-t border-slate-200/80 py-5 text-center text-[11px] text-slate-500 dark:border-zinc-800/80 dark:text-zinc-500">
        <div className="mx-auto max-w-7xl px-4 sm:px-6">
          SocEngShield · Defensive Security &amp; Threat Research · Stateless
          in-memory inference with zero message retention.
        </div>
      </footer>
    </div>
  );
}
