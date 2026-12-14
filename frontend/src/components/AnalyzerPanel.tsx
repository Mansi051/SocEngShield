"use client";

import {
  AlertCircle,
  Clock,
  CornerDownLeft,
  History,
  Loader2,
  ScanSearch,
  Terminal,
  Trash2,
} from "lucide-react";
import { EXAMPLE_MESSAGES, type ExampleMessage } from "@/lib/examples";
import type { AnalysisResponse, RiskLevel } from "@/types/analysis";

export interface ScanHistoryItem {
  id: string;
  timestamp: string;
  text: string;
  result: AnalysisResponse;
  latencyMs: number;
}

interface AnalyzerPanelProps {
  text: string;
  onChangeText: (value: string) => void;
  onAnalyze: () => void;
  isLoading: boolean;
  isSlowStart: boolean;
  error: string | null;
  history: ScanHistoryItem[];
  activeHistoryId: string | null;
  onSelectHistory: (item: ScanHistoryItem) => void;
}

const MAX_LENGTH = 5000;

const TAG_BADGE: Record<ExampleMessage["tag"], string> = {
  Phishing:
    "border-rose-500/25 bg-rose-500/10 text-rose-700 dark:text-rose-300",
  BEC: "border-amber-500/25 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  "Reward Scam":
    "border-purple-500/25 bg-purple-500/10 text-purple-700 dark:text-purple-300",
  Benign:
    "border-emerald-500/25 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
};

const RISK_DOT: Record<RiskLevel, string> = {
  HIGH: "bg-rose-500",
  POTENTIAL: "bg-amber-500",
  LOW: "bg-sky-500",
  SAFE: "bg-emerald-500",
};

export function AnalyzerPanel({
  text,
  onChangeText,
  onAnalyze,
  isLoading,
  isSlowStart,
  error,
  history,
  activeHistoryId,
  onSelectHistory,
}: AnalyzerPanelProps) {
  const charCount = text.length;
  const trimmedEmpty = text.trim().length === 0;
  const overLimit = charCount > MAX_LENGTH;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!trimmedEmpty && !overLimit && !isLoading) {
      onAnalyze();
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
      e.preventDefault();
      if (!trimmedEmpty && !overLimit && !isLoading) {
        onAnalyze();
      }
    }
  };

  return (
    <div className="space-y-4">
      {/* Primary Payload Composer */}
      <section
        aria-labelledby="composer-heading"
        className="rounded-xl border border-slate-200 bg-white shadow-xs dark:border-zinc-800/90 dark:bg-[#11141b]"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-4 py-3 dark:border-zinc-800/80">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-slate-500 dark:text-zinc-400" />
            <h2
              id="composer-heading"
              className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-zinc-200"
            >
              Payload Inspector
            </h2>
          </div>

          <div className="flex items-center gap-2">
            <span
              id="message-counter"
              className={`font-mono text-[11px] tabular-nums ${
                overLimit
                  ? "font-semibold text-rose-600 dark:text-rose-400"
                  : "text-slate-500 dark:text-zinc-500"
              }`}
            >
              {charCount.toLocaleString()} / {MAX_LENGTH.toLocaleString()}
            </span>
            {text.length > 0 && (
              <button
                type="button"
                onClick={() => onChangeText("")}
                disabled={isLoading}
                aria-label="Clear message input"
                className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-2 py-1 text-[11px] font-medium text-slate-600 transition hover:bg-slate-100 hover:text-slate-900 disabled:opacity-50 dark:border-zinc-800 dark:text-zinc-400 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
              >
                <Trash2 className="h-3 w-3" />
                Clear
              </button>
            )}
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3.5 p-4">
          <div>
            <label htmlFor="message-input" className="sr-only">
              Message content to inspect
            </label>
            <textarea
              id="message-input"
              name="message"
              rows={7}
              value={text}
              onChange={(e) => onChangeText(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Paste raw email body, SMS alert, or chat message for social engineering risk scoring..."
              maxLength={MAX_LENGTH + 200}
              aria-describedby="message-counter"
              className="w-full resize-y rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-3 font-mono text-xs leading-relaxed text-slate-900 placeholder-slate-400 transition focus:border-rose-500 focus:bg-white focus:outline-none focus:ring-2 focus:ring-rose-500/20 dark:border-zinc-800 dark:bg-[#090b0f] dark:text-zinc-100 dark:placeholder-zinc-600 dark:focus:border-rose-500 dark:focus:bg-[#090b0f]"
            />
          </div>

          {isLoading && isSlowStart && (
            <div
              role="status"
              aria-live="polite"
              className="flex items-start gap-2.5 rounded-lg border border-amber-300/70 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200"
            >
              <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <div>
                <p className="font-semibold">
                  Waking up the server, this can take ~1 minute...
                </p>
                <p className="mt-0.5 text-[11px] text-amber-700 dark:text-amber-300/80">
                  Cold container startup is loading{" "}
                  <code className="font-mono">all-MiniLM-L6-v2</code> and the
                  2,072-pattern index into memory.
                </p>
              </div>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-lg border border-rose-300/80 bg-rose-50 px-3.5 py-2.5 text-xs text-rose-900 dark:border-rose-900/60 dark:bg-rose-950/30 dark:text-rose-200"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex items-center justify-between gap-3">
            <span className="hidden items-center gap-1 text-[11px] text-slate-500 sm:inline-flex dark:text-zinc-500">
              <kbd className="rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] dark:border-zinc-800 dark:bg-zinc-900">
                Ctrl
              </kbd>
              <span>+</span>
              <kbd className="inline-flex items-center gap-0.5 rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] dark:border-zinc-800 dark:bg-zinc-900">
                <CornerDownLeft className="h-2.5 w-2.5" /> Enter
              </kbd>
              <span>to analyze</span>
            </span>

            <button
              type="submit"
              disabled={trimmedEmpty || overLimit || isLoading}
              className="inline-flex flex-1 items-center justify-center gap-2 rounded-lg bg-rose-600 px-4 py-2.5 text-xs font-semibold uppercase tracking-wide text-white shadow-xs transition hover:bg-rose-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 sm:flex-none sm:px-5 dark:ring-offset-[#11141b]"
            >
              {isLoading ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  <span>Inspecting...</span>
                </>
              ) : (
                <>
                  <ScanSearch className="h-3.5 w-3.5" />
                  <span>Analyze Message</span>
                </>
              )}
            </button>
          </div>
        </form>
      </section>

      {/* Preset Threat Scenarios */}
      <section
        aria-labelledby="scenarios-heading"
        className="rounded-xl border border-slate-200 bg-white shadow-xs dark:border-zinc-800/90 dark:bg-[#11141b]"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-4 py-2.5 dark:border-zinc-800/80">
          <h3
            id="scenarios-heading"
            className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-zinc-200"
          >
            Test Scenarios
          </h3>
          <span className="font-mono text-[10px] text-slate-500 dark:text-zinc-500">
            {EXAMPLE_MESSAGES.length} PRESETS
          </span>
        </div>

        <div className="divide-y divide-slate-100 dark:divide-zinc-800/70">
          {EXAMPLE_MESSAGES.map((example) => (
            <button
              key={example.id}
              type="button"
              disabled={isLoading}
              onClick={() => onChangeText(example.text)}
              className="group flex w-full items-start justify-between gap-3 px-4 py-2.5 text-left transition hover:bg-slate-50 focus:outline-none focus-visible:bg-slate-100 disabled:opacity-50 dark:hover:bg-zinc-900/70 dark:focus-visible:bg-zinc-900"
            >
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span
                    className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${TAG_BADGE[example.tag]}`}
                  >
                    {example.tag}
                  </span>
                  <span className="truncate text-xs font-medium text-slate-800 group-hover:text-rose-600 dark:text-zinc-200 dark:group-hover:text-rose-400">
                    {example.label}
                  </span>
                </div>
                <p className="mt-1 truncate text-[11px] text-slate-500 dark:text-zinc-500">
                  {example.text}
                </p>
              </div>
              <span className="mt-1 shrink-0 font-mono text-[10px] text-slate-400 group-hover:text-slate-700 dark:text-zinc-600 dark:group-hover:text-zinc-300">
                Load
              </span>
            </button>
          ))}
        </div>
      </section>

      {/* Session Triage Log */}
      {history.length > 0 && (
        <section
          aria-labelledby="history-heading"
          className="rounded-xl border border-slate-200 bg-white shadow-xs dark:border-zinc-800/90 dark:bg-[#11141b]"
        >
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-2.5 dark:border-zinc-800/80">
            <div className="flex items-center gap-1.5">
              <History className="h-3.5 w-3.5 text-slate-500 dark:text-zinc-400" />
              <h3
                id="history-heading"
                className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-zinc-200"
              >
                Session Triage Log
              </h3>
            </div>
            <span className="font-mono text-[10px] text-slate-500 dark:text-zinc-500">
              IN-MEMORY ONLY
            </span>
          </div>

          <div className="divide-y divide-slate-100 dark:divide-zinc-800/70">
            {history.map((item) => {
              const isSelected = item.id === activeHistoryId;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectHistory(item)}
                  className={`flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition ${
                    isSelected
                      ? "bg-slate-100 dark:bg-zinc-900/90"
                      : "hover:bg-slate-50 dark:hover:bg-zinc-900/50"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span
                      className={`h-2 w-2 shrink-0 rounded-full ${RISK_DOT[item.result.risk_level]}`}
                    />
                    <div className="min-w-0">
                      <p className="truncate text-xs font-medium text-slate-800 dark:text-zinc-200">
                        {item.text}
                      </p>
                      <p className="font-mono text-[10px] text-slate-500 dark:text-zinc-500">
                        {item.timestamp} · {item.latencyMs} ms
                      </p>
                    </div>
                  </div>
                  <span className="shrink-0 font-mono text-xs font-semibold tabular-nums text-slate-700 dark:text-zinc-300">
                    {item.result.overall_confidence.toFixed(0)}%
                  </span>
                </button>
              );
            })}
          </div>
        </section>
      )}
    </div>
  );
}
