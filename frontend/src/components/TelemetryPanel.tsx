"use client";

import { useState, type ReactNode } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileSearch,
  Layers,
  Link2,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Sparkles,
} from "lucide-react";
import { ThreatGauge } from "@/components/ThreatGauge";
import type {
  AnalysisResponse,
  HighlightedPhrase,
  RiskLevel,
} from "@/types/analysis";

interface TelemetryPanelProps {
  analyzedText: string;
  result: AnalysisResponse | null;
  latencyMs: number | null;
}

type TelemetryTab = "overview" | "evidence" | "playbook";

const RISK_META: Record<
  RiskLevel,
  {
    border: string;
    bg: string;
    badge: string;
    accent: string;
    label: string;
  }
> = {
  HIGH: {
    border: "border-rose-300 dark:border-rose-900/70",
    bg: "bg-rose-50/70 dark:bg-rose-950/20",
    badge:
      "border-rose-500/30 bg-rose-500/15 text-rose-700 dark:text-rose-300",
    accent: "text-rose-700 dark:text-rose-400",
    label: "CRITICAL / HIGH RISK",
  },
  POTENTIAL: {
    border: "border-amber-300 dark:border-amber-900/70",
    bg: "bg-amber-50/70 dark:bg-amber-950/20",
    badge:
      "border-amber-500/30 bg-amber-500/15 text-amber-800 dark:text-amber-300",
    accent: "text-amber-700 dark:text-amber-400",
    label: "ELEVATED / POTENTIAL",
  },
  LOW: {
    border: "border-sky-300 dark:border-sky-900/70",
    bg: "bg-sky-50/70 dark:bg-sky-950/20",
    badge: "border-sky-500/30 bg-sky-500/15 text-sky-700 dark:text-sky-300",
    accent: "text-sky-700 dark:text-sky-400",
    label: "LOW RISK",
  },
  SAFE: {
    border: "border-emerald-300 dark:border-emerald-900/70",
    bg: "bg-emerald-50/70 dark:bg-emerald-950/20",
    badge:
      "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
    accent: "text-emerald-700 dark:text-emerald-400",
    label: "BENIGN / SAFE",
  },
};

const SIGNAL_CONFIG: Record<
  string,
  { label: string; markClass: string; dotClass: string }
> = {
  fear_threat: {
    label: "Fear / Threat",
    markClass:
      "border-b-2 border-dashed border-rose-500 bg-rose-500/15 text-rose-900 dark:text-rose-200",
    dotClass: "bg-rose-500",
  },
  urgency: {
    label: "Urgency",
    markClass:
      "border-b-2 border-dashed border-amber-500 bg-amber-500/15 text-amber-900 dark:text-amber-200",
    dotClass: "bg-amber-500",
  },
  impersonation: {
    label: "Impersonation",
    markClass:
      "border-b-2 border-dashed border-teal-500 bg-teal-500/15 text-teal-900 dark:text-teal-200",
    dotClass: "bg-teal-500",
  },
  authority: {
    label: "Authority",
    markClass:
      "border-b-2 border-dashed border-sky-500 bg-sky-500/15 text-sky-900 dark:text-sky-200",
    dotClass: "bg-sky-500",
  },
  reward_lure: {
    label: "Reward / Lure",
    markClass:
      "border-b-2 border-dashed border-purple-500 bg-purple-500/15 text-purple-900 dark:text-purple-200",
    dotClass: "bg-purple-500",
  },
};

function renderHighlighted(text: string, spans: HighlightedPhrase[]): ReactNode {
  if (!spans.length) return text;

  const nodes: ReactNode[] = [];
  let cursor = 0;

  for (const span of spans) {
    if (span.start < cursor || span.end > text.length) continue;
    if (span.start > cursor) {
      nodes.push(text.slice(cursor, span.start));
    }
    const cfg = SIGNAL_CONFIG[span.signal];
    nodes.push(
      <mark
        key={`${span.start}-${span.end}`}
        title={cfg ? `${cfg.label} indicator` : span.signal}
        className={`rounded-xs px-0.5 font-medium ${
          cfg?.markClass ??
          "border-b-2 border-dashed border-rose-500 bg-rose-500/15"
        }`}
      >
        {text.slice(span.start, span.end)}
      </mark>
    );
    cursor = span.end;
  }

  if (cursor < text.length) {
    nodes.push(text.slice(cursor));
  }
  return nodes;
}

function signalFillClass(score: number): string {
  if (score >= 0.6) return "bg-rose-500";
  if (score >= 0.35) return "bg-amber-500";
  return "bg-emerald-500";
}

export function TelemetryPanel({
  analyzedText,
  result,
  latencyMs,
}: TelemetryPanelProps) {
  const [activeTab, setActiveTab] = useState<TelemetryTab>("overview");

  const handleExportJson = () => {
    if (!result) return;
    const payload = {
      exported_at: new Date().toISOString(),
      message: analyzedText,
      latency_ms: latencyMs,
      analysis: result,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `soceng-report-${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  if (!result) {
    return (
      <section
        aria-label="Threat telemetry standby"
        className="flex h-full flex-col justify-between rounded-xl border border-slate-200 bg-white p-6 shadow-xs dark:border-zinc-800/90 dark:bg-[#11141b]"
      >
        <div>
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
            <FileSearch className="h-4 w-4 text-rose-500" />
            <span>Inspection Telemetry</span>
          </div>
          <h2 className="mt-3 text-lg font-semibold tracking-tight text-slate-900 dark:text-zinc-100">
            Awaiting Message Payload
          </h2>
          <p className="mt-1.5 max-w-xl text-xs leading-relaxed text-slate-600 dark:text-zinc-400">
            Submit an email, SMS, or chat transcript in the Payload Inspector or
            select a preset threat scenario on the left. Results include semantic
            RAG similarity, per-signal heuristic attribution, URL risk scoring,
            and incident response guidance.
          </p>

          <div className="mt-6">
            <h3 className="mb-2.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-500">
              Risk Classification Thresholds
            </h3>
            <div className="grid gap-2.5 sm:grid-cols-2">
              {[
                {
                  band: "SAFE",
                  range: "0 – 24%",
                  desc: "Benign communication with no corroborated manipulation cues.",
                  color: "border-emerald-500/30 bg-emerald-500/5 text-emerald-700 dark:text-emerald-400",
                },
                {
                  band: "LOW",
                  range: "25 – 49%",
                  desc: "Weak or isolated urgency/keyword signals; verify context.",
                  color: "border-sky-500/30 bg-sky-500/5 text-sky-700 dark:text-sky-400",
                },
                {
                  band: "POTENTIAL",
                  range: "50 – 74%",
                  desc: "Suspicious pretext, lure, or link indicators detected.",
                  color: "border-amber-500/30 bg-amber-500/5 text-amber-700 dark:text-amber-400",
                },
                {
                  band: "HIGH",
                  range: "75 – 100%",
                  desc: "High-confidence social engineering or credential/BEC attack.",
                  color: "border-rose-500/30 bg-rose-500/5 text-rose-700 dark:text-rose-400",
                },
              ].map((tier) => (
                <div
                  key={tier.band}
                  className={`rounded-lg border p-3 ${tier.color}`}
                >
                  <div className="flex items-center justify-between font-mono text-xs font-bold">
                    <span>{tier.band}</span>
                    <span>{tier.range}</span>
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-600 dark:text-zinc-400">
                    {tier.desc}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="mt-6 rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600 dark:border-zinc-800 dark:bg-[#090b0f] dark:text-zinc-400">
          <span className="font-semibold text-slate-800 dark:text-zinc-200">
            Weighted Fusion Formula:
          </span>{" "}
          <code className="font-mono text-[11px]">
            0.6 × RAG Confidence + 0.4 × Rule Confidence
          </code>{" "}
          plus deterministic URL, header, and cross-field brand-consistency
          adjustments.
        </div>
      </section>
    );
  }

  const meta = RISK_META[result.risk_level] ?? RISK_META.SAFE;
  const showHighlighted =
    result.highlighted_phrases.length > 0 &&
    (result.attack_detected ||
      result.risk_level === "HIGH" ||
      result.risk_level === "POTENTIAL");

  return (
    <section
      aria-live="polite"
      aria-label="Threat inspection report"
      className="space-y-4"
    >
      {/* Executive Verdict Header */}
      <div
        className={`rounded-xl border p-5 shadow-xs ${meta.border} ${meta.bg}`}
      >
        <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-center">
          <div className="min-w-0 flex-1 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 font-mono text-[11px] font-bold uppercase tracking-wider ${meta.badge}`}
              >
                {result.risk_level === "SAFE" ? (
                  <ShieldCheck className="h-3.5 w-3.5" />
                ) : (
                  <AlertTriangle className="h-3.5 w-3.5" />
                )}
                {meta.label}
              </span>

              {result.attack_type && (
                <span className="rounded-md border border-slate-300/80 bg-white/80 px-2.5 py-0.5 font-mono text-[11px] font-medium text-slate-700 dark:border-zinc-700 dark:bg-zinc-900/90 dark:text-zinc-300">
                  {result.attack_type}
                </span>
              )}

              {latencyMs !== null && (
                <span className="rounded-md border border-slate-300/70 bg-white/60 px-2 py-0.5 font-mono text-[10px] text-slate-600 dark:border-zinc-800 dark:bg-zinc-950/70 dark:text-zinc-400">
                  {latencyMs} ms
                </span>
              )}
            </div>

            <h2 className={`text-xl font-bold tracking-tight ${meta.accent}`}>
              {result.verdict_title}
            </h2>

            <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-600 dark:text-zinc-300">
              <span className="font-medium text-slate-500 dark:text-zinc-400">
                Active Tactics:
              </span>
              {result.categories.length > 0 ? (
                result.categories.map((cat) => (
                  <span
                    key={cat}
                    className="rounded border border-slate-300/70 bg-white/70 px-2 py-0.5 text-[11px] font-medium text-slate-800 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-200"
                  >
                    {cat}
                  </span>
                ))
              ) : (
                <span className="font-mono text-[11px] text-slate-500 dark:text-zinc-400">
                  NONE
                </span>
              )}
            </div>
          </div>

          <div className="flex items-center justify-between gap-4 rounded-xl border border-slate-200/80 bg-white/90 px-4 py-3 sm:flex-col sm:justify-center dark:border-zinc-800 dark:bg-[#090b0f]/90">
            <ThreatGauge
              score={result.overall_confidence}
              riskLevel={result.risk_level}
            />
            <button
              type="button"
              onClick={handleExportJson}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-[11px] font-medium text-slate-700 transition hover:bg-slate-100 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-300 dark:hover:bg-zinc-800"
            >
              <Download className="h-3 w-3" />
              Export JSON
            </button>
          </div>
        </div>
      </div>

      {/* Tabbed Inspection Workbench */}
      <div className="rounded-xl border border-slate-200 bg-white shadow-xs dark:border-zinc-800/90 dark:bg-[#11141b]">
        <div
          role="tablist"
          aria-label="Inspection views"
          className="flex flex-wrap border-b border-slate-200 px-2 pt-2 dark:border-zinc-800/80"
        >
          {(
            [
              { id: "overview", label: "Overview & Signals", icon: Layers },
              {
                id: "evidence",
                label: `Evidence & RAG (${result.similar_attack_patterns.length})`,
                icon: Sparkles,
              },
              {
                id: "playbook",
                label: `Playbook & IOCs (${result.urls.length})`,
                icon: ShieldAlert,
              },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                role="tab"
                type="button"
                aria-selected={active}
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 border-b-2 px-3.5 py-2.5 text-xs font-semibold transition ${
                  active
                    ? "border-rose-500 text-rose-600 dark:text-rose-400"
                    : "border-transparent text-slate-500 hover:text-slate-800 dark:text-zinc-400 dark:hover:text-zinc-200"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <div className="p-4 sm:p-5">
          {activeTab === "overview" && (
            <div className="space-y-5">
              {/* Confidence Attribution */}
              <div>
                <h3 className="mb-3 font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                  Model &amp; Heuristic Attribution
                </h3>
                <div className="grid gap-3 sm:grid-cols-3">
                  <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-zinc-800 dark:bg-[#090b0f]">
                    <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-zinc-400">
                      <span>Semantic RAG</span>
                      <span className="font-mono">wt 0.60</span>
                    </div>
                    <div className="mt-1 font-mono text-lg font-bold tabular-nums text-sky-600 dark:text-sky-400">
                      {result.rag_confidence.toFixed(1)}%
                    </div>
                    <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-zinc-800">
                      <div
                        className="h-full rounded-full bg-sky-500"
                        style={{
                          width: `${Math.min(Math.max(result.rag_confidence, 0), 100)}%`,
                        }}
                      />
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-zinc-800 dark:bg-[#090b0f]">
                    <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-zinc-400">
                      <span>Rule Engine</span>
                      <span className="font-mono">wt 0.40</span>
                    </div>
                    <div className="mt-1 font-mono text-lg font-bold tabular-nums text-amber-600 dark:text-amber-400">
                      {result.rule_confidence.toFixed(1)}%
                    </div>
                    <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-zinc-800">
                      <div
                        className="h-full rounded-full bg-amber-500"
                        style={{
                          width: `${Math.min(Math.max(result.rule_confidence, 0), 100)}%`,
                        }}
                      />
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 dark:border-zinc-800 dark:bg-[#090b0f]">
                    <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-zinc-400">
                      <span>Fused Score</span>
                      <span className="font-mono">final</span>
                    </div>
                    <div
                      className={`mt-1 font-mono text-lg font-bold tabular-nums ${meta.accent}`}
                    >
                      {result.overall_confidence.toFixed(1)}%
                    </div>
                    <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-zinc-800">
                      <div
                        className={`h-full rounded-full ${signalFillClass(
                          result.overall_confidence / 100
                        )}`}
                        style={{
                          width: `${Math.min(Math.max(result.overall_confidence, 0), 100)}%`,
                        }}
                      />
                    </div>
                  </div>
                </div>

                {result.confidence_calculation && (
                  <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-[11px] leading-relaxed text-slate-700 dark:border-zinc-800 dark:bg-[#090b0f] dark:text-zinc-300">
                    {result.confidence_calculation}
                  </pre>
                )}
              </div>

              {/* Highlighted Payload */}
              {showHighlighted && (
                <div>
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <h3 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                      Annotated Payload Spans
                    </h3>
                    <div className="flex flex-wrap items-center gap-3 text-[10px] text-slate-500 dark:text-zinc-400">
                      {Object.entries(SIGNAL_CONFIG).map(([key, cfg]) => (
                        <span key={key} className="inline-flex items-center gap-1">
                          <span
                            className={`h-2 w-2 rounded-full ${cfg.dotClass}`}
                          />
                          {cfg.label}
                        </span>
                      ))}
                    </div>
                  </div>
                  <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 font-mono text-xs leading-7 text-slate-800 dark:border-zinc-800 dark:bg-[#090b0f] dark:text-zinc-200">
                    {renderHighlighted(analyzedText, result.highlighted_phrases)}
                  </div>
                </div>
              )}

              {/* 5-Signal Breakdown Matrix */}
              <div>
                <h3 className="mb-3 font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                  Psychological Manipulation Signal Matrix
                </h3>
                <div className="space-y-3">
                  {Object.entries(result.per_signal_breakdown).map(
                    ([signalKey, item]) => {
                      const cfg = SIGNAL_CONFIG[signalKey];
                      const pct = Math.min(Math.round(item.score * 100), 100);
                      return (
                        <div
                          key={signalKey}
                          className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 dark:border-zinc-800/80 dark:bg-[#090b0f]"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span
                                className={`h-2 w-2 rounded-full ${cfg?.dotClass ?? "bg-slate-400"}`}
                              />
                              <span className="text-xs font-semibold text-slate-800 dark:text-zinc-200">
                                {cfg?.label ?? signalKey}
                              </span>
                              {item.ml_boosted && (
                                <span className="rounded border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-sky-700 dark:text-sky-300">
                                  {item.agreement ? "ML + RULE" : "+ML"}
                                </span>
                              )}
                              <span className="rounded border border-slate-200 bg-white px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-500 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400">
                                {item.strength}
                              </span>
                            </div>
                            <span className="font-mono text-xs font-bold tabular-nums text-slate-700 dark:text-zinc-200">
                              {pct}%
                            </span>
                          </div>

                          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-zinc-800">
                            <div
                              className={`h-full rounded-full transition-all duration-500 ${signalFillClass(
                                item.score
                              )}`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>

                          {item.evidence.length > 0 && (
                            <p className="mt-2 text-[11px] text-slate-600 dark:text-zinc-400">
                              {item.evidence.slice(0, 3).join(" · ")}
                            </p>
                          )}
                        </div>
                      );
                    }
                  )}
                </div>
              </div>
            </div>
          )}

          {activeTab === "evidence" && (
            <div className="space-y-5">
              <div>
                <h3 className="mb-2.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                  {result.risk_level === "SAFE"
                    ? "Safety Verification Summary"
                    : "Detection Rationale"}
                </h3>
                <ul className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs leading-relaxed text-slate-700 dark:border-zinc-800 dark:bg-[#090b0f] dark:text-zinc-300">
                  {(result.risk_level === "SAFE"
                    ? result.safe_indicators
                    : result.why_flagged
                  ).map((point, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-rose-500" />
                      <span>{point}</span>
                    </li>
                  ))}
                  {result.risk_level !== "SAFE" &&
                    result.why_flagged.length === 0 && (
                      <li className="text-slate-500 dark:text-zinc-400">
                        No strong lexical rule indicators were triggered.
                      </li>
                    )}
                </ul>
              </div>

              <div>
                <h3 className="mb-2.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                  Nearest-Neighbor RAG Patterns (&ge;50% Cosine Similarity)
                </h3>
                {result.similar_attack_patterns.length > 0 ? (
                  <div className="space-y-2.5">
                    {result.similar_attack_patterns.map((pattern, idx) => (
                      <div
                        key={idx}
                        className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 dark:border-zinc-800 dark:bg-[#090b0f]"
                      >
                        <div className="mb-1.5 flex items-center justify-between gap-2">
                          <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                            {pattern.category.replace(/_/g, " ")}
                          </span>
                          <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">
                            {pattern.similarity.toFixed(1)}% match
                          </span>
                        </div>
                        <p className="text-xs leading-relaxed text-slate-700 dark:text-zinc-300">
                          {pattern.text}
                        </p>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs text-slate-500 dark:border-zinc-800 dark:bg-[#090b0f] dark:text-zinc-400">
                    No stored attack patterns exceeded the 50% similarity
                    threshold.
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === "playbook" && (
            <div className="space-y-5">
              {/* URL / IOC inspection */}
              <div>
                <div className="mb-2.5 flex items-center justify-between">
                  <h3 className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                    <Link2 className="h-3.5 w-3.5 text-rose-500" />
                    Extracted URL Indicators (IOCs)
                  </h3>
                  {result.urls.length > 0 && (
                    <span className="font-mono text-xs font-semibold text-slate-700 dark:text-zinc-300">
                      URL Risk: {result.url_score.toFixed(0)}%
                    </span>
                  )}
                </div>
                {result.urls.length > 0 ? (
                  <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 dark:border-zinc-800 dark:bg-[#090b0f]">
                    <ul className="space-y-1.5 font-mono text-xs text-slate-800 dark:text-zinc-200">
                      {result.urls.map((u, idx) => (
                        <li
                          key={idx}
                          className="break-all rounded border border-slate-200 bg-white px-2.5 py-1.5 dark:border-zinc-800 dark:bg-zinc-950"
                        >
                          {u}
                        </li>
                      ))}
                    </ul>
                    {result.url_reasons.length > 0 && (
                      <p className="mt-2.5 text-xs text-slate-600 dark:text-zinc-400">
                        <span className="font-semibold">Heuristic flags:</span>{" "}
                        {result.url_reasons.join(" · ")}
                      </p>
                    )}
                  </div>
                ) : (
                  <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs text-slate-500 dark:border-zinc-800 dark:bg-[#090b0f] dark:text-zinc-400">
                    No HTTP/HTTPS or www URLs detected in message body.
                  </div>
                )}
              </div>

              {/* Incident Response Playbook */}
              <div className="grid gap-4 md:grid-cols-2">
                <div className="rounded-lg border border-emerald-200 bg-emerald-50/40 p-4 dark:border-emerald-900/50 dark:bg-emerald-950/15">
                  <h4 className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                    <CheckCircle2 className="h-4 w-4" />
                    Recommended Controls
                  </h4>
                  <ul className="space-y-2 text-xs leading-relaxed text-slate-700 dark:text-zinc-300">
                    {result.dos.map((tip, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500" />
                        <span>{tip}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="rounded-lg border border-rose-200 bg-rose-50/40 p-4 dark:border-rose-900/50 dark:bg-rose-950/15">
                  <h4 className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-rose-700 dark:text-rose-400">
                    <ShieldX className="h-4 w-4" />
                    Prohibited Actions
                  </h4>
                  <ul className="space-y-2 text-xs leading-relaxed text-slate-700 dark:text-zinc-300">
                    {result.donts.map((tip, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-rose-500" />
                        <span>{tip}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
