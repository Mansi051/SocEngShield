"use client";

import type { ReactNode } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Link2,
  ShieldCheck,
  ShieldX,
  Sparkles,
} from "lucide-react";
import type {
  AnalysisResponse,
  HighlightedPhrase,
  RiskLevel,
} from "@/types/analysis";

interface ResultCardProps {
  analyzedText: string;
  result: AnalysisResponse;
}

const RISK_STYLES: Record<
  RiskLevel,
  {
    banner: string;
    badge: string;
    bar: string;
    text: string;
  }
> = {
  HIGH: {
    banner:
      "border-rose-300 bg-rose-50/80 dark:border-rose-900/70 dark:bg-rose-950/40",
    badge:
      "bg-rose-100 text-rose-800 dark:bg-rose-900/70 dark:text-rose-200",
    bar: "bg-rose-500",
    text: "text-rose-700 dark:text-rose-300",
  },
  POTENTIAL: {
    banner:
      "border-amber-300 bg-amber-50/80 dark:border-amber-900/70 dark:bg-amber-950/40",
    badge:
      "bg-amber-100 text-amber-800 dark:bg-amber-900/70 dark:text-amber-200",
    bar: "bg-amber-500",
    text: "text-amber-700 dark:text-amber-300",
  },
  LOW: {
    banner:
      "border-sky-300 bg-sky-50/80 dark:border-sky-900/70 dark:bg-sky-950/40",
    badge: "bg-sky-100 text-sky-800 dark:bg-sky-900/70 dark:text-sky-200",
    bar: "bg-sky-500",
    text: "text-sky-700 dark:text-sky-300",
  },
  SAFE: {
    banner:
      "border-emerald-300 bg-emerald-50/80 dark:border-emerald-900/70 dark:bg-emerald-950/40",
    badge:
      "bg-emerald-100 text-emerald-800 dark:bg-emerald-900/70 dark:text-emerald-200",
    bar: "bg-emerald-500",
    text: "text-emerald-700 dark:text-emerald-300",
  },
};

const SIGNAL_META: Record<
  string,
  { label: string; highlightClass: string }
> = {
  urgency: {
    label: "Urgency",
    highlightClass:
      "border-b-2 border-dashed border-amber-500 bg-amber-500/15 text-amber-900 dark:text-amber-200",
  },
  fear_threat: {
    label: "Fear / Threat",
    highlightClass:
      "border-b-2 border-dashed border-rose-500 bg-rose-500/15 text-rose-900 dark:text-rose-200",
  },
  impersonation: {
    label: "Impersonation",
    highlightClass:
      "border-b-2 border-dashed border-teal-500 bg-teal-500/15 text-teal-900 dark:text-teal-200",
  },
  authority: {
    label: "Authority",
    highlightClass:
      "border-b-2 border-dashed border-sky-500 bg-sky-500/15 text-sky-900 dark:text-sky-200",
  },
  reward_lure: {
    label: "Reward / Lure",
    highlightClass:
      "border-b-2 border-dashed border-purple-500 bg-purple-500/15 text-purple-900 dark:text-purple-200",
  },
};

function renderHighlightedText(
  text: string,
  spans: HighlightedPhrase[]
): ReactNode {
  if (!spans.length) {
    return text;
  }

  const parts: ReactNode[] = [];
  let cursor = 0;

  for (const span of spans) {
    if (span.start < cursor || span.end > text.length) {
      continue;
    }
    if (span.start > cursor) {
      parts.push(text.slice(cursor, span.start));
    }
    const meta = SIGNAL_META[span.signal];
    parts.push(
      <mark
        key={`${span.start}-${span.end}`}
        title={meta ? `${meta.label} indicator` : span.signal}
        className={`rounded-xs px-0.5 font-medium ${
          meta?.highlightClass ??
          "border-b-2 border-dashed border-rose-500 bg-rose-500/15"
        }`}
      >
        {text.slice(span.start, span.end)}
      </mark>
    );
    cursor = span.end;
  }

  if (cursor < text.length) {
    parts.push(text.slice(cursor));
  }
  return parts;
}

function signalBarColor(score: number): string {
  if (score >= 0.6) return "bg-rose-500";
  if (score >= 0.35) return "bg-amber-500";
  return "bg-emerald-500";
}

export function ResultCard({ analyzedText, result }: ResultCardProps) {
  const style = RISK_STYLES[result.risk_level] ?? RISK_STYLES.SAFE;
  const clampedOverall = Math.min(Math.max(result.overall_confidence, 0), 100);
  const showHighlighted =
    result.highlighted_phrases.length > 0 &&
    (result.attack_detected ||
      result.risk_level === "HIGH" ||
      result.risk_level === "POTENTIAL");

  return (
    <section
      aria-live="polite"
      aria-label="Analysis results"
      className="space-y-5"
    >
      {/* Verdict + Score Overview */}
      <div
        className={`rounded-2xl border p-5 shadow-sm sm:p-6 ${style.banner}`}
      >
        <div className="flex flex-col justify-between gap-5 sm:flex-row sm:items-center">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-bold uppercase tracking-wider ${style.badge}`}
              >
                {result.risk_level === "SAFE" ? (
                  <ShieldCheck className="h-3.5 w-3.5" />
                ) : (
                  <AlertTriangle className="h-3.5 w-3.5" />
                )}
                {result.risk_level} RISK
              </span>
              {result.attack_type && (
                <span className="rounded-full border border-slate-300/70 bg-white/70 px-2.5 py-0.5 text-xs font-medium text-slate-700 dark:border-zinc-700 dark:bg-zinc-900/70 dark:text-zinc-300">
                  {result.attack_type}
                </span>
              )}
            </div>

            <h3 className={`text-xl font-bold tracking-tight ${style.text}`}>
              {result.verdict_title}
            </h3>

            <p className="text-xs text-slate-600 dark:text-zinc-300">
              <span className="font-semibold">Detected Categories:</span>{" "}
              {result.categories.length > 0
                ? result.categories.join(" • ")
                : "None"}
            </p>
          </div>

          <div className="min-w-[190px] rounded-xl border border-slate-200/80 bg-white/80 p-4 dark:border-zinc-800 dark:bg-zinc-950/70">
            <div className="flex items-baseline justify-between gap-3">
              <span className="text-xs font-medium uppercase tracking-wider text-slate-500 dark:text-zinc-400">
                Risk Score
              </span>
              <span className={`text-3xl font-extrabold ${style.text}`}>
                {result.overall_confidence.toFixed(1)}%
              </span>
            </div>
            <div
              className="mt-2.5 h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-zinc-800"
              role="progressbar"
              aria-valuenow={Math.round(clampedOverall)}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Overall risk score"
            >
              <div
                className={`h-full rounded-full transition-all duration-500 ${style.bar}`}
                style={{ width: `${clampedOverall}%` }}
              />
            </div>
          </div>
        </div>
      </div>

      {/* Confidence Fusion Breakdown */}
      <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6 dark:border-zinc-800 dark:bg-zinc-900/80">
        <h4 className="mb-4 text-sm font-semibold text-slate-900 dark:text-zinc-100">
          Confidence Breakdown (0.6 RAG + 0.4 Rules)
        </h4>
        <div className="grid gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-zinc-800 dark:bg-zinc-950">
            <div className="text-xs text-slate-500 dark:text-zinc-400">
              Semantic RAG Score
            </div>
            <div className="mt-1 text-xl font-bold text-sky-600 dark:text-sky-400">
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

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-zinc-800 dark:bg-zinc-950">
            <div className="text-xs text-slate-500 dark:text-zinc-400">
              Rule Engine Score
            </div>
            <div className="mt-1 text-xl font-bold text-amber-600 dark:text-amber-400">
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

          <div className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-zinc-800 dark:bg-zinc-950">
            <div className="text-xs text-slate-500 dark:text-zinc-400">
              Final Fused Score
            </div>
            <div className={`mt-1 text-xl font-bold ${style.text}`}>
              {result.overall_confidence.toFixed(1)}%
            </div>
            <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-zinc-800">
              <div
                className={`h-full rounded-full ${style.bar}`}
                style={{ width: `${clampedOverall}%` }}
              />
            </div>
          </div>
        </div>

        {result.confidence_calculation && (
          <pre className="mt-4 overflow-x-auto rounded-xl border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-700 dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-300">
            {result.confidence_calculation}
          </pre>
        )}
      </div>

      {/* Highlighted suspicious phrases */}
      {showHighlighted && (
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6 dark:border-zinc-800 dark:bg-zinc-900/80">
          <h4 className="mb-2 text-sm font-semibold text-slate-900 dark:text-zinc-100">
            Highlighted Indicators in Message
          </h4>
          <p className="mb-3 text-xs text-slate-500 dark:text-zinc-400">
            Phrases matched by active psychological manipulation signals:
          </p>
          <div className="rounded-xl border border-slate-200 bg-slate-50 p-4 text-sm leading-7 text-slate-800 dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-200">
            {renderHighlightedText(analyzedText, result.highlighted_phrases)}
          </div>
        </div>
      )}

      {/* Signal Breakdown + URLs */}
      <div className="grid gap-5 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6 dark:border-zinc-800 dark:bg-zinc-900/80">
          <h4 className="mb-4 text-sm font-semibold text-slate-900 dark:text-zinc-100">
            Manipulation Signal Breakdown
          </h4>
          <div className="space-y-3.5">
            {Object.entries(result.per_signal_breakdown).map(
              ([signalName, item]) => {
                const label = SIGNAL_META[signalName]?.label ?? signalName;
                const pct = Math.min(Math.round(item.score * 100), 100);
                return (
                  <div key={signalName} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-slate-800 dark:text-zinc-200">
                          {label}
                        </span>
                        {item.ml_boosted && (
                          <span className="rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-semibold text-sky-700 dark:bg-sky-950 dark:text-sky-300">
                            {item.agreement ? "ML + Rule" : "+ML"}
                          </span>
                        )}
                      </div>
                      <span className="font-semibold text-slate-700 dark:text-zinc-300">
                        {pct}%
                      </span>
                    </div>
                    <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-zinc-800">
                      <div
                        className={`h-full rounded-full transition-all duration-500 ${signalBarColor(
                          item.score
                        )}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                    {item.evidence.length > 0 && (
                      <p className="text-[11px] text-slate-500 dark:text-zinc-400">
                        {item.evidence.slice(0, 2).join(" • ")}
                      </p>
                    )}
                  </div>
                );
              }
            )}
          </div>
        </div>

        {/* Explanation / Safe Indicators + URLs */}
        <div className="space-y-5">
          <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6 dark:border-zinc-800 dark:bg-zinc-900/80">
            <h4 className="mb-3 text-sm font-semibold text-slate-900 dark:text-zinc-100">
              {result.risk_level === "SAFE"
                ? "Why This Message Appears Safe"
                : "Why This Message Was Flagged"}
            </h4>
            <ul className="space-y-2 text-xs leading-relaxed text-slate-700 dark:text-zinc-300">
              {(result.risk_level === "SAFE"
                ? result.safe_indicators
                : result.why_flagged
              ).map((point, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <Sparkles className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-500" />
                  <span>{point}</span>
                </li>
              ))}
              {result.risk_level !== "SAFE" &&
                result.why_flagged.length === 0 && (
                  <li className="text-slate-500 dark:text-zinc-400">
                    No strong rule indicators were triggered for this message.
                  </li>
                )}
            </ul>
          </div>

          {result.urls.length > 0 && (
            <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6 dark:border-zinc-800 dark:bg-zinc-900/80">
              <div className="mb-2 flex items-center justify-between">
                <h4 className="flex items-center gap-1.5 text-sm font-semibold text-slate-900 dark:text-zinc-100">
                  <Link2 className="h-4 w-4 text-rose-500" />
                  Extracted URLs
                </h4>
                <span className="text-xs font-semibold text-slate-600 dark:text-zinc-300">
                  URL Risk: {result.url_score.toFixed(0)}%
                </span>
              </div>
              <ul className="space-y-1 text-xs text-slate-700 dark:text-zinc-300">
                {result.urls.map((u, idx) => (
                  <li
                    key={idx}
                    className="break-all rounded bg-slate-100 px-2 py-1 font-mono dark:bg-zinc-950"
                  >
                    {u}
                  </li>
                ))}
              </ul>
              {result.url_reasons.length > 0 && (
                <p className="mt-2 text-xs text-slate-500 dark:text-zinc-400">
                  Indicators: {result.url_reasons.join(", ")}
                </p>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Similar Attack Patterns */}
      {result.risk_level !== "SAFE" && (
        <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6 dark:border-zinc-800 dark:bg-zinc-900/80">
          <h4 className="mb-3 text-sm font-semibold text-slate-900 dark:text-zinc-100">
            Matched Patterns from Knowledge Base (RAG)
          </h4>
          {result.similar_attack_patterns.length > 0 ? (
            <div className="grid gap-3 md:grid-cols-2">
              {result.similar_attack_patterns.map((pattern, idx) => (
                <div
                  key={idx}
                  className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-zinc-800 dark:bg-zinc-950"
                >
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium uppercase tracking-wide text-slate-500 dark:text-zinc-400">
                      {pattern.category.replace(/_/g, " ")}
                    </span>
                    <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-semibold text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300">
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
            <p className="text-xs text-slate-500 dark:text-zinc-400">
              No knowledge base patterns exceeded the 50% similarity threshold.
            </p>
          )}
        </div>
      )}

      {/* Incident Response Protocol */}
      {result.risk_level !== "SAFE" &&
        (result.dos.length > 0 || result.donts.length > 0) && (
          <div className="grid gap-5 md:grid-cols-2">
            <div className="rounded-2xl border border-emerald-200 bg-white p-5 shadow-sm dark:border-emerald-900/60 dark:bg-zinc-900/80">
              <h4 className="mb-3 flex items-center gap-2 text-sm font-semibold text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="h-4 w-4" />
                Recommended Actions
              </h4>
              <ul className="space-y-2 text-xs leading-relaxed text-slate-700 dark:text-zinc-300">
                {result.dos.map((tip, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-500" />
                    <span>{tip}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-2xl border border-rose-200 bg-white p-5 shadow-sm dark:border-rose-900/60 dark:bg-zinc-900/80">
              <h4 className="mb-3 flex items-center gap-2 text-sm font-semibold text-rose-700 dark:text-rose-300">
                <ShieldX className="h-4 w-4" />
                Actions to Avoid
              </h4>
              <ul className="space-y-2 text-xs leading-relaxed text-slate-700 dark:text-zinc-300">
                {result.donts.map((tip, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-rose-500" />
                    <span>{tip}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}
    </section>
  );
}
