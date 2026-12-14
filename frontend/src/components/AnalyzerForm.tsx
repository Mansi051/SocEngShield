"use client";

import { AlertCircle, Clock, Loader2, ShieldAlert, Sparkles, X } from "lucide-react";
import { EXAMPLE_MESSAGES, type ExampleMessage } from "@/lib/examples";

interface AnalyzerFormProps {
  text: string;
  onChangeText: (value: string) => void;
  onAnalyze: () => void;
  isLoading: boolean;
  isSlowStart: boolean;
  error: string | null;
}

const MAX_LENGTH = 5000;

const TAG_STYLES: Record<ExampleMessage["tag"], string> = {
  Phishing:
    "bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-950/50 dark:text-rose-300 dark:border-rose-900/70",
  BEC: "bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-950/50 dark:text-amber-300 dark:border-amber-900/70",
  "Reward Scam":
    "bg-purple-50 text-purple-700 border-purple-200 dark:bg-purple-950/50 dark:text-purple-300 dark:border-purple-900/70",
  Benign:
    "bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300 dark:border-emerald-900/70",
};

export function AnalyzerForm({
  text,
  onChangeText,
  onAnalyze,
  isLoading,
  isSlowStart,
  error,
}: AnalyzerFormProps) {
  const charCount = text.length;
  const trimmedEmpty = text.trim().length === 0;
  const overLimit = charCount > MAX_LENGTH;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!trimmedEmpty && !overLimit && !isLoading) {
      onAnalyze();
    }
  };

  return (
    <section
      aria-labelledby="analyzer-heading"
      className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6 dark:border-zinc-800 dark:bg-zinc-900/80"
    >
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2
            id="analyzer-heading"
            className="text-base font-semibold text-slate-900 dark:text-zinc-100"
          >
            Message Inspector
          </h2>
          <p className="text-xs text-slate-500 dark:text-zinc-400">
            Paste an email, SMS, or chat message to evaluate social engineering risk.
          </p>
        </div>
        {text.length > 0 && (
          <button
            type="button"
            onClick={() => onChangeText("")}
            disabled={isLoading}
            className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium text-slate-500 transition hover:bg-slate-100 hover:text-slate-800 disabled:opacity-50 dark:text-zinc-400 dark:hover:bg-zinc-800 dark:hover:text-zinc-200"
          >
            <X className="h-3.5 w-3.5" />
            Clear
          </button>
        )}
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label htmlFor="message-input" className="sr-only">
            Message to analyze
          </label>
          <textarea
            id="message-input"
            name="message"
            rows={5}
            value={text}
            onChange={(e) => onChangeText(e.target.value)}
            placeholder="Example: URGENT: Your bank account has been suspended. Verify your credentials within 2 hours..."
            maxLength={MAX_LENGTH + 200}
            aria-describedby="message-counter"
            className="w-full resize-y rounded-xl border border-slate-300 bg-slate-50 px-4 py-3 text-sm leading-relaxed text-slate-900 placeholder-slate-400 transition focus:border-rose-500 focus:bg-white focus:outline-none focus:ring-2 focus:ring-rose-500/20 dark:border-zinc-700 dark:bg-zinc-950 dark:text-zinc-100 dark:placeholder-zinc-500 dark:focus:border-rose-500 dark:focus:bg-zinc-950"
          />
          <div
            id="message-counter"
            className="mt-1.5 flex items-center justify-between text-xs"
          >
            <span className="text-slate-500 dark:text-zinc-400">
              Processed transiently in memory; messages are not stored.
            </span>
            <span
              className={
                overLimit
                  ? "font-medium text-rose-600 dark:text-rose-400"
                  : "text-slate-500 dark:text-zinc-400"
              }
            >
              {charCount.toLocaleString()} / {MAX_LENGTH.toLocaleString()}
            </span>
          </div>
        </div>

        {/* Clickable example messages */}
        <div>
          <div className="mb-2 flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-zinc-400">
            <Sparkles className="h-3.5 w-3.5 text-rose-500" />
            <span>Try an example message:</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {EXAMPLE_MESSAGES.map((example) => (
              <button
                key={example.id}
                type="button"
                disabled={isLoading}
                onClick={() => onChangeText(example.text)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-left text-xs text-slate-700 transition hover:border-slate-300 hover:bg-slate-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-500 disabled:opacity-50 dark:border-zinc-800 dark:bg-zinc-950 dark:text-zinc-300 dark:hover:border-zinc-700 dark:hover:bg-zinc-800"
              >
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${TAG_STYLES[example.tag]}`}
                >
                  {example.tag}
                </span>
                <span>{example.label}</span>
              </button>
            ))}
          </div>
        </div>

        {/* Cold start / slow request notice */}
        {isLoading && isSlowStart && (
          <div
            role="status"
            aria-live="polite"
            className="flex items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-xs text-amber-800 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200"
          >
            <Clock className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
            <div>
              <p className="font-semibold">
                Waking up the server, this can take ~1 minute...
              </p>
              <p className="mt-0.5 text-amber-700 dark:text-amber-300/90">
                Free-tier backends sleep when idle and need a moment to load the{" "}
                <code>all-MiniLM-L6-v2</code> model into memory.
              </p>
            </div>
          </div>
        )}

        {/* Error banner */}
        {error && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-xs text-rose-800 dark:border-rose-900/60 dark:bg-rose-950/40 dark:text-rose-200"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600 dark:text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        <button
          type="submit"
          disabled={trimmedEmpty || overLimit || isLoading}
          className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-rose-600 px-5 py-3 text-sm font-semibold text-white shadow-sm transition hover:bg-rose-700 focus:outline-none focus-visible:ring-2 focus-visible:ring-rose-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 dark:ring-offset-zinc-950"
        >
          {isLoading ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" />
              <span>Analyzing message...</span>
            </>
          ) : (
            <>
              <ShieldAlert className="h-4 w-4" />
              <span>Analyze Message</span>
            </>
          )}
        </button>
      </form>
    </section>
  );
}
