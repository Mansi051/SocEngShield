"use client";

import { useState } from "react";
import { Shield } from "lucide-react";
import { AnalyzerForm } from "@/components/AnalyzerForm";
import { HowItWorks } from "@/components/HowItWorks";
import { ResultCard } from "@/components/ResultCard";
import { ThemeToggle } from "@/components/ThemeToggle";
import { analyzeMessage } from "@/lib/api";
import type { AnalysisResponse } from "@/types/analysis";

export default function HomePage() {
  const [text, setText] = useState("");
  const [analyzedText, setAnalyzedText] = useState("");
  const [result, setResult] = useState<AnalysisResponse | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [isSlowStart, setIsSlowStart] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleAnalyze = async () => {
    setError(null);
    setIsLoading(true);
    setIsSlowStart(false);

    try {
      const data = await analyzeMessage(text, {
        onSlowResponse: () => setIsSlowStart(true),
      });
      setAnalyzedText(text);
      setResult(data);
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Unexpected error occurred.";
      setError(message);
    } finally {
      setIsLoading(false);
      setIsSlowStart(false);
    }
  };

  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-200 bg-white/80 backdrop-blur dark:border-zinc-800 dark:bg-zinc-950/80">
        <div className="mx-auto flex max-w-5xl items-center justify-between gap-4 px-4 py-4 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-rose-600 text-white shadow-sm">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg dark:text-zinc-100">
                Social Engineering Attack Detection
              </h1>
              <p className="text-xs text-slate-500 dark:text-zinc-400">
                all-MiniLM-L6-v2 Semantic RAG + Rule Engine Fusion
              </p>
            </div>
          </div>
          <ThemeToggle />
        </div>
      </header>

      <main className="mx-auto max-w-5xl space-y-6 px-4 py-6 sm:px-6 sm:py-8">
        <AnalyzerForm
          text={text}
          onChangeText={setText}
          onAnalyze={handleAnalyze}
          isLoading={isLoading}
          isSlowStart={isSlowStart}
          error={error}
        />

        {result && <ResultCard analyzedText={analyzedText} result={result} />}

        <HowItWorks />
      </main>

      <footer className="border-t border-slate-200 py-6 text-center text-xs text-slate-500 dark:border-zinc-800 dark:text-zinc-500">
        <div className="mx-auto max-w-5xl px-4 sm:px-6">
          SocEngDetect — Defensive security &amp; educational tool. Transient
          in-memory processing with no persistent message storage.
        </div>
      </footer>
    </div>
  );
}
