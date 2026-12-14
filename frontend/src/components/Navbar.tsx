"use client";

import { Activity, ShieldCheck } from "lucide-react";
import { ThemeToggle } from "@/components/ThemeToggle";
import type { HealthResponse } from "@/types/analysis";

export type EngineConnectionState =
  | "checking"
  | "online"
  | "warming"
  | "offline";

interface NavbarProps {
  connectionState: EngineConnectionState;
  health: HealthResponse | null;
}

export function Navbar({ connectionState, health }: NavbarProps) {
  const statusConfig: Record<
    EngineConnectionState,
    { dot: string; text: string; label: string }
  > = {
    checking: {
      dot: "bg-slate-400 animate-pulse",
      text: "text-slate-600 dark:text-zinc-400",
      label: "Checking engine...",
    },
    online: {
      dot: "bg-emerald-500",
      text: "text-emerald-700 dark:text-emerald-400",
      label: `Engine Online${
        health?.pattern_count
          ? ` · ${health.pattern_count.toLocaleString()} patterns`
          : ""
      }`,
    },
    warming: {
      dot: "bg-amber-500 animate-pulse",
      text: "text-amber-700 dark:text-amber-400",
      label: "Model Initializing...",
    },
    offline: {
      dot: "bg-slate-400 dark:bg-zinc-600",
      text: "text-slate-600 dark:text-zinc-400",
      label: "Engine Standby / Cold",
    },
  };

  const status = statusConfig[connectionState];

  return (
    <header className="sticky top-0 z-30 border-b border-slate-200/90 bg-white/90 backdrop-blur-md dark:border-zinc-800/80 dark:bg-[#090b0f]/90">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-rose-500/30 bg-rose-600/10 text-rose-600 dark:bg-rose-500/15 dark:text-rose-400">
            <ShieldCheck className="h-4.5 w-4.5" />
          </div>
          <div className="flex flex-col">
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold tracking-tight text-slate-900 dark:text-zinc-100">
                SocEngShield
              </span>
              <span className="hidden rounded border border-slate-200 bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider text-slate-600 sm:inline-block dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400">
                Threat Inspection
              </span>
            </div>
            <span className="hidden text-[11px] text-slate-500 sm:block dark:text-zinc-500">
              {health?.model_name ?? "all-MiniLM-L6-v2"} · Hybrid RAG + Heuristic
              Fusion
            </span>
          </div>
        </div>

        <div className="flex items-center gap-2.5">
          <div
            title="Live backend /health telemetry"
            className="hidden items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs font-medium sm:inline-flex dark:border-zinc-800 dark:bg-[#11141b]"
          >
            <Activity className="h-3.5 w-3.5 text-slate-400 dark:text-zinc-500" />
            <span className={`h-2 w-2 rounded-full ${status.dot}`} />
            <span className={`font-mono text-[11px] ${status.text}`}>
              {status.label}
            </span>
          </div>

          <ThemeToggle />
        </div>
      </div>
    </header>
  );
}
