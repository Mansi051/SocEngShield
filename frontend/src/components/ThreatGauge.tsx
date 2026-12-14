"use client";

import type { RiskLevel } from "@/types/analysis";

interface ThreatGaugeProps {
  score: number;
  riskLevel: RiskLevel;
}

const STROKE_COLORS: Record<RiskLevel, string> = {
  HIGH: "#ef4444",
  POTENTIAL: "#f59e0b",
  LOW: "#0ea5e9",
  SAFE: "#10b981",
};

const TEXT_COLORS: Record<RiskLevel, string> = {
  HIGH: "text-rose-600 dark:text-rose-400",
  POTENTIAL: "text-amber-600 dark:text-amber-400",
  LOW: "text-sky-600 dark:text-sky-400",
  SAFE: "text-emerald-600 dark:text-emerald-400",
};

export function ThreatGauge({ score, riskLevel }: ThreatGaugeProps) {
  const clamped = Math.min(Math.max(score, 0), 100);
  const radius = 44;
  const circumference = Math.PI * radius; // Semicircle arc length
  const dashOffset = circumference * (1 - clamped / 100);
  const strokeColor = STROKE_COLORS[riskLevel] ?? STROKE_COLORS.SAFE;
  const textColor = TEXT_COLORS[riskLevel] ?? TEXT_COLORS.SAFE;

  return (
    <div
      className="flex flex-col items-center justify-center"
      role="meter"
      aria-valuenow={Math.round(clamped)}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-label={`Risk score ${clamped.toFixed(1)} percent (${riskLevel})`}
    >
      <div className="relative h-[74px] w-[124px]">
        <svg viewBox="0 0 112 64" className="h-full w-full overflow-visible">
          {/* Background semicircle */}
          <path
            d="M 12 56 A 44 44 0 0 1 100 56"
            fill="none"
            stroke="currentColor"
            strokeWidth="8"
            strokeLinecap="round"
            className="text-slate-200 dark:text-zinc-800"
          />
          {/* Active arc */}
          <path
            d="M 12 56 A 44 44 0 0 1 100 56"
            fill="none"
            stroke={strokeColor}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            className="transition-all duration-500 ease-out"
          />
        </svg>
        <div className="absolute inset-x-0 bottom-0 flex flex-col items-center">
          <span
            className={`font-mono text-2xl font-bold leading-none tracking-tight tabular-nums ${textColor}`}
          >
            {clamped.toFixed(1)}%
          </span>
          <span className="mt-1 font-mono text-[10px] font-medium uppercase tracking-widest text-slate-500 dark:text-zinc-500">
            Risk Index
          </span>
        </div>
      </div>
    </div>
  );
}
