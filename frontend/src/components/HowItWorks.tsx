import { Cpu, Database, GitMerge, Scale } from "lucide-react";

const PIPELINE_STEPS = [
  {
    icon: Cpu,
    title: "1. Text & Obfuscation Normalization",
    description:
      "Decodes leetspeak/spacing tricks and maps multilingual phishing keywords while preserving the original text for rule matching.",
  },
  {
    icon: Database,
    title: "2. Semantic RAG Retrieval (60%)",
    description:
      "Encodes the message with sentence-transformers (all-MiniLM-L6-v2) and runs cosine similarity against stored attack patterns and external phishing/SMS datasets.",
  },
  {
    icon: Scale,
    title: "3. Multi-Signal Rule Engine (40%)",
    description:
      "Evaluates Urgency, Fear/Threat, Authority, Impersonation, and Reward/Lure tactics plus offline URL heuristics and brand-domain consistency.",
  },
  {
    icon: GitMerge,
    title: "4. Weighted & Bidirectional Fusion",
    description:
      "Combines 0.6 x RAG + 0.4 x Rules, applies a +15% agreement boost when both engines flag the same signal, and maps the final score to SAFE, LOW, POTENTIAL, or HIGH.",
  },
];

export function HowItWorks() {
  return (
    <section
      aria-labelledby="how-it-works-heading"
      className="rounded-2xl border border-slate-200 bg-white p-5 shadow-sm sm:p-6 dark:border-zinc-800 dark:bg-zinc-900/80"
    >
      <h2
        id="how-it-works-heading"
        className="text-base font-semibold text-slate-900 dark:text-zinc-100"
      >
        How the Detection Pipeline Works
      </h2>
      <p className="mt-1 text-xs text-slate-500 dark:text-zinc-400">
        Split architecture: Next.js frontend on Vercel communicates over REST with
        the FastAPI ML inference service.
      </p>

      <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {PIPELINE_STEPS.map((step) => {
          const Icon = step.icon;
          return (
            <div
              key={step.title}
              className="rounded-xl border border-slate-200 bg-slate-50 p-4 dark:border-zinc-800 dark:bg-zinc-950"
            >
              <div className="mb-2.5 inline-flex rounded-lg bg-rose-100 p-2 text-rose-600 dark:bg-rose-950/60 dark:text-rose-400">
                <Icon className="h-4 w-4" />
              </div>
              <h3 className="text-xs font-semibold text-slate-900 dark:text-zinc-100">
                {step.title}
              </h3>
              <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-zinc-400">
                {step.description}
              </p>
            </div>
          );
        })}
      </div>
    </section>
  );
}
