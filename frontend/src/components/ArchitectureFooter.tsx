import { Cpu, Database, GitMerge, Lock, Scale } from "lucide-react";

const PIPELINE_STEPS = [
  {
    icon: Cpu,
    stage: "STAGE 01",
    title: "Adversarial Normalization",
    description:
      "Decodes leetspeak and spacing obfuscation while mapping multilingual phishing terms without altering raw lexical markers.",
  },
  {
    icon: Database,
    stage: "STAGE 02 · 60%",
    title: "Semantic RAG Retrieval",
    description:
      "Encodes text via all-MiniLM-L6-v2 and runs cosine similarity against 2,072 curated attack, SMS spam, and category patterns.",
  },
  {
    icon: Scale,
    stage: "STAGE 03 · 40%",
    title: "Heuristic Rule Engine",
    description:
      "Scores Urgency, Fear/Threat, Authority, Impersonation, and Reward/Lure tactics alongside offline URL and brand-consistency checks.",
  },
  {
    icon: GitMerge,
    stage: "STAGE 04",
    title: "Bidirectional Fusion",
    description:
      "Combines 0.6 x RAG + 0.4 x Rules with a +15% ML-rule agreement boost and severity floors to classify SAFE, LOW, POTENTIAL, or HIGH.",
  },
];

export function ArchitectureFooter() {
  return (
    <section
      aria-labelledby="how-it-works-heading"
      className="mt-6 rounded-xl border border-slate-200 bg-white shadow-xs dark:border-zinc-800/90 dark:bg-[#11141b]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3.5 dark:border-zinc-800/80">
        <div>
          <h2
            id="how-it-works-heading"
            className="text-xs font-semibold uppercase tracking-wider text-slate-800 dark:text-zinc-200"
          >
            How It Works — Detection Architecture
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-zinc-400">
            Decoupled Next.js UI communicating via REST with a stateful FastAPI
            inference container.
          </p>
        </div>
        <div className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-[11px] text-slate-600 dark:border-zinc-800 dark:bg-[#090b0f] dark:text-zinc-400">
          <Lock className="h-3 w-3 text-emerald-500" />
          <span>Zero Persistence · Transient Memory</span>
        </div>
      </div>

      <div className="grid gap-px bg-slate-200 sm:grid-cols-2 lg:grid-cols-4 dark:bg-zinc-800/80">
        {PIPELINE_STEPS.map((step) => {
          const Icon = step.icon;
          return (
            <div
              key={step.title}
              className="bg-white p-4 sm:p-5 dark:bg-[#11141b]"
            >
              <div className="mb-2.5 flex items-center justify-between">
                <span className="font-mono text-[10px] font-semibold tracking-wider text-rose-600 dark:text-rose-400">
                  {step.stage}
                </span>
                <Icon className="h-4 w-4 text-slate-400 dark:text-zinc-500" />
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
