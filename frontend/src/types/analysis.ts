export type RiskLevel = "SAFE" | "LOW" | "POTENTIAL" | "HIGH";

export interface SignalBreakdownItem {
  score: number;
  confidence: number;
  strength: "low" | "medium" | "high";
  is_active: boolean;
  evidence: string[];
  ml_boosted: boolean;
  agreement: boolean;
}

export interface FusionMeta {
  agreements: string[];
  ml_only: string[];
  rule_only: string[];
}

export interface SimilarPattern {
  text: string;
  category: string;
  similarity: number;
}

export interface HighlightedPhrase {
  start: number;
  end: number;
  text: string;
  signal: string;
}

export interface AnalysisResponse {
  risk_level: RiskLevel;
  verdict_title: string;
  attack_detected: boolean;
  attack_type: string | null;
  categories: string[];
  rag_confidence: number;
  rule_confidence: number;
  overall_confidence: number;
  confidence_calculation: string;
  per_signal_breakdown: Record<string, SignalBreakdownItem>;
  active_signals: string[];
  strong_signals: string[];
  fusion_meta: FusionMeta;
  why_flagged: string[];
  safe_indicators: string[];
  similar_attack_patterns: SimilarPattern[];
  dos: string[];
  donts: string[];
  urls: string[];
  url_score: number;
  url_reasons: string[];
  highlighted_phrases: HighlightedPhrase[];
}

export interface HealthResponse {
  status: "ok" | "initializing";
  models_loaded: boolean;
  model_name?: string | null;
  pattern_count: number;
}
