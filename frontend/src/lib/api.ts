import type { AnalysisResponse, HealthResponse } from "@/types/analysis";

function getApiBaseUrl(): string {
  const raw = process.env.NEXT_PUBLIC_API_URL?.trim();
  if (!raw) {
    throw new Error(
      "Backend API URL is not configured (NEXT_PUBLIC_API_URL). Set it in .env.local or your deployment environment variables."
    );
  }
  return raw.replace(/\/+$/, "");
}

export interface AnalyzeOptions {
  onSlowResponse?: () => void;
  slowThresholdMs?: number;
  timeoutMs?: number;
}

export interface AnalyzeResultWithMeta {
  data: AnalysisResponse;
  latencyMs: number;
}

export async function fetchHealth(timeoutMs = 5000): Promise<HealthResponse> {
  const baseUrl = getApiBaseUrl();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(`${baseUrl}/health`, {
      method: "GET",
      signal: controller.signal,
    });
    if (!response.ok) {
      throw new Error(`Health check failed (${response.status})`);
    }
    return (await response.json()) as HealthResponse;
  } finally {
    clearTimeout(timer);
  }
}

export async function analyzeMessage(
  text: string,
  options: AnalyzeOptions = {}
): Promise<AnalyzeResultWithMeta> {
  const baseUrl = getApiBaseUrl();
  const {
    onSlowResponse,
    slowThresholdMs = 3000,
    timeoutMs = 90000,
  } = options;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);
  const slowTimerId = onSlowResponse
    ? setTimeout(() => onSlowResponse(), slowThresholdMs)
    : undefined;

  const startedAt = performance.now();

  try {
    const response = await fetch(`${baseUrl}/analyze`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ text }),
      signal: controller.signal,
    });

    if (!response.ok) {
      let detail = `Request failed with status ${response.status}.`;
      try {
        const body = (await response.json()) as {
          detail?: string | Array<{ msg?: string }>;
        };
        if (typeof body.detail === "string") {
          detail = body.detail;
        } else if (Array.isArray(body.detail) && body.detail[0]?.msg) {
          detail = body.detail[0].msg;
        }
      } catch {
        // Ignore JSON parse error on non-JSON error responses
      }
      throw new Error(detail);
    }

    const data = (await response.json()) as AnalysisResponse;
    const latencyMs = Math.round(performance.now() - startedAt);
    return { data, latencyMs };
  } catch (err) {
    if (err instanceof Error && err.name === "AbortError") {
      throw new Error(
        "The request timed out while waiting for the backend server. Please try again in a few seconds."
      );
    }
    if (err instanceof TypeError) {
      throw new Error(
        "Unable to reach the detection backend. Check that the API server is running and CORS is configured."
      );
    }
    throw err;
  } finally {
    clearTimeout(timeoutId);
    if (slowTimerId !== undefined) {
      clearTimeout(slowTimerId);
    }
  }
}
