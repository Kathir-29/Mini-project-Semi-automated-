import type { AiErrorCause, AiErrorState, ScanDetail } from '../types';
import { callBackendAiChat } from './api';
import { SEVERITY_RANK } from '../utils/security';

const RETRY_DELAYS_MS = [2000, 4000];

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function isRetryableStatus(status: number): boolean {
  return status === 0 || status === 429 || status === 500 || status === 502 || status === 503;
}

function inferCauseFromStatus(status: number, rawMessage: string, explicitCause?: string): AiErrorCause {
  if (
    explicitCause === 'missing_key' ||
    explicitCause === 'invalid_key' ||
    explicitCause === 'quota_exceeded' ||
    explicitCause === 'model_not_found' ||
    explicitCause === 'network'
  ) {
    return explicitCause;
  }
  const lower = rawMessage.toLowerCase();
  if (lower.includes('missing gemini api key') || lower.includes('not configured')) return 'missing_key';
  if (status === 401 || status === 403 || lower.includes('api key')) return 'invalid_key';
  if (status === 429 || lower.includes('quota')) return 'quota_exceeded';
  if (status === 404 || lower.includes('not found')) return 'model_not_found';
  if (status === 0 || lower.includes('network') || lower.includes('offline') || lower.includes('fetch')) {
    return 'network';
  }
  return 'unknown';
}

function formatCauseMessage(cause: AiErrorCause, detail?: string): string {
  switch (cause) {
    case 'missing_key':
      return 'Gemini API key is missing. Add GEMINI_API_KEY in AI Studio Settings > Secrets (or enable AI on your FastAPI backend).';
    case 'invalid_key':
      return 'Gemini API key was rejected (invalid or unauthorized). Please check GEMINI_API_KEY in Settings > Secrets.';
    case 'quota_exceeded':
      return 'Gemini API quota exceeded (HTTP 429). Please wait a moment and click Retry, or verify your API billing tier.';
    case 'model_not_found':
      return 'Requested Gemini model was not found (HTTP 404). Verify model availability for your API key.';
    case 'network':
      return 'Network or offline error: could not reach the Gemini endpoint or the FastAPI AI fallback.';
    default:
      return detail || 'Gemini request failed due to an unexpected error.';
  }
}

interface StreamFailure {
  status: number;
  cause: AiErrorCause;
  message: string;
  detail?: string;
}

async function attemptServerStream(
  messages: Array<{ role: 'user' | 'model'; text: string }>,
  onChunk: (delta: string) => void,
  signal?: AbortSignal
): Promise<string> {
  let response: Response;
  try {
    response = await fetch('/api/ai/stream', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ messages }),
      signal,
    });
  } catch (err) {
    const raw = err instanceof Error ? err.message : String(err);
    throw {
      status: 0,
      cause: 'network',
      message: 'Network error connecting to the local Gemini proxy.',
      detail: raw,
    } satisfies StreamFailure;
  }

  if (!response.ok) {
    const payload = (await response.json().catch(() => ({}))) as {
      cause?: string;
      error?: string;
      detail?: string;
    };
    const rawMsg = payload.error || `HTTP ${response.status}`;
    const cause = inferCauseFromStatus(response.status, rawMsg, payload.cause);
    throw {
      status: response.status,
      cause,
      message: rawMsg,
      detail: payload.detail,
    } satisfies StreamFailure;
  }

  if (!response.body) {
    throw {
      status: 502,
      cause: 'unknown',
      message: 'Streaming response body was unavailable.',
    } satisfies StreamFailure;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let accumulated = '';

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });

    const parts = buffer.split('\n\n');
    buffer = parts.pop() ?? '';

    for (const part of parts) {
      const line = part
        .split('\n')
        .find((l) => l.startsWith('data: '));
      if (!line) continue;
      const jsonStr = line.slice(6).trim();
      if (!jsonStr) continue;

      let parsed: { delta?: string; done?: boolean; error?: string; cause?: string; detail?: string };
      try {
        parsed = JSON.parse(jsonStr) as {
          delta?: string;
          done?: boolean;
          error?: string;
          cause?: string;
          detail?: string;
        };
      } catch {
        continue;
      }

      if (parsed.error) {
        const cause = inferCauseFromStatus(502, parsed.error, parsed.cause);
        throw {
          status: 502,
          cause,
          message: parsed.error,
          detail: parsed.detail,
        } satisfies StreamFailure;
      }

      if (parsed.delta) {
        accumulated += parsed.delta;
        onChunk(parsed.delta);
      }
    }
  }

  return accumulated;
}

/**
 * Streams a defensive remediation reply via Gemini (with 2 retries: 2s, 4s on 429/500/503/network).
 * Falls back to FastAPI POST /api/ai/chat if Gemini still fails.
 * Throws typed AiErrorState with specific cause if both fail.
 */
export async function streamAiAdvice(params: {
  messages: Array<{ role: 'user' | 'model'; text: string }>;
  onChunk: (delta: string) => void;
  signal?: AbortSignal;
}): Promise<{ text: string; source: 'gemini' | 'backend_fallback' }> {
  let lastError: StreamFailure | null = null;

  for (let attempt = 0; attempt <= RETRY_DELAYS_MS.length; attempt++) {
    try {
      const text = await attemptServerStream(params.messages, params.onChunk, params.signal);
      if (text.trim()) {
        return { text, source: 'gemini' };
      }
      lastError = {
        status: 502,
        cause: 'unknown',
        message: 'Gemini returned an empty reply.',
      };
    } catch (err) {
      if (params.signal?.aborted) {
        throw { cause: 'network', message: 'Request cancelled.' } satisfies AiErrorState;
      }
      const failure = (err && typeof err === 'object' && 'cause' in err
        ? err
        : {
            status: 0,
            cause: 'unknown',
            message: err instanceof Error ? err.message : String(err),
          }) as StreamFailure;

      console.error(`[SecAssess AI attempt ${attempt + 1}]`, failure);
      lastError = failure;

      const shouldRetry =
        attempt < RETRY_DELAYS_MS.length && isRetryableStatus(failure.status);
      if (shouldRetry) {
        await wait(RETRY_DELAYS_MS[attempt]);
        continue;
      }
      break;
    }
  }

  // Fallback to FastAPI backend POST /api/ai/chat
  try {
    const fallback = await callBackendAiChat(params.messages);
    if (fallback && typeof fallback.text === 'string' && fallback.text.trim()) {
      params.onChunk(fallback.text);
      return { text: fallback.text, source: 'backend_fallback' };
    }
  } catch (fallbackErr) {
    console.error('[SecAssess Backend AI Fallback Error]', fallbackErr);
  }

  const cause = lastError?.cause ?? 'unknown';
  const aiErr: AiErrorState = {
    cause,
    message: formatCauseMessage(cause, lastError?.message),
    detail: lastError?.detail,
  };
  throw aiErr;
}

export async function requestExecutiveSummary(scan: ScanDetail): Promise<string> {
  const topFindings = [...scan.findings]
    .filter((f) => f.status !== 'false_positive')
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
    .slice(0, 6)
    .map((f) => ({
      title: f.title,
      severity: f.severity,
      tool: f.tool,
      location: f.location,
    }));

  let lastError: StreamFailure | null = null;

  for (let attempt = 0; attempt <= RETRY_DELAYS_MS.length; attempt++) {
    try {
      const res = await fetch('/api/ai/executive-summary', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          client: scan.request.client,
          url: scan.request.url,
          mode: scan.request.mode,
          summary: scan.summary,
          topFindings,
        }),
      });

      const payload = (await res.json().catch(() => ({}))) as {
        text?: string;
        error?: string;
        cause?: string;
        detail?: string;
      };

      if (res.ok && payload.text) {
        return payload.text;
      }

      const rawMsg = payload.error || `HTTP ${res.status}`;
      const cause = inferCauseFromStatus(res.status, rawMsg, payload.cause);
      lastError = { status: res.status, cause, message: rawMsg, detail: payload.detail };
      console.error(`[SecAssess Executive Summary attempt ${attempt + 1}]`, lastError);

      if (attempt < RETRY_DELAYS_MS.length && isRetryableStatus(res.status)) {
        await wait(RETRY_DELAYS_MS[attempt]);
        continue;
      }
      break;
    } catch (err) {
      const raw = err instanceof Error ? err.message : String(err);
      lastError = { status: 0, cause: 'network', message: raw };
      console.error(`[SecAssess Executive Summary attempt ${attempt + 1}]`, err);
      if (attempt < RETRY_DELAYS_MS.length) {
        await wait(RETRY_DELAYS_MS[attempt]);
        continue;
      }
    }
  }

  // Fallback to backend POST /api/ai/chat
  try {
    const prompt = `Write a short non-technical executive summary for client ${scan.request.client} (${scan.request.url}). Score: ${scan.summary.score}/100 (Grade ${scan.summary.grade}). Critical: ${scan.summary.Critical}, High: ${scan.summary.High}, Medium: ${scan.summary.Medium}, Low: ${scan.summary.Low}, Info: ${scan.summary.Info}. Top issues:\n${topFindings
      .map((f) => `- [${f.severity}] ${f.title} (${f.tool})`)
      .join('\n')}`;
    const fallback = await callBackendAiChat([{ role: 'user', text: prompt }]);
    if (fallback.text?.trim()) {
      return fallback.text;
    }
  } catch (fallbackErr) {
    console.error('[SecAssess Executive Summary Backend Fallback Error]', fallbackErr);
  }

  const cause = lastError?.cause ?? 'unknown';
  throw {
    cause,
    message: formatCauseMessage(cause, lastError?.message),
    detail: lastError?.detail,
  } satisfies AiErrorState;
}
