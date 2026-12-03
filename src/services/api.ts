import type {
  BackendAiChatResponse,
  CreateScanPayload,
  CreateScanResponse,
  FindingStatus,
  HealthResponse,
  PatchFindingResponse,
  ScanDetail,
  ScanListItem,
  ScanSummary,
  SSEEventPayload,
} from '../types';
import {
  DEFAULT_BACKEND_URL,
  isLoopbackBackendUrl,
  normalizeBackendUrl,
  normalizeHealthResponse,
  normalizeScanDetailResponse,
  normalizeScanListResponse,
  parseFastApiErrorDetail,
} from '../utils/fastapiNormalize';

export { DEFAULT_BACKEND_URL };

const BACKEND_URL_KEY = 'secassess_backend_url';
const DEMO_MODE_KEY = 'secassess_demo_mode';
const ACTIVE_SCAN_ID_KEY = 'secassess_active_scan_id';

export class ApiError extends Error {
  readonly status: number;
  readonly detail: string;
  readonly isOffline: boolean;

  constructor(detail: string, status: number, isOffline = false) {
    super(detail);
    this.name = 'ApiError';
    this.status = status;
    this.detail = detail;
    this.isOffline = isOffline;
  }
}

export function getStoredBackendUrl(): string {
  try {
    const val = window.localStorage.getItem(BACKEND_URL_KEY);
    return val && val.trim() ? normalizeBackendUrl(val) : DEFAULT_BACKEND_URL;
  } catch {
    return DEFAULT_BACKEND_URL;
  }
}

export function setStoredBackendUrl(url: string): string {
  const normalized = normalizeBackendUrl(url);
  try {
    window.localStorage.setItem(BACKEND_URL_KEY, normalized);
  } catch {
    // ignore storage errors
  }
  return normalized;
}

export function getStoredDemoMode(): boolean {
  try {
    return window.localStorage.getItem(DEMO_MODE_KEY) === 'true';
  } catch {
    return false;
  }
}

export function setStoredDemoMode(enabled: boolean): void {
  try {
    window.localStorage.setItem(DEMO_MODE_KEY, enabled ? 'true' : 'false');
  } catch {
    // ignore
  }
}

export function getStoredActiveScanId(): string | null {
  try {
    return window.localStorage.getItem(ACTIVE_SCAN_ID_KEY);
  } catch {
    return null;
  }
}

export function setStoredActiveScanId(scanId: string | null): void {
  try {
    if (scanId) {
      window.localStorage.setItem(ACTIVE_SCAN_ID_KEY, scanId);
    } else {
      window.localStorage.removeItem(ACTIVE_SCAN_ID_KEY);
    }
  } catch {
    // ignore
  }
}

function shouldUseServerProxy(baseUrl: string): boolean {
  try {
    const parsed = new URL(baseUrl);
    return parsed.protocol === 'https:' && !isLoopbackBackendUrl(baseUrl);
  } catch {
    return false;
  }
}

function isMixedContentBlocked(baseUrl: string): boolean {
  try {
    return window.location.protocol === 'https:' && new URL(baseUrl).protocol === 'http:';
  } catch {
    return false;
  }
}

interface RequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  body?: unknown;
  timeoutMs?: number;
  baseUrlOverride?: string;
}

async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const base = normalizeBackendUrl(options.baseUrlOverride ?? getStoredBackendUrl());

  if (isMixedContentBlocked(base)) {
    throw new ApiError(
      `Mixed content blocked: this dashboard is served over HTTPS, so your browser cannot call an HTTP FastAPI backend at ${base}. Expose FastAPI over HTTPS using cloudflared or ngrok and enter the https:// URL in Settings.`,
      0,
      true
    );
  }

  const useProxy = shouldUseServerProxy(base);
  const url = useProxy ? `/api/fastapi-proxy${path}` : `${base}${path}`;

  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (useProxy) {
    headers['X-FastAPI-Base-URL'] = base;
  }
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), options.timeoutMs ?? 15000);

  let response: Response;
  try {
    response = await fetch(url, {
      method: options.method ?? 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: controller.signal,
    });
  } catch (err) {
    window.clearTimeout(timer);
    const isAbort = err instanceof Error && err.name === 'AbortError';
    const reason = isAbort
      ? `Backend at ${base} timed out after ${Math.round((options.timeoutMs ?? 15000) / 1000)}s.`
      : `Cannot reach FastAPI backend at ${base}. Ensure your FastAPI server is running, or enter your HTTPS tunnel URL (cloudflared / ngrok) in Settings.`;
    throw new ApiError(reason, 0, true);
  }
  window.clearTimeout(timer);

  const contentType = response.headers.get('content-type') || '';
  let parsedBody: unknown = null;
  let isJson = false;

  if (contentType.includes('application/json')) {
    try {
      parsedBody = await response.json();
      isJson = true;
    } catch {
      parsedBody = null;
    }
  } else {
    const text = await response.text().catch(() => '');
    const trimmed = text.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        parsedBody = JSON.parse(trimmed);
        isJson = true;
      } catch {
        parsedBody = trimmed;
      }
    } else {
      parsedBody = trimmed;
    }
  }

  if (!response.ok) {
    const fallback =
      response.status === 404
        ? `FastAPI endpoint ${path} was not found (HTTP 404) at ${base}. Check your Backend URL in Settings.`
        : `FastAPI backend returned HTTP ${response.status}.`;
    const detail = parseFastApiErrorDetail(parsedBody, fallback);
    throw new ApiError(detail, response.status, response.status === 502 || response.status === 503);
  }

  if (!isJson) {
    throw new ApiError(
      `Expected JSON from ${base}${path}, but received non-JSON content (${contentType || 'unknown'}). Verify your FastAPI URL and tunnel configuration in Settings.`,
      502,
      true
    );
  }

  return parsedBody as T;
}

export async function getBackendHealth(baseUrlOverride?: string): Promise<HealthResponse> {
  const raw = await apiRequest<unknown>('/api/health', {
    method: 'GET',
    timeoutMs: 10000,
    baseUrlOverride,
  });
  try {
    return normalizeHealthResponse(raw);
  } catch (err) {
    throw new ApiError(
      err instanceof Error ? err.message : 'Invalid /api/health response from FastAPI backend.',
      502,
      false
    );
  }
}

export async function createScan(payload: CreateScanPayload): Promise<CreateScanResponse> {
  const raw = await apiRequest<Record<string, unknown>>('/api/scans', {
    method: 'POST',
    body: payload,
  });
  const id = typeof raw?.id === 'string' ? raw.id : typeof raw?.scan_id === 'string' ? raw.scan_id : '';
  if (!id) {
    throw new ApiError('FastAPI POST /api/scans did not return a scan id.', 502, false);
  }
  return { id };
}

export async function listScans(): Promise<ScanListItem[]> {
  const raw = await apiRequest<unknown>('/api/scans', {
    method: 'GET',
  });
  return normalizeScanListResponse(raw);
}

export async function getScanDetail(scanId: string): Promise<ScanDetail> {
  const raw = await apiRequest<unknown>(`/api/scans/${encodeURIComponent(scanId)}`, {
    method: 'GET',
  });
  try {
    return normalizeScanDetailResponse(raw);
  } catch (err) {
    throw new ApiError(
      err instanceof Error ? err.message : 'Invalid scan detail response from FastAPI backend.',
      502,
      false
    );
  }
}

export async function stopScan(scanId: string): Promise<void> {
  await apiRequest<unknown>(`/api/scans/${encodeURIComponent(scanId)}/stop`, {
    method: 'POST',
  });
}

export async function patchFindingStatus(
  scanId: string,
  findingId: string,
  status: FindingStatus
): Promise<PatchFindingResponse> {
  return apiRequest<PatchFindingResponse>(
    `/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}`,
    {
      method: 'PATCH',
      body: { status },
    }
  );
}

export async function callBackendAiChat(
  messages: Array<{ role: 'user' | 'model'; text: string }>
): Promise<BackendAiChatResponse> {
  return apiRequest<BackendAiChatResponse>('/api/ai/chat', {
    method: 'POST',
    body: { messages },
    timeoutMs: 30000,
  });
}

export interface ScanEventHandlers {
  onReset: () => void;
  onEvent: (event: SSEEventPayload) => void;
  onDone: (summary?: ScanSummary) => void;
  onReconnecting: (attempt: number, maxAttempts: number) => void;
  onError: (message: string) => void;
}

/**
 * Connects to GET /api/scans/{id}/events via EventSource (routing public HTTPS
 * FastAPI URLs through /api/fastapi-proxy so CORS and ngrok interstitials never block SSE).
 * Resets live state on every reconnect because the backend replays all past events.
 * Retries up to 5 times with a 2-second delay, attaching the same handlers to each new EventSource.
 */
export function subscribeToScanEvents(
  scanId: string,
  handlers: ScanEventHandlers
): () => void {
  const base = getStoredBackendUrl();
  const useProxy = shouldUseServerProxy(base);
  const path = `/api/scans/${encodeURIComponent(scanId)}/events`;
  const url = useProxy
    ? `/api/fastapi-proxy${path}?target=${encodeURIComponent(base)}`
    : `${base}${path}`;

  const MAX_RETRIES = 5;
  const RETRY_DELAY_MS = 2000;

  let es: EventSource | null = null;
  let retryTimer: number | null = null;
  let retries = 0;
  let closed = false;
  let hasConnectedOnce = false;

  const handleMessage = (evt: MessageEvent<string>) => {
    if (closed) return;
    try {
      const parsed = JSON.parse(evt.data) as SSEEventPayload;
      if (parsed.done) {
        closed = true;
        es?.close();
        handlers.onDone(parsed.summary);
        return;
      }
      handlers.onEvent(parsed);
    } catch {
      // Ignore keepalive or non-JSON comments
    }
  };

  const handleError = () => {
    if (closed) return;
    es?.close();
    es = null;

    if (retries < MAX_RETRIES) {
      retries += 1;
      handlers.onReconnecting(retries, MAX_RETRIES);
      retryTimer = window.setTimeout(() => {
        if (!closed) {
          connect(true);
        }
      }, RETRY_DELAY_MS);
    } else {
      closed = true;
      handlers.onError(
        'Lost connection to the live scan stream after 5 attempts. Check Settings or refresh Scan History.'
      );
    }
  };

  const connect = (isReconnect: boolean) => {
    if (closed) return;
    if (isReconnect || hasConnectedOnce) {
      handlers.onReset();
    }
    hasConnectedOnce = true;

    try {
      es = new EventSource(url);
      es.onopen = () => {
        retries = 0;
      };
      es.onmessage = handleMessage;
      es.onerror = handleError;
    } catch {
      handleError();
    }
  };

  connect(false);

  return () => {
    closed = true;
    if (retryTimer !== null) {
      window.clearTimeout(retryTimer);
      retryTimer = null;
    }
    es?.close();
    es = null;
  };
}
