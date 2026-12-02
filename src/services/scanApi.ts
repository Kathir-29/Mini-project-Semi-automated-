import type {
  Finding,
  ScanRecord,
  ScanRequestPayload,
  SSEEventPayload,
  ToolId,
} from '../types/scan';
import { calculateSecurityScore, countBySeverity } from '../utils/security';

function cleanBaseUrl(backendUrl: string): string {
  return backendUrl.trim().replace(/\/+$/, '');
}

async function fetchWithTimeout(url: string, options: RequestInit, timeoutMs = 5000): Promise<Response> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    window.clearTimeout(timer);
  }
}

export async function testBackendConnection(
  backendUrl: string
): Promise<{ reachable: boolean; latencyMs: number; message: string }> {
  const base = cleanBaseUrl(backendUrl);
  const start = performance.now();
  try {
    const res = await fetchWithTimeout(`${base}/api/scans`, { method: 'GET' }, 4000);
    const latencyMs = Math.round(performance.now() - start);
    if (res.ok || res.status === 404 || res.status === 405) {
      return {
        reachable: true,
        latencyMs,
        message: `Connected to scanner backend (${res.status}) in ${latencyMs}ms.`,
      };
    }
    return {
      reachable: false,
      latencyMs,
      message: `Backend responded with HTTP ${res.status}.`,
    };
  } catch (err) {
    const latencyMs = Math.round(performance.now() - start);
    const isAbort = err instanceof Error && err.name === 'AbortError';
    return {
      reachable: false,
      latencyMs,
      message: isAbort
        ? 'Connection timed out after 4s. Demo mode can be used offline.'
        : 'Backend unreachable at this URL. Verify the service is running and CORS is enabled.',
    };
  }
}

export async function startRealBackendScan(
  backendUrl: string,
  payload: ScanRequestPayload
): Promise<{ id: string }> {
  const base = cleanBaseUrl(backendUrl);
  const res = await fetchWithTimeout(
    `${base}/api/scans`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
    5000
  );

  if (!res.ok) {
    throw new Error(`Scanner backend returned HTTP ${res.status}`);
  }
  const data = (await res.json()) as { id?: string };
  if (!data?.id) {
    throw new Error('Scanner backend did not return a scan ID.');
  }
  return { id: String(data.id) };
}

export async function stopRealBackendScan(backendUrl: string, scanId: string): Promise<void> {
  const base = cleanBaseUrl(backendUrl);
  try {
    await fetchWithTimeout(
      `${base}/api/scans/${encodeURIComponent(scanId)}/stop`,
      { method: 'POST' },
      4000
    );
  } catch {
    // Graceful stop even if backend drops
  }
}

export async function fetchRealBackendScan(
  backendUrl: string,
  scanId: string
): Promise<Partial<ScanRecord> | null> {
  const base = cleanBaseUrl(backendUrl);
  try {
    const res = await fetchWithTimeout(
      `${base}/api/scans/${encodeURIComponent(scanId)}`,
      { method: 'GET' },
      5000
    );
    if (!res.ok) return null;
    return (await res.json()) as Partial<ScanRecord>;
  } catch {
    return null;
  }
}

/**
 * Connects to GET {BACKEND_URL}/api/scans/{id}/events with automatic reconnect
 * backoff on transient SSE stream drops.
 */
export function subscribeToScanSSE(
  backendUrl: string,
  scanId: string,
  handlers: {
    onEvent: (event: SSEEventPayload) => void;
    onConnectionIssue: (message: string) => void;
    onComplete: () => void;
    onFatalError: (message: string) => void;
  }
): () => void {
  const base = cleanBaseUrl(backendUrl);
  const url = `${base}/api/scans/${encodeURIComponent(scanId)}/events`;
  let es: EventSource | null = null;
  let closed = false;
  let retries = 0;
  let retryTimer: number | null = null;

  const connect = () => {
    if (closed) return;
    try {
      es = new EventSource(url);
    } catch {
      handlers.onFatalError('Browser could not open an EventSource stream to the backend.');
      return;
    }

    es.onopen = () => {
      retries = 0;
    };

    es.onmessage = (evt) => {
      try {
        const parsed = JSON.parse(evt.data) as SSEEventPayload & { done?: boolean };
        if (parsed.done) {
          closed = true;
          es?.close();
          handlers.onComplete();
          return;
        }
        if (parsed.tool && (['zap', 'nmap', 'sqlmap'] as ToolId[]).includes(parsed.tool)) {
          handlers.onEvent(parsed);
        }
      } catch {
        // Ignore non-JSON keepalive comments or malformed chunks
      }
    };

    es.onerror = () => {
      if (closed) return;
      es?.close();
      retries += 1;
      if (retries <= 3) {
        const waitMs = retries * 1500;
        handlers.onConnectionIssue(
          `Live stream interrupted. Reconnecting automatically (attempt ${retries}/3)...`
        );
        retryTimer = window.setTimeout(connect, waitMs);
      } else {
        closed = true;
        handlers.onFatalError(
          'Live stream lost after 3 reconnect attempts. Fetching latest results from backend...'
        );
      }
    };
  };

  connect();

  return () => {
    closed = true;
    if (retryTimer !== null) {
      window.clearTimeout(retryTimer);
    }
    es?.close();
  };
}

export async function sendAiChatMessage(payload: {
  messages: Array<{ role: 'user' | 'assistant'; content: string }>;
  finding?: Finding;
}): Promise<string> {
  const res = await fetch('/api/ai/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      messages: payload.messages,
      finding: payload.finding
        ? {
            title: payload.finding.title,
            severity: payload.finding.severity,
            tool: payload.finding.tool,
            location: payload.finding.location,
            evidence: payload.finding.evidence,
          }
        : undefined,
    }),
  });

  const data = (await res.json().catch(() => ({}))) as { reply?: string; error?: string };
  if (!res.ok || !data.reply) {
    throw new Error(data.error || 'Could not get a response from Gemini AI.');
  }
  return data.reply;
}

export async function generateExecutiveSummary(scan: ScanRecord): Promise<string> {
  const { score, grade } = calculateSecurityScore(scan.findings);
  const counts = countBySeverity(scan.findings);
  const topFindings = [...scan.findings]
    .sort((a, b) => {
      const order = { Critical: 5, High: 4, Medium: 3, Low: 2, Info: 1 };
      return order[b.severity] - order[a.severity];
    })
    .slice(0, 6)
    .map((f) => ({
      title: f.title,
      severity: f.severity,
      tool: f.tool,
      location: f.location,
    }));

  const res = await fetch('/api/ai/executive-summary', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client: scan.client,
      url: scan.url,
      mode: scan.mode,
      riskScore: score,
      grade,
      counts,
      topFindings,
    }),
  });

  const data = (await res.json().catch(() => ({}))) as { summary?: string; error?: string };
  if (!res.ok || !data.summary) {
    throw new Error(data.error || 'Failed to generate executive summary.');
  }
  return data.summary;
}
