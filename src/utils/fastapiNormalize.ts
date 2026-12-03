import type {
  Finding,
  HealthResponse,
  ScanDetail,
  ScanListItem,
  ScanMeta,
  ScanRequestInfo,
  ScanStatus,
  ScanSummary,
  Severity,
  ToolHealthInfo,
  ToolId,
} from '../types';
import { calculateSummaryFromFindings } from './security';

export const DEFAULT_BACKEND_URL = 'http://localhost:8000';

/**
 * Normalizes a user-entered FastAPI backend base URL:
 * - trims whitespace
 * - prepends https:// if scheme is missing for non-localhost hosts (http:// for localhost)
 * - strips accidental trailing paths like /api, /api/health, /docs, /redoc, /openapi.json
 * - strips trailing slashes
 */
export function normalizeBackendUrl(raw: string): string {
  let cleaned = (raw || '').trim();
  if (!cleaned) return DEFAULT_BACKEND_URL;

  if (!/^https?:\/\//i.test(cleaned)) {
    const isLocal = /^(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(cleaned);
    cleaned = `${isLocal ? 'http' : 'https'}://${cleaned}`;
  }

  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return DEFAULT_BACKEND_URL;
    }
    let pathname = parsed.pathname.replace(/\/+$/, '');
    pathname = pathname.replace(/\/(api\/health|api\/scans|api|docs|redoc|openapi\.json)$/i, '');
    pathname = pathname.replace(/\/+$/, '');
    return `${parsed.origin}${pathname}`;
  } catch {
    return cleaned.replace(/\/+$/, '');
  }
}

export function isLoopbackBackendUrl(url: string): boolean {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  } catch {
    return false;
  }
}

/**
 * Extracts a clean, human-readable error message from FastAPI JSON error responses,
 * including Pydantic 422 validation error arrays: { detail: [{ loc: [...], msg: "..." }] }.
 */
export function parseFastApiErrorDetail(body: unknown, fallback: string): string {
  if (typeof body === 'string' && body.trim()) {
    const trimmed = body.trim();
    if (/^<!doctype html|^<html/i.test(trimmed)) {
      return fallback;
    }
    return trimmed.slice(0, 300);
  }

  if (body && typeof body === 'object') {
    const rec = body as Record<string, unknown>;
    if (typeof rec.detail === 'string' && rec.detail.trim()) {
      return rec.detail.trim();
    }
    if (Array.isArray(rec.detail) && rec.detail.length > 0) {
      const messages = rec.detail
        .slice(0, 3)
        .map((entry) => {
          if (typeof entry === 'string') return entry;
          if (entry && typeof entry === 'object') {
            const item = entry as Record<string, unknown>;
            const msg = typeof item.msg === 'string' ? item.msg.trim() : '';
            const locArr = Array.isArray(item.loc)
              ? item.loc
                  .filter((p) => p !== 'body' && p !== 'query' && p !== 'path')
                  .map(String)
              : [];
            if (locArr.length > 0 && msg) {
              return `${locArr.join('.')}: ${msg}`;
            }
            if (msg) return msg;
          }
          return '';
        })
        .filter(Boolean);
      if (messages.length > 0) {
        return messages.join(' · ');
      }
    }
    if (typeof rec.error === 'string' && rec.error.trim()) {
      return rec.error.trim();
    }
    if (typeof rec.message === 'string' && rec.message.trim()) {
      return rec.message.trim();
    }
  }
  return fallback;
}

function normalizeToolHealth(raw: unknown, toolName: string): ToolHealthInfo {
  if (typeof raw === 'boolean') {
    return { ok: raw, error: raw ? undefined : `${toolName} is unavailable` };
  }
  if (raw && typeof raw === 'object') {
    const rec = raw as Record<string, unknown>;
    const ok =
      typeof rec.ok === 'boolean'
        ? rec.ok
        : typeof rec.available === 'boolean'
          ? rec.available
          : typeof rec.installed === 'boolean'
            ? rec.installed
            : rec.status === 'ok' || rec.status === 'ready';
    return {
      ok,
      version: typeof rec.version === 'string' ? rec.version : undefined,
      error: typeof rec.error === 'string' ? rec.error : undefined,
    };
  }
  return { ok: false, error: `${toolName} status not returned by /api/health` };
}

export function normalizeHealthResponse(raw: unknown): HealthResponse {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Backend /api/health did not return a valid JSON object.');
  }
  const rec = raw as Record<string, unknown>;
  const toolsRaw =
    rec.tools && typeof rec.tools === 'object' ? (rec.tools as Record<string, unknown>) : {};

  const nmap = normalizeToolHealth(toolsRaw.nmap ?? rec.nmap, 'Nmap');
  const zap = normalizeToolHealth(toolsRaw.zap ?? rec.zap, 'OWASP ZAP');
  const sqlmap = normalizeToolHealth(toolsRaw.sqlmap ?? rec.sqlmap, 'sqlmap');

  const ok =
    typeof rec.ok === 'boolean'
      ? rec.ok
      : rec.status === 'ok' || rec.status === 'healthy' || nmap.ok || zap.ok || sqlmap.ok;

  const allowed_hosts = Array.isArray(rec.allowed_hosts)
    ? rec.allowed_hosts.map(String).filter(Boolean)
    : [];

  return {
    ok,
    tools: { nmap, zap, sqlmap },
    allowed_hosts,
    ai_backend: Boolean(rec.ai_backend),
  };
}

const VALID_TOOLS: ToolId[] = ['nmap', 'zap', 'sqlmap'];
const VALID_SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Info'];
const VALID_STATUSES: ScanStatus[] = ['queued', 'running', 'completed', 'failed', 'stopped'];

function normalizeSeverity(val: unknown): Severity {
  if (typeof val === 'string') {
    const match = VALID_SEVERITIES.find((s) => s.toLowerCase() === val.trim().toLowerCase());
    if (match) return match;
    if (val.trim().toLowerCase() === 'informational') return 'Info';
  }
  return 'Info';
}

function normalizeFinding(raw: unknown, idx: number): Finding {
  const rec = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const toolVal = typeof rec.tool === 'string' ? rec.tool.toLowerCase() : 'zap';
  const tool: ToolId = VALID_TOOLS.includes(toolVal as ToolId) ? (toolVal as ToolId) : 'zap';
  const rawStatus = typeof rec.status === 'string' ? rec.status.toLowerCase() : 'unreviewed';
  const status =
    rawStatus === 'confirmed' || rawStatus === 'false_positive' ? rawStatus : 'unreviewed';

  return {
    ...(rec as unknown as Finding),
    id: typeof rec.id === 'string' && rec.id ? rec.id : `finding-${idx + 1}`,
    tool,
    title: typeof rec.title === 'string' && rec.title ? rec.title : 'Untitled finding',
    severity: normalizeSeverity(rec.severity),
    location: typeof rec.location === 'string' ? rec.location : '',
    description: typeof rec.description === 'string' ? rec.description : '',
    evidence: typeof rec.evidence === 'string' ? rec.evidence : '',
    remediation: typeof rec.remediation === 'string' ? rec.remediation : '',
    status,
    references: Array.isArray(rec.references) ? rec.references.map(String) : undefined,
    instances: Array.isArray(rec.instances) ? rec.instances.map(String) : undefined,
    techniques: Array.isArray(rec.techniques) ? rec.techniques.map(String) : undefined,
  };
}

function normalizeRequestInfo(raw: unknown): ScanRequestInfo {
  const rec = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const tools: ToolId[] = Array.isArray(rec.tools)
    ? rec.tools
        .map((t) => String(t).toLowerCase())
        .filter((t): t is ToolId => VALID_TOOLS.includes(t as ToolId))
    : ['nmap', 'zap', 'sqlmap'];

  return {
    url: typeof rec.url === 'string' ? rec.url : '',
    client: typeof rec.client === 'string' && rec.client ? rec.client : 'Client',
    tester: typeof rec.tester === 'string' && rec.tester ? rec.tester : 'Analyst',
    tools,
    mode: rec.mode === 'full' ? 'full' : 'safe',
    authorised: rec.authorised !== false,
  };
}

function normalizeSummary(raw: unknown, findings?: Finding[]): ScanSummary {
  if (raw && typeof raw === 'object') {
    const rec = raw as Record<string, unknown>;
    const hasCore =
      typeof rec.score === 'number' &&
      typeof rec.grade === 'string' &&
      rec.per_tool &&
      typeof rec.per_tool === 'object';
    if (hasCore) {
      return rec as unknown as ScanSummary;
    }
  }
  return calculateSummaryFromFindings(findings ?? []);
}

export function normalizeScanListItem(raw: unknown): ScanListItem {
  const rec = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const rawStatus = typeof rec.status === 'string' ? rec.status.toLowerCase() : 'completed';
  const status: ScanStatus = VALID_STATUSES.includes(rawStatus as ScanStatus)
    ? (rawStatus as ScanStatus)
    : 'completed';
  const findings = Array.isArray(rec.findings) ? rec.findings.map(normalizeFinding) : undefined;

  return {
    id: String(rec.id ?? rec.scan_id ?? ''),
    created:
      typeof rec.created === 'string'
        ? rec.created
        : typeof rec.created_at === 'string'
          ? rec.created_at
          : new Date().toISOString(),
    request: normalizeRequestInfo(rec.request),
    status,
    summary: normalizeSummary(rec.summary, findings),
    meta: (rec.meta && typeof rec.meta === 'object' ? rec.meta : {}) as ScanMeta,
  };
}

export function normalizeScanListResponse(raw: unknown): ScanListItem[] {
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).scans)
      ? ((raw as Record<string, unknown>).scans as unknown[])
      : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).items)
        ? ((raw as Record<string, unknown>).items as unknown[])
        : [];
  return list.map(normalizeScanListItem).filter((s) => Boolean(s.id));
}

export function normalizeScanDetailResponse(raw: unknown): ScanDetail {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Backend did not return a valid scan detail JSON object.');
  }
  const rec = raw as Record<string, unknown>;
  const findings = Array.isArray(rec.findings) ? rec.findings.map(normalizeFinding) : [];
  const base = normalizeScanListItem({ ...rec, findings });
  return {
    ...base,
    summary: normalizeSummary(rec.summary, findings),
    findings,
  };
}
