import type {
  AppSettings,
  Finding,
  NmapPortDetail,
  ScanComparison,
  ScanRecord,
  Severity,
  SeverityCounts,
  SqlmapDetail,
  ToolId,
} from '../types/scan';

export const SEVERITY_ORDER: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Info'];

export const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Info: 1,
};

export const TOOL_LABELS: Record<ToolId, string> = {
  zap: 'OWASP ZAP',
  nmap: 'Nmap',
  sqlmap: 'sqlmap',
};

export const RISKY_PORTS = new Set([21, 23, 25, 110, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 9200, 27017]);

export function validateTargetUrl(raw: string): { valid: boolean; normalized?: string; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, error: 'Please enter a target website URL.' };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, error: 'URL must start with http:// or https://' };
    }
    if (!parsed.hostname || !parsed.hostname.includes('.') && parsed.hostname !== 'localhost') {
      return { valid: false, error: 'Please enter a valid domain name (e.g. https://client-site.com).' };
    }
    return { valid: true, normalized: parsed.toString().replace(/\/$/, '') };
  } catch {
    return { valid: false, error: 'Invalid URL format. Include http:// or https://' };
  }
}

export function sanitizeExternalUrl(raw: string): string | null {
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function countBySeverity(findings: Finding[]): SeverityCounts {
  const counts: SeverityCounts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Info: 0,
    total: findings.length,
  };
  for (const f of findings) {
    if (f.severity in counts) {
      counts[f.severity] += 1;
    }
  }
  return counts;
}

/**
 * Calculates a 0-100 Security Risk Score where 100 = cleanest posture (Grade A)
 * and 0 = severe exposure (Grade F).
 */
export function calculateSecurityScore(findings: Finding[]): {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  label: string;
} {
  if (findings.length === 0) {
    return { score: 100, grade: 'A', label: 'Strong Posture' };
  }

  const counts = countBySeverity(findings);
  const weightedRisk =
    counts.Critical * 22 +
    counts.High * 11 +
    counts.Medium * 5 +
    counts.Low * 2 +
    counts.Info * 0.5;

  const score = Math.max(5, Math.min(100, Math.round(100 * Math.exp(-weightedRisk / 85))));

  let grade: 'A' | 'B' | 'C' | 'D' | 'F';
  let label: string;
  if (score >= 90) {
    grade = 'A';
    label = 'Strong Posture';
  } else if (score >= 75) {
    grade = 'B';
    label = 'Good Posture';
  } else if (score >= 60) {
    grade = 'C';
    label = 'Moderate Risk';
  } else if (score >= 40) {
    grade = 'D';
    label = 'Elevated Risk';
  } else {
    grade = 'F';
    label = 'Critical Risk';
  }

  return { score, grade, label };
}

export function computeOverallProgress(scan: ScanRecord): number {
  const activeTools = scan.tools;
  if (activeTools.length === 0) return 0;
  const total = activeTools.reduce((sum, tool) => {
    const state = scan.toolStates[tool];
    return sum + (state ? Math.max(0, Math.min(100, state.progress)) : 0);
  }, 0);
  return Math.round(total / activeTools.length);
}

export type SortField = 'severity' | 'title' | 'location';
export type SortDirection = 'asc' | 'desc';

export function filterAndSortFindings(
  findings: Finding[],
  options: {
    search: string;
    severity: Severity | 'All';
    sortField: SortField;
    sortDirection: SortDirection;
  }
): Finding[] {
  const q = options.search.trim().toLowerCase();
  const filtered = findings.filter((f) => {
    if (options.severity !== 'All' && f.severity !== options.severity) {
      return false;
    }
    if (!q) return true;
    return (
      f.title.toLowerCase().includes(q) ||
      f.location.toLowerCase().includes(q) ||
      f.description.toLowerCase().includes(q) ||
      f.evidence.toLowerCase().includes(q) ||
      f.owasp.toLowerCase().includes(q)
    );
  });

  const dir = options.sortDirection === 'asc' ? 1 : -1;
  return [...filtered].sort((a, b) => {
    if (options.sortField === 'severity') {
      const diff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
      if (diff !== 0) return diff * dir;
      return a.title.localeCompare(b.title);
    }
    if (options.sortField === 'location') {
      return a.location.localeCompare(b.location) * dir;
    }
    return a.title.localeCompare(b.title) * dir;
  });
}

function findingSignature(f: Finding): string {
  return `${f.tool}::${f.title.toLowerCase().trim()}::${f.location.toLowerCase().trim()}`;
}

export function compareScans(currentScan: ScanRecord, previousScan: ScanRecord): ScanComparison {
  const prevMap = new Map<string, Finding>();
  for (const f of previousScan.findings) {
    prevMap.set(findingSignature(f), f);
  }
  const currMap = new Map<string, Finding>();
  for (const f of currentScan.findings) {
    currMap.set(findingSignature(f), f);
  }

  const newFindings: Finding[] = [];
  const persistingFindings: Finding[] = [];
  const resolvedFindings: Finding[] = [];

  for (const [sig, finding] of currMap.entries()) {
    if (prevMap.has(sig)) {
      persistingFindings.push(finding);
    } else {
      newFindings.push(finding);
    }
  }

  for (const [sig, finding] of prevMap.entries()) {
    if (!currMap.has(sig)) {
      resolvedFindings.push(finding);
    }
  }

  const currScore = calculateSecurityScore(currentScan.findings).score;
  const prevScore = calculateSecurityScore(previousScan.findings).score;
  const currCounts = countBySeverity(currentScan.findings);
  const prevCounts = countBySeverity(previousScan.findings);

  const severityDiffs: Record<Severity, number> = {
    Critical: currCounts.Critical - prevCounts.Critical,
    High: currCounts.High - prevCounts.High,
    Medium: currCounts.Medium - prevCounts.Medium,
    Low: currCounts.Low - prevCounts.Low,
    Info: currCounts.Info - prevCounts.Info,
  };

  return {
    currentScan,
    previousScan,
    scoreDelta: currScore - prevScore,
    newFindings,
    resolvedFindings,
    persistingFindings,
    severityDiffs,
  };
}

export function extractNmapPortDetail(finding: Finding): NmapPortDetail {
  if (finding.nmapDetail) return finding.nmapDetail;
  const portMatch = finding.location.match(/(\d+)\s*\/?\s*(tcp|udp)?/i);
  const port = portMatch ? Number(portMatch[1]) : 0;
  const protocol = (portMatch?.[2]?.toLowerCase() === 'udp' ? 'udp' : 'tcp') as 'tcp' | 'udp';
  const serviceMatch = finding.title.match(/:\s*([a-zA-Z0-9_-]+)/);
  const service = serviceMatch ? serviceMatch[1] : 'unknown';
  const risky = RISKY_PORTS.has(port) || finding.severity === 'Critical' || finding.severity === 'High';
  return {
    port,
    protocol,
    state: 'open',
    service,
    version: finding.evidence.slice(0, 60) || 'Version undetected',
    risky,
  };
}

export function extractSqlmapDetail(finding: Finding): SqlmapDetail {
  if (finding.sqlmapDetail) return finding.sqlmapDetail;
  const paramMatch = finding.location.match(/param(?:eter)?\s*[:=]?\s*([a-zA-Z0-9_.-]+)/i);
  return {
    parameter: paramMatch ? paramMatch[1] : 'id',
    injectionType: finding.title.includes('Time') ? 'Time-based blind' : 'Boolean-based blind / Union',
    dbms: finding.evidence.match(/MySQL|PostgreSQL|MSSQL|Oracle|SQLite/i)?.[0] ?? 'Unknown DBMS',
    testedUrl: finding.location,
    confirmed: finding.severity === 'Critical' || finding.severity === 'High',
  };
}

export function formatDuration(seconds: number): string {
  const safe = Math.max(0, Math.floor(seconds));
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function formatDateShort(iso: string): string {
  try {
    return new Intl.DateTimeFormat('en-US', {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function validateImportedScans(raw: unknown): { valid: boolean; scans?: ScanRecord[]; error?: string } {
  const items = Array.isArray(raw)
    ? raw
    : raw && typeof raw === 'object' && 'scans' in raw && Array.isArray((raw as { scans: unknown }).scans)
      ? (raw as { scans: unknown[] }).scans
      : null;

  if (!items) {
    return { valid: false, error: 'JSON must be an array of scans or an object with a "scans" array.' };
  }

  const validScans: ScanRecord[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Partial<ScanRecord>;
    if (
      typeof rec.id === 'string' &&
      typeof rec.url === 'string' &&
      validateTargetUrl(rec.url).valid &&
      typeof rec.client === 'string' &&
      Array.isArray(rec.findings)
    ) {
      validScans.push({
        id: rec.id,
        url: rec.url,
        client: rec.client.slice(0, 120),
        tester: typeof rec.tester === 'string' ? rec.tester.slice(0, 120) : 'Security Analyst',
        mode: rec.mode === 'full' ? 'full' : 'safe',
        tools: Array.isArray(rec.tools) ? (rec.tools as ToolId[]) : ['zap', 'nmap', 'sqlmap'],
        status: rec.status ?? 'Completed',
        startedAt: typeof rec.startedAt === 'string' ? rec.startedAt : new Date().toISOString(),
        completedAt: typeof rec.completedAt === 'string' ? rec.completedAt : undefined,
        durationSeconds: typeof rec.durationSeconds === 'number' ? rec.durationSeconds : 0,
        isDemo: Boolean(rec.isDemo),
        findings: rec.findings as Finding[],
        toolStates: rec.toolStates ?? {
          zap: { tool: 'zap', enabled: true, status: 'Completed', progress: 100, logs: [] },
          nmap: { tool: 'nmap', enabled: true, status: 'Completed', progress: 100, logs: [] },
          sqlmap: { tool: 'sqlmap', enabled: true, status: 'Completed', progress: 100, logs: [] },
        },
        executiveSummary: typeof rec.executiveSummary === 'string' ? rec.executiveSummary : undefined,
      });
    }
  }

  if (validScans.length === 0) {
    return { valid: false, error: 'No valid SecAssess scan records were found in the uploaded file.' };
  }

  return { valid: true, scans: validScans };
}

const HISTORY_KEY = 'secassess_scan_history_v1';
const SETTINGS_KEY = 'secassess_settings_v1';

export function loadScanHistory(fallback: ScanRecord[]): ScanRecord[] {
  try {
    const raw = window.localStorage.getItem(HISTORY_KEY);
    if (!raw) return fallback;
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed as ScanRecord[];
    }
    return fallback;
  } catch {
    return fallback;
  }
}

export function saveScanHistory(scans: ScanRecord[]): boolean {
  try {
    window.localStorage.setItem(HISTORY_KEY, JSON.stringify(scans));
    return true;
  } catch {
    return false;
  }
}

export function loadSettings(): AppSettings {
  const defaults: AppSettings = {
    backendUrl: 'http://localhost:8000',
    demoMode: true,
    theme: 'dark',
  };
  try {
    const raw = window.localStorage.getItem(SETTINGS_KEY);
    if (!raw) return defaults;
    const parsed = JSON.parse(raw) as Partial<AppSettings>;
    return {
      backendUrl: typeof parsed.backendUrl === 'string' && parsed.backendUrl.trim()
        ? parsed.backendUrl.trim()
        : defaults.backendUrl,
      demoMode: typeof parsed.demoMode === 'boolean' ? parsed.demoMode : defaults.demoMode,
      theme: parsed.theme === 'light' ? 'light' : 'dark',
    };
  } catch {
    return defaults;
  }
}

export function saveSettings(settings: AppSettings): boolean {
  try {
    window.localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
    return true;
  } catch {
    return false;
  }
}

export function clearAllStorage(): void {
  try {
    window.localStorage.removeItem(HISTORY_KEY);
  } catch {
    // Ignore storage access errors in restricted iframes
  }
}
