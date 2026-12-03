import type {
  Finding,
  RiskGrade,
  ScanComparisonResult,
  ScanDetail,
  ScanSummary,
  Severity,
  ToolId,
  ToolSummaryCounts,
} from '../types';

export const SEVERITY_ORDER: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Info'];

export const SEVERITY_RANK: Record<Severity, number> = {
  Critical: 5,
  High: 4,
  Medium: 3,
  Low: 2,
  Info: 1,
};

export const TOOL_LABELS: Record<ToolId, string> = {
  nmap: 'Nmap',
  zap: 'OWASP ZAP',
  sqlmap: 'sqlmap',
};

export function emptyToolCounts(): ToolSummaryCounts {
  return { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0, total: 0 };
}

/**
 * Exact scoring formula matching the FastAPI backend (Section 6):
 * score = max(0, 100 - (15*Critical + 10*High + 2*Medium + 1*Low)); Info = 0; false positives excluded.
 * Grades: A 90-100, B 75-89, C 60-74, D 40-59, F <40.
 */
export function computeGradeFromScore(score: number): RiskGrade {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

export function getRiskLabelForGrade(grade: RiskGrade): string {
  switch (grade) {
    case 'A':
      return 'Low Risk';
    case 'B':
      return 'Guarded Risk';
    case 'C':
      return 'Moderate Risk';
    case 'D':
      return 'High Risk';
    case 'F':
      return 'Critical Risk';
  }
}

export function calculateSummaryFromFindings(findings: Finding[]): ScanSummary {
  const perTool: ScanSummary['per_tool'] = {
    nmap: emptyToolCounts(),
    zap: emptyToolCounts(),
    sqlmap: emptyToolCounts(),
  };

  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let info = 0;

  for (const finding of findings) {
    if (finding.status === 'false_positive') {
      continue;
    }
    const bucket = perTool[finding.tool];
    if (bucket) {
      bucket[finding.severity] += 1;
      bucket.total += 1;
    }

    switch (finding.severity) {
      case 'Critical':
        critical += 1;
        break;
      case 'High':
        high += 1;
        break;
      case 'Medium':
        medium += 1;
        break;
      case 'Low':
        low += 1;
        break;
      case 'Info':
        info += 1;
        break;
    }
  }

  const penalty = 15 * critical + 10 * high + 2 * medium + 1 * low;
  const score = Math.max(0, 100 - penalty);
  const grade = computeGradeFromScore(score);
  const total = critical + high + medium + low + info;

  return {
    Critical: critical,
    High: high,
    Medium: medium,
    Low: low,
    Info: info,
    score,
    grade,
    total,
    per_tool: perTool,
  };
}

export function validateEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email.trim());
}

export type PasswordStrength = 'weak' | 'medium' | 'strong';

export function evaluatePassword(password: string): {
  valid: boolean;
  strength: PasswordStrength;
  error?: string;
} {
  const hasMinLen = password.length >= 8;
  const hasLetter = /[a-zA-Z]/.test(password);
  const hasNumber = /\d/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasLower = /[a-z]/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);

  if (!hasMinLen) {
    return { valid: false, strength: 'weak', error: 'Password must be at least 8 characters.' };
  }
  if (!hasLetter || !hasNumber) {
    return {
      valid: false,
      strength: 'weak',
      error: 'Password must include at least one letter and one number.',
    };
  }

  let points = 0;
  if (password.length >= 12) points += 2;
  else if (password.length >= 10) points += 1;
  if (hasUpper && hasLower) points += 1;
  if (hasSymbol) points += 2;

  const strength: PasswordStrength = points >= 3 ? 'strong' : 'medium';
  return { valid: true, strength };
}

export function validateTargetUrl(raw: string): {
  valid: boolean;
  normalized?: string;
  hostname?: string;
  error?: string;
} {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, error: 'Enter a target URL starting with http:// or https://' };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, error: 'URL must use http:// or https://' };
    }
    if (!parsed.hostname) {
      return { valid: false, error: 'URL must include a valid hostname.' };
    }
    return {
      valid: true,
      normalized: parsed.toString().replace(/\/$/, ''),
      hostname: parsed.hostname.toLowerCase(),
    };
  } catch {
    return { valid: false, error: 'Enter a valid URL (e.g. https://target.example.com).' };
  }
}

export function isHostAllowed(hostname: string, allowedHosts: string[]): boolean {
  if (!allowedHosts || allowedHosts.length === 0) return true;
  const cleanHost = hostname.trim().toLowerCase();
  return allowedHosts.some((rawEntry) => {
    const entry = rawEntry.trim().toLowerCase();
    if (!entry) return false;
    if (entry === '*') return true;
    const stripped = entry.replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
    if (stripped.startsWith('*.')) {
      const suffix = stripped.slice(1); // ".example.com"
      return cleanHost === stripped.slice(2) || cleanHost.endsWith(suffix);
    }
    return cleanHost === stripped;
  });
}

function findingMatchKey(f: Finding): string {
  return `${f.tool}::${f.title.trim().toLowerCase()}::${f.location.trim().toLowerCase()}`;
}

/**
 * Compares two scans by matching findings on (tool + title + location).
 * False positives are excluded from active comparison counts.
 */
export function compareTwoScans(newerScan: ScanDetail, olderScan: ScanDetail): ScanComparisonResult {
  const olderMap = new Map<string, Finding>();
  for (const f of olderScan.findings) {
    if (f.status !== 'false_positive') {
      olderMap.set(findingMatchKey(f), f);
    }
  }

  const newerMap = new Map<string, Finding>();
  for (const f of newerScan.findings) {
    if (f.status !== 'false_positive') {
      newerMap.set(findingMatchKey(f), f);
    }
  }

  const newFindings: Finding[] = [];
  const stillOpenFindings: Finding[] = [];
  const fixedFindings: Finding[] = [];

  for (const [key, finding] of newerMap.entries()) {
    if (olderMap.has(key)) {
      stillOpenFindings.push(finding);
    } else {
      newFindings.push(finding);
    }
  }

  for (const [key, finding] of olderMap.entries()) {
    if (!newerMap.has(key)) {
      fixedFindings.push(finding);
    }
  }

  return {
    newerScan,
    olderScan,
    scoreDelta: newerScan.summary.score - olderScan.summary.score,
    newFindings,
    fixedFindings,
    stillOpenFindings,
  };
}

/**
 * Strips potentially sensitive headers/tokens before sending finding evidence to Gemini AI.
 */
export function redactSensitiveEvidence(raw: string, maxLength = 1500): string {
  const redacted = raw
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
    .replace(/(Cookie|Set-Cookie|Authorization)\s*:\s*[^\r\n]+/gi, '$1: [REDACTED]')
    .replace(/(password|passwd|pwd|api_key|apikey|token|secret)\s*[:=]\s*[^\s&;,\r\n]+/gi, '$1=[REDACTED]');
  return redacted.slice(0, maxLength);
}

export function buildFindingAiPrompt(finding: Finding): string {
  const safeEvidence = redactSensitiveEvidence(finding.evidence || 'No evidence captured.', 1500);
  const owaspCwe = [finding.owasp, finding.cwe].filter(Boolean).join(' / ') || 'Not specified';
  return [
    `Title: ${finding.title}`,
    `Severity: ${finding.severity}`,
    `Tool: ${TOOL_LABELS[finding.tool]}`,
    `Location: ${finding.location}`,
    `OWASP / CWE: ${owaspCwe}`,
    `Evidence: ${safeEvidence}`,
    '',
    'How do I fix this?',
  ].join('\n');
}

export function formatDateTime(iso?: string): string {
  if (!iso) return '—';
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

export function formatDuration(seconds?: number): string {
  if (typeof seconds !== 'number' || Number.isNaN(seconds) || seconds < 0) return '—';
  const total = Math.floor(seconds);
  const mins = Math.floor(total / 60);
  const secs = total % 60;
  if (mins === 0) return `${secs}s`;
  return `${mins}m ${String(secs).padStart(2, '0')}s`;
}

export function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'SA';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}
