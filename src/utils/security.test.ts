import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateSecurityScore,
  compareScans,
  countBySeverity,
  filterAndSortFindings,
  formatDuration,
  sanitizeExternalUrl,
  validateImportedScans,
  validateTargetUrl,
} from './security';
import type { Finding, ScanRecord } from '../types/scan';

const sampleFindings: Finding[] = [
  {
    id: 'f1',
    tool: 'sqlmap',
    title: 'SQL Injection on id parameter',
    severity: 'Critical',
    location: '/api/orders?id=104',
    description: 'Unsanitized query parameter',
    evidence: 'MySQL 8.0 boolean-based blind confirmed',
    remediation: 'Use parameterized prepared statements',
    owasp: 'A03:2021 – Injection',
  },
  {
    id: 'f2',
    tool: 'zap',
    title: 'Reflected Cross-Site Scripting (XSS)',
    severity: 'High',
    location: '/search?q=test',
    description: 'Unencoded reflection in search heading',
    evidence: 'Response echoes query parameter raw',
    remediation: 'Apply contextual HTML output encoding',
    owasp: 'A03:2021 – Injection',
  },
  {
    id: 'f3',
    tool: 'zap',
    title: 'Missing Content-Security-Policy Header',
    severity: 'Medium',
    location: 'https://demo.example.com/',
    description: 'No CSP response header detected',
    evidence: 'HTTP/1.1 200 OK without Content-Security-Policy',
    remediation: 'Add strict Content-Security-Policy header',
    owasp: 'A05:2021 – Security Misconfiguration',
  },
  {
    id: 'f4',
    tool: 'nmap',
    title: 'Open Port 443/tcp (HTTPS)',
    severity: 'Info',
    location: '443/tcp',
    description: 'Standard TLS web listener',
    evidence: 'nginx 1.24.0 TLSv1.3',
    remediation: 'Keep TLS ciphers updated',
    owasp: 'A05:2021 – Security Misconfiguration',
  },
];

test('validateTargetUrl accepts http/https and rejects unsafe or malformed URLs', () => {
  assert.equal(validateTargetUrl('https://client.example.com/').valid, true);
  assert.equal(validateTargetUrl('https://client.example.com/').normalized, 'https://client.example.com');
  assert.equal(validateTargetUrl('http://localhost:8080').valid, true);
  assert.equal(validateTargetUrl('javascript:alert(1)').valid, false);
  assert.equal(validateTargetUrl('ftp://files.example.com').valid, false);
  assert.equal(validateTargetUrl('').valid, false);
  assert.equal(sanitizeExternalUrl('javascript:alert(1)'), null);
  assert.equal(sanitizeExternalUrl('https://example.com/test'), 'https://example.com/test');
});

test('calculateSecurityScore computes weighted score and letter grades accurately', () => {
  const clean = calculateSecurityScore([]);
  assert.equal(clean.score, 100);
  assert.equal(clean.grade, 'A');

  const mixed = calculateSecurityScore(sampleFindings);
  // weighted = 22 + 11 + 5 + 0.5 = 38.5 -> round(100 * exp(-38.5/85)) = 64 -> Grade C
  assert.equal(mixed.score, 64);
  assert.equal(mixed.grade, 'C');

  const counts = countBySeverity(sampleFindings);
  assert.equal(counts.Critical, 1);
  assert.equal(counts.High, 1);
  assert.equal(counts.Medium, 1);
  assert.equal(counts.Info, 1);
  assert.equal(counts.total, 4);
});

test('filterAndSortFindings filters by severity/search and sorts deterministically', () => {
  const byHigh = filterAndSortFindings(sampleFindings, {
    search: '',
    severity: 'High',
    sortField: 'severity',
    sortDirection: 'desc',
  });
  assert.equal(byHigh.length, 1);
  assert.equal(byHigh[0].id, 'f2');

  const searchRes = filterAndSortFindings(sampleFindings, {
    search: 'mysql',
    severity: 'All',
    sortField: 'severity',
    sortDirection: 'desc',
  });
  assert.equal(searchRes.length, 1);
  assert.equal(searchRes[0].id, 'f1');

  const sortedAsc = filterAndSortFindings(sampleFindings, {
    search: '',
    severity: 'All',
    sortField: 'severity',
    sortDirection: 'asc',
  });
  assert.equal(sortedAsc[0].severity, 'Info');
  assert.equal(sortedAsc[sortedAsc.length - 1].severity, 'Critical');
});

test('compareScans detects new, resolved, and persisting findings plus score delta', () => {
  const baseScan: ScanRecord = {
    id: 'scan-1',
    url: 'https://demo.example.com',
    client: 'Demo Corp',
    tester: 'Alex',
    mode: 'safe',
    tools: ['zap', 'nmap', 'sqlmap'],
    status: 'Completed',
    startedAt: '2026-11-01T10:00:00.000Z',
    durationSeconds: 30,
    isDemo: true,
    findings: [sampleFindings[0], sampleFindings[2]],
    toolStates: {
      zap: { tool: 'zap', enabled: true, status: 'Completed', progress: 100, logs: [] },
      nmap: { tool: 'nmap', enabled: true, status: 'Completed', progress: 100, logs: [] },
      sqlmap: { tool: 'sqlmap', enabled: true, status: 'Completed', progress: 100, logs: [] },
    },
  };

  const latestScan: ScanRecord = {
    ...baseScan,
    id: 'scan-2',
    startedAt: '2026-12-01T10:00:00.000Z',
    findings: [sampleFindings[2], sampleFindings[3]],
  };

  const diff = compareScans(latestScan, baseScan);
  assert.equal(diff.resolvedFindings.length, 1);
  assert.equal(diff.resolvedFindings[0].id, 'f1');
  assert.equal(diff.newFindings.length, 1);
  assert.equal(diff.newFindings[0].id, 'f4');
  assert.equal(diff.persistingFindings.length, 1);
  assert.equal(diff.scoreDelta > 0, true);
});

test('validateImportedScans accepts valid exports and rejects invalid payloads', () => {
  const invalid = validateImportedScans({ foo: 'bar' });
  assert.equal(invalid.valid, false);

  const valid = validateImportedScans({
    scans: [
      {
        id: 'imp-1',
        url: 'https://shop.example.org',
        client: 'Shop Co',
        tester: 'Jordan',
        findings: sampleFindings,
      },
    ],
  });
  assert.equal(valid.valid, true);
  assert.equal(valid.scans?.length, 1);
  assert.equal(formatDuration(125), '02:05');
});
