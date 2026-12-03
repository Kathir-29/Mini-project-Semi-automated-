import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildFindingAiPrompt,
  calculateSummaryFromFindings,
  compareTwoScans,
  evaluatePassword,
  isHostAllowed,
  redactSensitiveEvidence,
  validateEmail,
  validateTargetUrl,
} from './security';
import type { Finding, ScanDetail } from '../types';

const baseFindings: Finding[] = [
  {
    id: '1',
    tool: 'sqlmap',
    title: 'SQL Injection on parameter id',
    severity: 'Critical',
    location: 'https://app.example.com/item?id=1',
    description: 'SQLi',
    evidence: 'MySQL boolean-based blind',
    remediation: 'Use prepared statements',
    owasp: 'A03:2021 – Injection',
    status: 'confirmed',
  },
  {
    id: '2',
    tool: 'zap',
    title: 'Reflected XSS',
    severity: 'High',
    location: 'https://app.example.com/search?q=1',
    description: 'XSS',
    evidence: 'Reflected payload',
    remediation: 'Encode output',
    owasp: 'A03:2021 – Injection',
    status: 'unreviewed',
  },
  {
    id: '3',
    tool: 'zap',
    title: 'Missing CSP Header',
    severity: 'Medium',
    location: 'https://app.example.com/',
    description: 'CSP missing',
    evidence: 'Header absent',
    remediation: 'Add CSP',
    owasp: 'A05:2021 – Security Misconfiguration',
    status: 'unreviewed',
  },
  {
    id: '4',
    tool: 'nmap',
    title: 'Server Version Banner',
    severity: 'Low',
    location: '80/tcp',
    description: 'Banner visible',
    evidence: 'nginx/1.24',
    remediation: 'Hide tokens',
    status: 'unreviewed',
  },
  {
    id: '5',
    tool: 'nmap',
    title: 'HTTPS Listener Open',
    severity: 'Info',
    location: '443/tcp',
    description: 'Expected HTTPS',
    evidence: '443/tcp open',
    remediation: 'Keep TLS current',
    status: 'unreviewed',
  },
];

test('calculateSummaryFromFindings matches exact Section 6 formula and excludes false positives', () => {
  // 100 - (15*1 + 10*1 + 2*1 + 1*1) = 100 - 28 = 72 -> Grade C (Info = 0)
  const summary = calculateSummaryFromFindings(baseFindings);
  assert.equal(summary.score, 72);
  assert.equal(summary.grade, 'C');
  assert.equal(summary.total, 5);
  assert.equal(summary.per_tool.zap.total, 2);
  assert.equal(summary.per_tool.nmap.total, 2);
  assert.equal(summary.per_tool.sqlmap.total, 1);

  // Marking the Critical finding as false_positive excludes it: 100 - (10 + 2 + 1) = 87 -> Grade B
  const withFp = baseFindings.map((f) =>
    f.id === '1' ? { ...f, status: 'false_positive' as const } : f
  );
  const summaryFp = calculateSummaryFromFindings(withFp);
  assert.equal(summaryFp.Critical, 0);
  assert.equal(summaryFp.score, 87);
  assert.equal(summaryFp.grade, 'B');
  assert.equal(summaryFp.total, 4);

  // Clean scan = 100 -> Grade A
  const clean = calculateSummaryFromFindings([]);
  assert.equal(clean.score, 100);
  assert.equal(clean.grade, 'A');
});

test('evaluatePassword and validateEmail enforce auth validation rules', () => {
  assert.equal(validateEmail('analyst@company.org'), true);
  assert.equal(validateEmail('invalid-email'), false);

  assert.equal(evaluatePassword('short1').valid, false);
  assert.equal(evaluatePassword('onlyletters').valid, false);
  assert.equal(evaluatePassword('12345678').valid, false);
  assert.equal(evaluatePassword('alpha123').valid, true);
  assert.equal(evaluatePassword('alpha123').strength, 'medium');
  assert.equal(evaluatePassword('Str0ng!Pass2026').strength, 'strong');
});

test('validateTargetUrl and isHostAllowed verify target schemes and allowlists', () => {
  const valid = validateTargetUrl('https://staging.client.org/');
  assert.equal(valid.valid, true);
  assert.equal(valid.hostname, 'staging.client.org');
  assert.equal(validateTargetUrl('ftp://files.client.org').valid, false);
  assert.equal(validateTargetUrl('javascript:alert(1)').valid, false);

  assert.equal(isHostAllowed('staging.client.org', ['*.client.org']), true);
  assert.equal(isHostAllowed('other.org', ['*.client.org', 'localhost']), false);
  assert.equal(isHostAllowed('localhost', ['localhost', '127.0.0.1']), true);
});

test('compareTwoScans matches findings by tool + title + location', () => {
  const makeScan = (id: string, findings: Finding[]): ScanDetail => ({
    id,
    created: '2026-12-01T00:00:00Z',
    request: {
      url: 'https://app.example.com',
      client: 'Example',
      tester: 'Tester',
      tools: ['nmap', 'zap', 'sqlmap'],
      mode: 'safe',
    },
    status: 'completed',
    summary: calculateSummaryFromFindings(findings),
    meta: {},
    findings,
  });

  const older = makeScan('old', [baseFindings[0], baseFindings[2]]);
  const newer = makeScan('new', [baseFindings[2], baseFindings[3]]);

  const diff = compareTwoScans(newer, older);
  assert.equal(diff.fixedFindings.length, 1);
  assert.equal(diff.fixedFindings[0].id, '1');
  assert.equal(diff.newFindings.length, 1);
  assert.equal(diff.newFindings[0].id, '4');
  assert.equal(diff.stillOpenFindings.length, 1);
  assert.equal(diff.scoreDelta > 0, true);
});

test('redactSensitiveEvidence and buildFindingAiPrompt strip credentials and clamp length', () => {
  const raw = 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def\nCookie: sid=secret123\npassword=hunter2';
  const clean = redactSensitiveEvidence(raw, 1500);
  assert.equal(clean.includes('eyJhbGciOiJIUzI1NiJ9'), false);
  assert.equal(clean.includes('secret123'), false);
  assert.equal(clean.includes('hunter2'), false);

  const longFinding: Finding = {
    ...baseFindings[0],
    evidence: 'A'.repeat(2500),
  };
  const prompt = buildFindingAiPrompt(longFinding);
  assert.equal(prompt.endsWith('How do I fix this?'), true);
  assert.equal(prompt.length < 1800, true);
});
