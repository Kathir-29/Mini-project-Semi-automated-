import type { Finding, HealthResponse, ScanDetail, ScanListItem } from '../types';
import { calculateSummaryFromFindings } from '../utils/security';

export const DEMO_HEALTH: HealthResponse = {
  ok: true,
  tools: {
    nmap: { ok: true, version: 'Nmap 7.94 (Sample Dataset)' },
    zap: { ok: true, version: 'OWASP ZAP 2.15.0 (Sample Dataset)' },
    sqlmap: { ok: true, version: 'sqlmap 1.8.4 (Sample Dataset)' },
  },
  allowed_hosts: ['demo-target.secassess.invalid', 'localhost'],
  ai_backend: false,
};

const DEMO_FINDINGS_LATEST: Finding[] = [
  {
    id: 'demo-sql-01',
    tool: 'sqlmap',
    title: 'Boolean-based & Time-based Blind SQL Injection on parameter "id"',
    severity: 'Critical',
    location: 'https://demo-target.secassess.invalid/api/orders?id=1042',
    description:
      'The GET query parameter "id" is interpolated directly into an SQL SELECT query without parameterized binding, allowing boolean and time-based SQL injection.',
    evidence:
      'Parameter: id (GET) | Type: boolean-based blind (AND boolean-based blind - WHERE or HAVING clause) | Type: time-based blind (MySQL >= 5.0.12) | Back-end DBMS: MySQL >= 8.0',
    remediation:
      'Use parameterized prepared statements or ORM bound parameters for all database queries, enforce strict integer validation on "id", and restrict database account privileges.',
    owasp: 'A03:2021 – Injection',
    references: [
      'https://owasp.org/Top10/A03_2021-Injection/',
      'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
    ],
    instances: ['https://demo-target.secassess.invalid/api/orders?id=1042'],
    status: 'confirmed',
    parameter: 'id',
    place: 'GET',
    techniques: ['Boolean-based blind', 'Time-based blind'],
    dbms: 'MySQL >= 8.0',
    confirmed: true,
  },
  {
    id: 'demo-nmap-01',
    tool: 'nmap',
    title: 'Exposed MySQL Database Service on Port 3306',
    severity: 'Critical',
    location: '198.51.100.42:3306/tcp',
    description:
      'MySQL 8.0.36 is directly accessible on TCP port 3306 from external networks instead of being bound to loopback or a private subnet.',
    evidence: '3306/tcp open  mysql   MySQL 8.0.36-0ubuntu0.22.04.1 (protocol 10)',
    remediation:
      'Configure bind-address = 127.0.0.1 (or private VPC interface) in my.cnf and block public inbound access to port 3306 in host and cloud firewalls.',
    owasp: 'A05:2021 – Security Misconfiguration',
    references: ['https://dev.mysql.com/doc/refman/8.0/en/security-guidelines.html'],
    instances: ['198.51.100.42:3306/tcp'],
    status: 'unreviewed',
    port: 3306,
    protocol: 'tcp',
    state: 'open',
    service: 'mysql',
    product: 'MySQL',
    version: '8.0.36-0ubuntu0.22.04.1',
    reason: 'syn-ack',
  },
  {
    id: 'demo-zap-01',
    tool: 'zap',
    title: 'Cross-Site Scripting (Reflected)',
    severity: 'High',
    location: 'https://demo-target.secassess.invalid/search?q=audit',
    description:
      'User-supplied input in the "q" query parameter is reflected into the HTML response without contextual output encoding.',
    evidence: 'HTTP/1.1 200 OK — unencoded reflection inside <h2 class="results">Showing results for audit</h2>',
    remediation:
      'Apply context-aware HTML output encoding on all user-controlled values before rendering and enforce a restrictive Content-Security-Policy header.',
    owasp: 'A03:2021 – Injection',
    references: [
      'https://owasp.org/www-community/attacks/xss/',
      'https://cwe.mitre.org/data/definitions/79.html',
    ],
    instances: [
      'https://demo-target.secassess.invalid/search?q=audit',
      'https://demo-target.secassess.invalid/catalog?filter=audit',
    ],
    status: 'unreviewed',
    cwe: 'CWE-79',
    plugin_id: '40012',
    confidence: 'Medium',
    count: 2,
  },
  {
    id: 'demo-nmap-02',
    tool: 'nmap',
    title: 'Cleartext FTP Service Enabled on Port 21',
    severity: 'High',
    location: '198.51.100.42:21/tcp',
    description:
      'Legacy FTP daemon (vsftpd 3.0.3) is accepting unencrypted connections on port 21/tcp.',
    evidence: '21/tcp   open  ftp     vsftpd 3.0.3',
    remediation:
      'Disable cleartext FTP, migrate automated file transfers to SFTP over SSH, and close TCP port 21 at the perimeter firewall.',
    owasp: 'A02:2021 – Cryptographic Failures',
    references: ['https://cwe.mitre.org/data/definitions/319.html'],
    instances: ['198.51.100.42:21/tcp'],
    status: 'unreviewed',
    port: 21,
    protocol: 'tcp',
    state: 'open',
    service: 'ftp',
    product: 'vsftpd',
    version: '3.0.3',
    reason: 'syn-ack',
  },
  {
    id: 'demo-zap-02',
    tool: 'zap',
    title: 'Content Security Policy (CSP) Header Not Set',
    severity: 'Medium',
    location: 'https://demo-target.secassess.invalid/',
    description:
      'Responses do not include a Content-Security-Policy header to restrict script, style, and frame sources.',
    evidence: 'HTTP/1.1 200 OK — Content-Security-Policy header missing across 4 inspected routes.',
    remediation:
      'Configure a strict Content-Security-Policy response header (e.g. default-src \'self\'; frame-ancestors \'none\'; object-src \'none\').',
    owasp: 'A05:2021 – Security Misconfiguration',
    references: ['https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP'],
    instances: [
      'https://demo-target.secassess.invalid/',
      'https://demo-target.secassess.invalid/login',
      'https://demo-target.secassess.invalid/search',
      'https://demo-target.secassess.invalid/dashboard',
    ],
    status: 'unreviewed',
    cwe: 'CWE-693',
    plugin_id: '10038',
    confidence: 'High',
    count: 4,
  },
  {
    id: 'demo-zap-03',
    tool: 'zap',
    title: 'Cookie Without HttpOnly and SameSite Attributes',
    severity: 'Medium',
    location: 'https://demo-target.secassess.invalid/auth/login',
    description:
      'Session cookie "session_id" is issued without HttpOnly or SameSite flags.',
    evidence: 'Set-Cookie header observed without HttpOnly and SameSite directives on /auth/login.',
    remediation:
      'Mark all authentication cookies with HttpOnly, Secure, and SameSite=Lax (or Strict).',
    owasp: 'A07:2021 – Identification and Authentication Failures',
    references: ['https://cwe.mitre.org/data/definitions/1004.html'],
    instances: ['https://demo-target.secassess.invalid/auth/login'],
    status: 'unreviewed',
    cwe: 'CWE-1004',
    plugin_id: '10010',
    confidence: 'Medium',
    count: 1,
  },
  {
    id: 'demo-nmap-03',
    tool: 'nmap',
    title: 'OpenSSH Service Publicly Reachable on Port 22',
    severity: 'Medium',
    location: '198.51.100.42:22/tcp',
    description:
      'OpenSSH 8.9p1 Ubuntu is publicly exposed without VPN or IP allowlist restrictions.',
    evidence: '22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)',
    remediation:
      'Restrict SSH access to trusted administrative IP ranges or a VPN bastion and enforce key-only authentication.',
    owasp: 'A01:2021 – Broken Access Control',
    instances: ['198.51.100.42:22/tcp'],
    status: 'unreviewed',
    port: 22,
    protocol: 'tcp',
    state: 'open',
    service: 'ssh',
    product: 'OpenSSH',
    version: '8.9p1 Ubuntu 3ubuntu0.6',
    reason: 'syn-ack',
  },
  {
    id: 'demo-zap-04',
    tool: 'zap',
    title: 'Server Leaks Version Information via "Server" HTTP Response Header',
    severity: 'Low',
    location: 'https://demo-target.secassess.invalid/api/health',
    description:
      'The web server includes its exact software version in HTTP response headers.',
    evidence: 'Server: nginx/1.24.0 (Ubuntu)',
    remediation: 'Set server_tokens off; in nginx.conf and reload Nginx.',
    owasp: 'A05:2021 – Security Misconfiguration',
    references: ['https://cwe.mitre.org/data/definitions/200.html'],
    instances: [
      'https://demo-target.secassess.invalid/api/health',
      'https://demo-target.secassess.invalid/',
    ],
    status: 'unreviewed',
    cwe: 'CWE-200',
    plugin_id: '10036',
    confidence: 'High',
    count: 2,
  },
  {
    id: 'demo-nmap-04',
    tool: 'nmap',
    title: 'HTTP Port 80 Open (Redirects to HTTPS)',
    severity: 'Low',
    location: '198.51.100.42:80/tcp',
    description: 'Port 80/tcp is open serving nginx 1.24.0 redirecting to HTTPS.',
    evidence: '80/tcp   open  http    nginx 1.24.0 (Ubuntu)',
    remediation: 'Verify all routes issue a 301 redirect to HTTPS and enable HSTS.',
    owasp: 'A02:2021 – Cryptographic Failures',
    instances: ['198.51.100.42:80/tcp'],
    status: 'unreviewed',
    port: 80,
    protocol: 'tcp',
    state: 'open',
    service: 'http',
    product: 'nginx',
    version: '1.24.0',
    reason: 'syn-ack',
  },
  {
    id: 'demo-nmap-05',
    tool: 'nmap',
    title: 'HTTPS Service Active on Port 443',
    severity: 'Info',
    location: '198.51.100.42:443/tcp',
    description: 'Standard encrypted HTTPS listener running nginx 1.24.0 with TLS 1.3.',
    evidence: '443/tcp  open  ssl/http nginx 1.24.0 (Ubuntu)',
    remediation: 'Maintain regular TLS certificate renewal and Nginx security patching.',
    owasp: 'A05:2021 – Security Misconfiguration',
    instances: ['198.51.100.42:443/tcp'],
    status: 'unreviewed',
    port: 443,
    protocol: 'tcp',
    state: 'open',
    service: 'https',
    product: 'nginx',
    version: '1.24.0 (TLS 1.3)',
    reason: 'syn-ack',
  },
];

const DEMO_FINDINGS_OLDER: Finding[] = [
  ...DEMO_FINDINGS_LATEST,
  {
    id: 'demo-zap-old-tls',
    tool: 'zap',
    title: 'Deprecated TLS 1.1 Protocol Enabled',
    severity: 'High',
    location: 'https://demo-target.secassess.invalid/legacy',
    description: 'The legacy gateway accepted deprecated TLS 1.1 connections.',
    evidence: 'TLSv1.1 handshake negotiated with TLS_RSA_WITH_AES_128_CBC_SHA.',
    remediation: 'Disable TLS 1.0 and TLS 1.1 in the reverse proxy ssl_protocols directive.',
    owasp: 'A02:2021 – Cryptographic Failures',
    instances: ['https://demo-target.secassess.invalid/legacy'],
    status: 'unreviewed',
    cwe: 'CWE-327',
    plugin_id: '10096',
    confidence: 'High',
    count: 1,
  },
];

export const DEMO_SCAN_LATEST: ScanDetail = {
  id: 'demo-scan-2026-12-01',
  created: '2026-12-01T14:30:00Z',
  request: {
    url: 'https://demo-target.secassess.invalid',
    client: 'Northstar Sample Corp (DEMO)',
    tester: 'Elena Vance (Demo)',
    tools: ['nmap', 'zap', 'sqlmap'],
    mode: 'safe',
    authorised: true,
  },
  status: 'completed',
  summary: calculateSummaryFromFindings(DEMO_FINDINGS_LATEST),
  meta: {
    duration_seconds: 94,
    completed_at: '2026-12-01T14:31:34Z',
    nmap: {
      nmap_version: 'Nmap 7.94',
      command: 'nmap -sV --top-ports 100 -T4 -Pn demo-target.secassess.invalid',
      host_state: 'up',
      ip: '198.51.100.42',
    },
    zap: {
      zap_version: 'OWASP ZAP 2.15.0',
      api_calls: [
        'GET /JSON/spider/action/scan/?url=https://demo-target.secassess.invalid',
        'GET /JSON/pscan/view/recordsToScan/',
        'GET /JSON/alert/view/alerts/?baseurl=https://demo-target.secassess.invalid',
      ],
      urls_discovered: 31,
      raw_alerts: 4,
    },
    sqlmap: {
      sqlmap_version: 'sqlmap 1.8.4',
      command_template:
        'sqlmap -u "<URL>" --batch --level=1 --risk=1 --smart --answers="follow=N"',
      tested_urls: [
        'https://demo-target.secassess.invalid/api/orders?id=1042',
        'https://demo-target.secassess.invalid/api/products?sort=price',
        'https://demo-target.secassess.invalid/search?q=audit',
      ],
      notes: [
        'Parameter "sort" on /api/products?sort=price returned a database warning heuristic (Not confirmed – manual review needed).',
      ],
    },
  },
  findings: DEMO_FINDINGS_LATEST,
};

export const DEMO_SCAN_OLDER: ScanDetail = {
  ...DEMO_SCAN_LATEST,
  id: 'demo-scan-2026-11-15',
  created: '2026-11-15T09:15:00Z',
  summary: calculateSummaryFromFindings(DEMO_FINDINGS_OLDER),
  meta: {
    ...DEMO_SCAN_LATEST.meta,
    duration_seconds: 108,
    completed_at: '2026-11-15T09:16:48Z',
  },
  findings: DEMO_FINDINGS_OLDER,
};

export const DEMO_SCAN_LIST: ScanListItem[] = [
  {
    id: DEMO_SCAN_LATEST.id,
    created: DEMO_SCAN_LATEST.created,
    request: DEMO_SCAN_LATEST.request,
    status: DEMO_SCAN_LATEST.status,
    summary: DEMO_SCAN_LATEST.summary,
    meta: DEMO_SCAN_LATEST.meta,
  },
  {
    id: DEMO_SCAN_OLDER.id,
    created: DEMO_SCAN_OLDER.created,
    request: DEMO_SCAN_OLDER.request,
    status: DEMO_SCAN_OLDER.status,
    summary: DEMO_SCAN_OLDER.summary,
    meta: DEMO_SCAN_OLDER.meta,
  },
];

export function getDemoScanById(id: string): ScanDetail | null {
  if (id === DEMO_SCAN_LATEST.id) {
    return structuredClone(DEMO_SCAN_LATEST);
  }
  if (id === DEMO_SCAN_OLDER.id) {
    return structuredClone(DEMO_SCAN_OLDER);
  }
  return null;
}
