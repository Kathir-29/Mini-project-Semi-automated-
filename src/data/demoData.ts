import type { Finding, ScanMode, ScanRecord, ToolId, ToolRunState } from '../types/scan';

export interface DemoStepEvent {
  delayMs: number;
  tool: ToolId;
  status: 'Running' | 'Completed';
  progress: number;
  log: string;
  finding?: Finding;
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return 'target.example.com';
  }
}

export function buildDemoFindingsForTarget(targetUrl: string, mode: ScanMode): Finding[] {
  const cleanUrl = targetUrl.replace(/\/$/, '');
  const host = hostOf(cleanUrl);
  const uid = Math.random().toString(36).slice(2, 7);

  const zapFindings: Finding[] = [
    {
      id: `zap-${uid}-1`,
      tool: 'zap',
      title: 'Reflected Cross-Site Scripting (XSS) in Search Query',
      severity: 'High',
      location: `${cleanUrl}/search?q=security-audit`,
      description:
        'User-controlled input supplied through the "q" query parameter is echoed directly into the HTML search results heading without contextual output encoding.',
      businessRisk:
        'An attacker could craft a malicious link that runs unauthorized scripts in a customer or staff browser session, risking session hijacking or account takeover.',
      evidence:
        'GET /search?q=secassess_probe HTTP/1.1 -> HTTP/1.1 200 OK | Response body contains unencoded reflection inside <h2>Results for secassess_probe</h2> without CSP script restrictions.',
      remediation:
        'Encode all dynamic values using context-aware HTML escaping (or framework auto-escaping), validate query inputs against an allowlist, and deploy a strict Content-Security-Policy header.',
      owasp: 'A03:2021 – Injection',
      affectedUrls: [`${cleanUrl}/search?q=`, `${cleanUrl}/catalog/filter?term=`],
    },
    {
      id: `zap-${uid}-2`,
      tool: 'zap',
      title: 'Session Cookie Missing HttpOnly and SameSite Attributes',
      severity: 'Medium',
      location: `${cleanUrl}/auth/login`,
      description:
        'The primary authentication cookie "sid_session" is issued without the HttpOnly and SameSite flags, exposing it to client-side scripts and cross-site request forgery.',
      businessRisk:
        'If a script injection occurs anywhere on the domain, authentication cookies can be read directly, amplifying minor front-end bugs into full session compromise.',
      evidence:
        'Set-Cookie: sid_session=9f4a...c201; Path=/; Secure (missing HttpOnly; missing SameSite=Lax or Strict)',
      remediation:
        'Set HttpOnly, Secure, and SameSite=Lax (or Strict) attributes on all session cookies at the web framework or reverse-proxy layer.',
      owasp: 'A07:2021 – Identification and Authentication Failures',
      affectedUrls: [`${cleanUrl}/auth/login`, `${cleanUrl}/account/refresh`],
    },
    {
      id: `zap-${uid}-3`,
      tool: 'zap',
      title: 'Missing Content-Security-Policy and Clickjacking Protection Headers',
      severity: 'Medium',
      location: `${cleanUrl}/`,
      description:
        'The application responses omit Content-Security-Policy (CSP) and X-Frame-Options / frame-ancestors directives.',
      businessRisk:
        'Without browser framing and script source controls, pages can be embedded inside deceptive third-party frames (clickjacking) and browsers cannot block unauthorized inline scripts.',
      evidence:
        'HTTP/2 200 OK | Headers checked: Content-Security-Policy [absent], X-Frame-Options [absent], Strict-Transport-Security [present: max-age=31536000]',
      remediation:
        'Add a restrictive Content-Security-Policy with default-src \'self\' and frame-ancestors \'none\', alongside X-Frame-Options: DENY and X-Content-Type-Options: nosniff.',
      owasp: 'A05:2021 – Security Misconfiguration',
      affectedUrls: [`${cleanUrl}/`, `${cleanUrl}/checkout`, `${cleanUrl}/portal`],
    },
    {
      id: `zap-${uid}-4`,
      tool: 'zap',
      title: 'Verbose Server Technology Banner Disclosed',
      severity: 'Low',
      location: `${cleanUrl}/api/status`,
      description:
        'HTTP response headers disclose exact web server and runtime versions (nginx/1.22.1 and X-Powered-By: Express).',
      businessRisk:
        'Version fingerprinting shortens reconnaissance time by telling external observers which exact software patches may be missing.',
      evidence: 'Server: nginx/1.22.1 | X-Powered-By: Express',
      remediation:
        'Disable server tokens in Nginx (server_tokens off;) and remove X-Powered-By via app.disable("x-powered-by") in Express.',
      owasp: 'A05:2021 – Security Misconfiguration',
      affectedUrls: [`${cleanUrl}/api/status`, `${cleanUrl}/api/v1/health`],
    },
    {
      id: `zap-${uid}-5`,
      tool: 'zap',
      title: 'Strict-Transport-Security Header Verified on Apex Host',
      severity: 'Info',
      location: `${cleanUrl}/`,
      description:
        'HSTS is configured on the primary domain, though the includeSubDomains directive is not yet enabled.',
      businessRisk:
        'Subdomains remain eligible for plaintext HTTP downgrade unless includeSubDomains is added after verifying TLS coverage.',
      evidence: 'Strict-Transport-Security: max-age=31536000',
      remediation:
        'Once all subdomains serve valid HTTPS certificates, expand the header to includeSubDomains and consider HSTS preload.',
      owasp: 'A02:2021 – Cryptographic Failures',
      affectedUrls: [`${cleanUrl}/`],
    },
  ];

  if (mode === 'full') {
    zapFindings.push({
      id: `zap-${uid}-6`,
      tool: 'zap',
      title: 'Overly Permissive CORS Policy Reflecting Arbitrary Origins',
      severity: 'High',
      location: `${cleanUrl}/api/v1/profile`,
      description:
        'Active header probing observed the API reflecting untrusted Origin headers into Access-Control-Allow-Origin while Access-Control-Allow-Credentials is set to true.',
      businessRisk:
        'A third-party website visited by a signed-in user could read sensitive profile data across origins.',
      evidence:
        'Origin: https://untrusted-audit.invalid -> Access-Control-Allow-Origin: https://untrusted-audit.invalid | Access-Control-Allow-Credentials: true',
      remediation:
        'Validate the Origin header against an explicit, exact-match allowlist of trusted frontend domains and never reflect arbitrary origins when credentials are allowed.',
      owasp: 'A01:2021 – Broken Access Control',
      affectedUrls: [`${cleanUrl}/api/v1/profile`, `${cleanUrl}/api/v1/invoices`],
    });
  }

  const nmapFindings: Finding[] = [
    {
      id: `nmap-${uid}-1`,
      tool: 'nmap',
      title: 'Exposed MySQL Database Service on Port 3306',
      severity: 'Critical',
      location: `${host}:3306/tcp`,
      description:
        'Port 3306/tcp (MySQL) is directly reachable from the public network interface rather than restricted to internal application subnets.',
      businessRisk:
        'Direct Internet exposure of a relational database dramatically increases the risk of credential stuffing, brute-force attacks, or exploitation of database protocol flaws.',
      evidence: '3306/tcp open  mysql   MySQL 8.0.32-0ubuntu0.22.04.2 (protocol 10)',
      remediation:
        'Bind MySQL to 127.0.0.1 or a private VPC interface, block TCP/3306 at the perimeter firewall/security group, and require TLS for internal database links.',
      owasp: 'A05:2021 – Security Misconfiguration',
      nmapDetail: {
        port: 3306,
        protocol: 'tcp',
        state: 'open',
        service: 'mysql',
        version: 'MySQL 8.0.32-0ubuntu0.22.04.2',
        risky: true,
        riskReason: 'Database service directly exposed on public interface',
      },
    },
    {
      id: `nmap-${uid}-2`,
      tool: 'nmap',
      title: 'Cleartext FTP Service Enabled on Port 21',
      severity: 'High',
      location: `${host}:21/tcp`,
      description:
        'Legacy FTP service (vsftpd 3.0.3) is accepting cleartext control connections on port 21/tcp.',
      businessRisk:
        'Plaintext FTP transmits credentials and transferred files without encryption, risking credential interception and unauthorized file modification.',
      evidence: '21/tcp   open  ftp     vsftpd 3.0.3 (Cleartext authentication enabled)',
      remediation:
        'Decommission legacy FTP and migrate file transfers to SFTP (over SSH) or FTPS with mandatory TLS, then close port 21 on the firewall.',
      owasp: 'A02:2021 – Cryptographic Failures',
      nmapDetail: {
        port: 21,
        protocol: 'tcp',
        state: 'open',
        service: 'ftp',
        version: 'vsftpd 3.0.3',
        risky: true,
        riskReason: 'Unencrypted file transfer protocol',
      },
    },
    {
      id: `nmap-${uid}-3`,
      tool: 'nmap',
      title: 'OpenSSH Administrative Port 22 Exposed to Public Internet',
      severity: 'Medium',
      location: `${host}:22/tcp`,
      description:
        'SSH service (OpenSSH 8.9p1 Ubuntu) is publicly reachable without IP allowlisting or VPN gating.',
      businessRisk:
        'Public SSH ports face continuous automated credential attacks; a single weak password or leaked key can grant shell access to the host.',
      evidence: '22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.4 (protocol 2.0)',
      remediation:
        'Restrict port 22 to corporate VPN or bastion IP ranges, disable password authentication (PasswordAuthentication no), and enforce hardware-backed SSH keys.',
      owasp: 'A01:2021 – Broken Access Control',
      nmapDetail: {
        port: 22,
        protocol: 'tcp',
        state: 'open',
        service: 'ssh',
        version: 'OpenSSH 8.9p1 Ubuntu 3ubuntu0.4',
        risky: false,
      },
    },
    {
      id: `nmap-${uid}-4`,
      tool: 'nmap',
      title: 'HTTP Port 80 Open (Redirects to HTTPS)',
      severity: 'Low',
      location: `${host}:80/tcp`,
      description:
        'Port 80/tcp is open running nginx 1.22.1 and issues a 301 redirect to port 443.',
      businessRisk:
        'Minimal direct risk when strictly redirecting to HTTPS, provided no sensitive endpoints respond directly over HTTP.',
      evidence: '80/tcp   open  http    nginx 1.22.1 (301 Moved Permanently -> https://)',
      remediation:
        'Verify all paths return an immediate 301 redirect to HTTPS without setting cookies or processing request bodies on port 80.',
      owasp: 'A02:2021 – Cryptographic Failures',
      nmapDetail: {
        port: 80,
        protocol: 'tcp',
        state: 'open',
        service: 'http',
        version: 'nginx 1.22.1',
        risky: false,
      },
    },
    {
      id: `nmap-${uid}-5`,
      tool: 'nmap',
      title: 'HTTPS Port 443 Serving TLS 1.2 and TLS 1.3',
      severity: 'Info',
      location: `${host}:443/tcp`,
      description:
        'Primary encrypted web gateway listening on 443/tcp with modern TLS 1.2/1.3 cipher suites.',
      businessRisk:
        'Expected production web surface; keep OpenSSL and nginx patched on a regular cadence.',
      evidence: '443/tcp  open  ssl/https nginx 1.22.1 (TLSv1.3 AEAD-AES256-GCM-SHA384)',
      remediation:
        'Continue monitoring certificate expiration and disable any deprecated TLS 1.0/1.1 protocols across load balancers.',
      owasp: 'A02:2021 – Cryptographic Failures',
      nmapDetail: {
        port: 443,
        protocol: 'tcp',
        state: 'open',
        service: 'https',
        version: 'nginx 1.22.1 (TLSv1.3)',
        risky: false,
      },
    },
  ];

  const sqlmapFindings: Finding[] = [
    {
      id: `sqlmap-${uid}-1`,
      tool: 'sqlmap',
      title: 'SQL Injection Vulnerability in Query Parameter "id"',
      severity: 'Critical',
      location: `${cleanUrl}/api/v1/orders?id=1042`,
      description:
        'The "id" query parameter appears to be concatenated directly into a backend MySQL SELECT statement without parameterization, altering query truth conditions during safe differential testing.',
      businessRisk:
        'SQL injection is a severe data-breach risk that can expose customer records, financial transactions, or administrative credentials, and trigger regulatory reporting obligations.',
      evidence:
        'Parameter: id (GET) | Type: boolean-based blind & time-based blind | Back-end DBMS detected: MySQL >= 8.0 | Differential response delta confirmed across 3 verification checks.',
      remediation:
        'Replace all string-concatenated SQL queries with parameterized prepared statements or ORM bound parameters, validate that "id" is a positive integer, and apply least-privilege database accounts.',
      owasp: 'A03:2021 – Injection',
      sqlmapDetail: {
        parameter: 'id',
        injectionType: 'Boolean-based blind, Time-based blind',
        dbms: 'MySQL >= 8.0',
        testedUrl: `${cleanUrl}/api/v1/orders?id=1042`,
        confirmed: true,
      },
    },
    {
      id: `sqlmap-${uid}-2`,
      tool: 'sqlmap',
      title: 'Heuristic SQL Error Signature Observed on "sort" Parameter',
      severity: 'Medium',
      location: `${cleanUrl}/api/v1/products?sort=price`,
      description:
        'An unexpected database syntax warning was returned when non-alphanumeric characters were supplied to the "sort" parameter, though full injection was not confirmed.',
      businessRisk:
        'Dynamic ORDER BY clauses cannot use standard value bind variables; if left unvalidated they can expose schema details or lead to blind data extraction.',
      evidence:
        'Parameter: sort (GET) | Back-end DBMS hint: MySQL | Status: Heuristic warning only (not confirmed exploitable in safe mode).',
      remediation:
        'Map the "sort" query parameter strictly against a hardcoded server-side allowlist of permitted column names (e.g., "price", "created_at", "name") and suppress raw database error messages in HTTP responses.',
      owasp: 'A03:2021 – Injection',
      sqlmapDetail: {
        parameter: 'sort',
        injectionType: 'Dynamic ORDER BY (Heuristic)',
        dbms: 'MySQL >= 8.0',
        testedUrl: `${cleanUrl}/api/v1/products?sort=price`,
        confirmed: false,
      },
    },
  ];

  return [...zapFindings, ...nmapFindings, ...sqlmapFindings];
}

export function buildDemoSimulationTimeline(
  targetUrl: string,
  tools: ToolId[],
  mode: ScanMode
): DemoStepEvent[] {
  const allFindings = buildDemoFindingsForTarget(targetUrl, mode);
  const byTool: Record<ToolId, Finding[]> = {
    zap: allFindings.filter((f) => f.tool === 'zap'),
    nmap: allFindings.filter((f) => f.tool === 'nmap'),
    sqlmap: allFindings.filter((f) => f.tool === 'sqlmap'),
  };

  const host = hostOf(targetUrl);
  const events: DemoStepEvent[] = [];

  if (tools.includes('nmap')) {
    events.push(
      {
        delayMs: 450,
        tool: 'nmap',
        status: 'Running',
        progress: 12,
        log: `Starting Nmap 7.94 service discovery against ${host} (${mode === 'full' ? 'active TCP/service probe' : 'safe top-ports scan'})`,
      },
      {
        delayMs: 1250,
        tool: 'nmap',
        status: 'Running',
        progress: 34,
        log: `Host ${host} is up (0.018s latency). Discovered open ports: 21, 22, 80, 443, 3306`,
        finding: byTool.nmap[4],
      },
      {
        delayMs: 2150,
        tool: 'nmap',
        status: 'Running',
        progress: 58,
        log: `Fingerprinting HTTP/SSH banners: nginx 1.22.1, OpenSSH 8.9p1 Ubuntu`,
        finding: byTool.nmap[3],
      },
      {
        delayMs: 2950,
        tool: 'nmap',
        status: 'Running',
        progress: 76,
        log: `Alert: Legacy cleartext FTP banner detected on 21/tcp (vsftpd 3.0.3)`,
        finding: byTool.nmap[1],
      },
      {
        delayMs: 3800,
        tool: 'nmap',
        status: 'Running',
        progress: 90,
        log: `Critical exposure: MySQL 8.0.32 listening directly on public interface 3306/tcp`,
        finding: byTool.nmap[0],
      },
      {
        delayMs: 4500,
        tool: 'nmap',
        status: 'Completed',
        progress: 100,
        log: `Nmap completed: 5 open services cataloged, 2 high-risk exposures flagged.`,
        finding: byTool.nmap[2],
      }
    );
  }

  if (tools.includes('zap')) {
    events.push(
      {
        delayMs: 650,
        tool: 'zap',
        status: 'Running',
        progress: 14,
        log: `OWASP ZAP 2.15 initialized. Crawling ${targetUrl} (${mode === 'full' ? 'Spider + Active Audit' : 'Passive Security Inspection'})`,
      },
      {
        delayMs: 1650,
        tool: 'zap',
        status: 'Running',
        progress: 32,
        log: `Spider discovered 28 endpoints across /auth, /search, /catalog, and /api/v1`,
        finding: byTool.zap[4],
      },
      {
        delayMs: 2550,
        tool: 'zap',
        status: 'Running',
        progress: 52,
        log: `Passive header audit: missing Content-Security-Policy and X-Frame-Options on root routes`,
        finding: byTool.zap[2],
      },
      {
        delayMs: 3450,
        tool: 'zap',
        status: 'Running',
        progress: 70,
        log: `Cookie analyzer flagged sid_session missing HttpOnly and SameSite attributes`,
        finding: byTool.zap[1],
      },
      {
        delayMs: 4350,
        tool: 'zap',
        status: 'Running',
        progress: 84,
        log: `Input reflection check flagged unencoded output on /search?q=`,
        finding: byTool.zap[0],
      },
      {
        delayMs: 5300,
        tool: 'zap',
        status: 'Completed',
        progress: 100,
        log: `OWASP ZAP completed: ${byTool.zap.length} alerts mapped to OWASP Top 10 categories.`,
        finding: byTool.zap[3],
      }
    );
    if (byTool.zap[5]) {
      events.push({
        delayMs: 4900,
        tool: 'zap',
        status: 'Running',
        progress: 93,
        log: `Active CORS probe detected arbitrary Origin reflection with credentials on /api/v1/profile`,
        finding: byTool.zap[5],
      });
    }
  }

  if (tools.includes('sqlmap')) {
    events.push(
      {
        delayMs: 950,
        tool: 'sqlmap',
        status: 'Running',
        progress: 15,
        log: `sqlmap 1.8 started. Identifying parameterized endpoints on ${host}`,
      },
      {
        delayMs: 2050,
        tool: 'sqlmap',
        status: 'Running',
        progress: 38,
        log: `Testing GET parameter "sort" on /api/v1/products — heuristic MySQL error signature observed`,
        finding: byTool.sqlmap[1],
      },
      {
        delayMs: 3400,
        tool: 'sqlmap',
        status: 'Running',
        progress: 68,
        log: `Testing GET parameter "id" on /api/v1/orders — differential response variance detected`,
      },
      {
        delayMs: 4850,
        tool: 'sqlmap',
        status: 'Running',
        progress: 88,
        log: `Confirmed injectable parameter "id" (MySQL >= 8.0, boolean-based & time-based blind). Halting safely without data extraction.`,
        finding: byTool.sqlmap[0],
      },
      {
        delayMs: 5750,
        tool: 'sqlmap',
        status: 'Completed',
        progress: 100,
        log: `sqlmap completed: 2 parameters evaluated, 1 confirmed critical SQL injection, 1 heuristic warning.`,
      }
    );
  }

  return events.sort((a, b) => a.delayMs - b.delayMs);
}

export function createInitialToolStates(tools: ToolId[]): Record<ToolId, ToolRunState> {
  const all: ToolId[] = ['zap', 'nmap', 'sqlmap'];
  const states = {} as Record<ToolId, ToolRunState>;
  for (const t of all) {
    const enabled = tools.includes(t);
    states[t] = {
      tool: t,
      enabled,
      status: enabled ? 'Queued' : 'Completed',
      progress: enabled ? 0 : 100,
      logs: enabled ? [`Queued ${t.toUpperCase()} worker...`] : ['Disabled for this scan profile.'],
    };
  }
  return states;
}

export function buildSeedHistory(): ScanRecord[] {
  const baselineUrl = 'https://portal.meridian-logistics.example';
  const findings = buildDemoFindingsForTarget(baselineUrl, 'safe');
  const olderFindings = findings.concat([
    {
      id: 'seed-old-tls',
      tool: 'zap',
      title: 'Deprecated TLS 1.1 Cipher Supported on Legacy Gateway',
      severity: 'High',
      location: `${baselineUrl}/legacy-api`,
      description: 'Legacy endpoint negotiated TLS 1.1 during handshake.',
      businessRisk: 'Older TLS versions are vulnerable to known downgrade attacks and fail PCI-DSS compliance.',
      evidence: 'SSL/TLS handshake accepted TLSv1.1 (TLS_RSA_WITH_AES_128_CBC_SHA)',
      remediation: 'Restrict SSL/TLS protocol configuration to TLSv1.2 and TLSv1.3 only.',
      owasp: 'A02:2021 – Cryptographic Failures',
      affectedUrls: [`${baselineUrl}/legacy-api`],
    },
  ]);

  const makeCompletedStates = (countZap: number, countNmap: number, countSql: number): Record<ToolId, ToolRunState> => ({
    zap: {
      tool: 'zap',
      enabled: true,
      status: 'Completed',
      progress: 100,
      logs: [
        'OWASP ZAP passive assessment initialized.',
        `Completed inspection with ${countZap} alerts mapped to OWASP Top 10.`,
      ],
    },
    nmap: {
      tool: 'nmap',
      enabled: true,
      status: 'Completed',
      progress: 100,
      logs: [
        'Nmap top-ports service and version scan finished.',
        `Cataloged ${countNmap} open TCP services.`,
      ],
    },
    sqlmap: {
      tool: 'sqlmap',
      enabled: true,
      status: 'Completed',
      progress: 100,
      logs: [
        'sqlmap non-destructive parameter verification finished.',
        `Evaluated parameterized endpoints (${countSql} findings).`,
      ],
    },
  });

  return [
    {
      id: 'scan-meridian-latest',
      url: baselineUrl,
      client: 'Meridian Logistics Group',
      tester: 'Elena Vance',
      mode: 'safe',
      tools: ['zap', 'nmap', 'sqlmap'],
      status: 'Completed',
      startedAt: '2026-11-28T14:20:00.000Z',
      completedAt: '2026-11-28T14:21:14.000Z',
      durationSeconds: 74,
      isDemo: true,
      findings,
      toolStates: makeCompletedStates(
        findings.filter((f) => f.tool === 'zap').length,
        findings.filter((f) => f.tool === 'nmap').length,
        findings.filter((f) => f.tool === 'sqlmap').length
      ),
      executiveSummary: `### Overall Posture
Meridian Logistics Group's web portal currently carries **elevated security risk** due to two critical exposures—an injectable order lookup parameter and a publicly reachable MySQL database port—alongside several moderate web configuration gaps.

### Key Business Risks
- **Customer Data Exposure**: Unparameterized database queries on the order endpoint and direct Internet access to port 3306 create the highest likelihood of unauthorized data access.
- **Account & Session Security**: Missing cookie protections and an unencoded search reflection could allow unauthorized script execution in customer browsers.

### Recommended Remediation Priorities
1. **Immediate (24–48 hours)**: Restrict MySQL (port 3306) to private internal networks and parameterize the \`id\` query on \`/api/v1/orders\`.
2. **Short Term (1–2 weeks)**: Decommission cleartext FTP (port 21) in favor of SFTP and apply output encoding on \`/search\`.
3. **Hardening (30 days)**: Enforce \`HttpOnly\`/\`SameSite\` session cookie flags and roll out a strict Content-Security-Policy header.`,
    },
    {
      id: 'scan-meridian-baseline',
      url: baselineUrl,
      client: 'Meridian Logistics Group',
      tester: 'Elena Vance',
      mode: 'safe',
      tools: ['zap', 'nmap', 'sqlmap'],
      status: 'Completed',
      startedAt: '2026-11-12T09:45:00.000Z',
      completedAt: '2026-11-12T09:46:29.000Z',
      durationSeconds: 89,
      isDemo: true,
      findings: olderFindings,
      toolStates: makeCompletedStates(
        olderFindings.filter((f) => f.tool === 'zap').length,
        olderFindings.filter((f) => f.tool === 'nmap').length,
        olderFindings.filter((f) => f.tool === 'sqlmap').length
      ),
    },
  ];
}
