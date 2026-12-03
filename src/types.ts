export type ToolId = 'nmap' | 'zap' | 'sqlmap';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

export type FindingStatus = 'unreviewed' | 'confirmed' | 'false_positive';

export type ScanMode = 'safe' | 'full';

export type ToolRunStatus = 'queued' | 'running' | 'completed' | 'failed' | 'stopped';

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'stopped';

export type RiskGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export type AppRoute =
  | '/new-scan'
  | '/overview'
  | '/live-scan'
  | '/reports/nmap'
  | '/reports/zap'
  | '/reports/sqlmap'
  | '/ai-advisor'
  | '/history'
  | '/settings';

export interface ToolHealthInfo {
  ok: boolean;
  version?: string;
  error?: string;
}

export interface HealthResponse {
  ok: boolean;
  tools: {
    nmap: ToolHealthInfo;
    zap: ToolHealthInfo;
    sqlmap: ToolHealthInfo;
  };
  allowed_hosts: string[];
  ai_backend: boolean;
}

export interface CreateScanPayload {
  url: string;
  client: string;
  tester: string;
  tools: ToolId[];
  mode: ScanMode;
  authorised: true;
}

export interface CreateScanResponse {
  id: string;
}

export interface Finding {
  id: string;
  tool: ToolId;
  title: string;
  severity: Severity;
  location: string;
  description: string;
  evidence: string;
  remediation: string;
  owasp?: string;
  references?: string[];
  instances?: string[];
  status: FindingStatus;
  // Nmap extra fields
  port?: number;
  protocol?: string;
  state?: string;
  service?: string;
  product?: string;
  version?: string;
  reason?: string;
  // ZAP extra fields
  cwe?: string;
  plugin_id?: string;
  confidence?: string;
  count?: number;
  // sqlmap extra fields
  parameter?: string;
  place?: string;
  techniques?: string[];
  dbms?: string;
  confirmed?: boolean;
}

export interface ToolSummaryCounts {
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
  Info: number;
  total: number;
}

export interface ScanSummary {
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
  Info: number;
  score: number;
  grade: RiskGrade;
  total: number;
  per_tool: {
    nmap: ToolSummaryCounts;
    zap: ToolSummaryCounts;
    sqlmap: ToolSummaryCounts;
  };
}

export interface NmapMeta {
  nmap_version?: string;
  command?: string;
  host_state?: string;
  ip?: string;
  error?: string;
}

export interface ZapMeta {
  zap_version?: string;
  api_calls?: string[];
  urls_discovered?: number;
  raw_alerts?: number;
  error?: string;
}

export interface SqlmapMeta {
  tested_urls?: string[];
  notes?: string[];
  command_template?: string;
  sqlmap_version?: string;
  error?: string;
}

export interface ScanMeta {
  nmap?: NmapMeta;
  zap?: ZapMeta;
  sqlmap?: SqlmapMeta;
  duration_seconds?: number;
  completed_at?: string;
}

export interface ScanRequestInfo {
  url: string;
  client: string;
  tester: string;
  tools: ToolId[];
  mode: ScanMode;
  authorised?: boolean;
}

export interface ScanListItem {
  id: string;
  created: string;
  request: ScanRequestInfo;
  status: ScanStatus;
  summary: ScanSummary;
  meta: ScanMeta;
}

export interface ScanDetail extends ScanListItem {
  findings: Finding[];
}

export interface SSEEventPayload {
  tool?: ToolId;
  status?: 'running' | 'completed' | 'failed' | 'stopped';
  progress?: number;
  log?: string;
  finding?: Finding;
  t?: string | number;
  done?: boolean;
  summary?: ScanSummary;
}

export interface LiveToolState {
  tool: ToolId;
  status: ToolRunStatus;
  progress: number;
  logs: string[];
}

export interface LiveScanState {
  scanId: string;
  request: ScanRequestInfo;
  startedAt: string;
  status: ScanStatus;
  tools: Record<ToolId, LiveToolState>;
  findings: Finding[];
  reconnectingMessage: string | null;
  streamError: string | null;
}

export interface AiChatMessage {
  id: string;
  role: 'user' | 'model';
  text: string;
  timestamp: string;
  streaming?: boolean;
  findingId?: string;
}

export type AiErrorCause =
  | 'missing_key'
  | 'invalid_key'
  | 'quota_exceeded'
  | 'model_not_found'
  | 'network'
  | 'unknown';

export interface AiErrorState {
  cause: AiErrorCause;
  message: string;
  detail?: string;
}

export interface ToastMessage {
  id: string;
  type: 'info' | 'success' | 'warning' | 'error';
  title: string;
  description?: string;
}

export interface ScanComparisonResult {
  newerScan: ScanDetail;
  olderScan: ScanDetail;
  scoreDelta: number;
  newFindings: Finding[];
  fixedFindings: Finding[];
  stillOpenFindings: Finding[];
}

export interface PatchFindingResponse {
  summary: ScanSummary;
}

export interface BackendAiChatResponse {
  text: string;
}
