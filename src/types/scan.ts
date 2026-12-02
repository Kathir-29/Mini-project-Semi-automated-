export type ToolId = 'zap' | 'nmap' | 'sqlmap';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info';

export type ScanMode = 'safe' | 'full';

export type ToolStatus = 'Queued' | 'Running' | 'Completed' | 'Failed';

export type ScanStatus = 'Running' | 'Completed' | 'Stopped' | 'Failed';

export type PageId =
  | 'new-scan'
  | 'live-scan'
  | 'overview'
  | 'reports'
  | 'ai-chat'
  | 'history'
  | 'settings';

export interface NmapPortDetail {
  port: number;
  protocol: 'tcp' | 'udp';
  state: 'open' | 'filtered' | 'closed';
  service: string;
  version: string;
  risky?: boolean;
  riskReason?: string;
}

export interface SqlmapDetail {
  parameter: string;
  injectionType: string;
  dbms: string;
  testedUrl: string;
  confirmed: boolean;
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
  owasp: string;
  businessRisk?: string;
  affectedUrls?: string[];
  nmapDetail?: NmapPortDetail;
  sqlmapDetail?: SqlmapDetail;
}

export interface ToolRunState {
  tool: ToolId;
  enabled: boolean;
  status: ToolStatus;
  progress: number;
  logs: string[];
  startedAt?: string;
  completedAt?: string;
}

export interface ScanRecord {
  id: string;
  url: string;
  client: string;
  tester: string;
  mode: ScanMode;
  tools: ToolId[];
  status: ScanStatus;
  startedAt: string;
  completedAt?: string;
  durationSeconds: number;
  isDemo: boolean;
  findings: Finding[];
  toolStates: Record<ToolId, ToolRunState>;
  executiveSummary?: string;
}

export interface ScanRequestPayload {
  url: string;
  client: string;
  tester: string;
  tools: ToolId[];
  mode: ScanMode;
}

export interface SSEEventPayload {
  tool: ToolId;
  status?: ToolStatus;
  progress?: number;
  log?: string;
  finding?: Finding;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  findingContext?: Finding;
}

export interface AppSettings {
  backendUrl: string;
  demoMode: boolean;
  theme: 'dark' | 'light';
}

export interface ToastItem {
  id: string;
  type: 'info' | 'success' | 'warning' | 'error';
  title: string;
  description?: string;
}

export interface SeverityCounts {
  Critical: number;
  High: number;
  Medium: number;
  Low: number;
  Info: number;
  total: number;
}

export interface ScanComparison {
  currentScan: ScanRecord;
  previousScan: ScanRecord;
  scoreDelta: number;
  newFindings: Finding[];
  resolvedFindings: Finding[];
  persistingFindings: Finding[];
  severityDiffs: Record<Severity, number>;
}
