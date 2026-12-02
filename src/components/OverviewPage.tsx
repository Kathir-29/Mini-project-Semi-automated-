import { useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  FileBarChart2,
  RefreshCw,
  Shield,
  Sparkles,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { Finding, ScanRecord, ToolId } from '../types/scan';
import {
  calculateSecurityScore,
  countBySeverity,
  formatDateShort,
  SEVERITY_ORDER,
  SEVERITY_RANK,
  TOOL_LABELS,
} from '../utils/security';
import { generateExecutiveSummary } from '../services/scanApi';
import { MarkdownRenderer } from './MarkdownRenderer';
import { SEVERITY_HEX, SeverityBadge } from './SeverityBadge';

interface OverviewPageProps {
  scan: ScanRecord | null;
  isDark: boolean;
  onUpdateExecutiveSummary: (scanId: string, summary: string) => void;
  onAskAi: (finding: Finding) => void;
  onOpenReports: (tool?: ToolId) => void;
  onStartNew: () => void;
  onNotify: (type: 'success' | 'error' | 'info', title: string, description?: string) => void;
}

function RiskGauge({
  score,
  grade,
  label,
}: {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  label: string;
}) {
  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const arcFraction = 0.75; // 270-degree gauge
  const arcLength = circumference * arcFraction;
  const filledLength = arcLength * (score / 100);

  const strokeColor =
    score >= 85
      ? '#10b981'
      : score >= 70
        ? '#06b6d4'
        : score >= 55
          ? '#eab308'
          : score >= 40
            ? '#f97316'
            : '#dc2626';

  return (
    <div className="flex flex-col items-center justify-center py-2">
      <div className="relative w-44 h-36 flex items-center justify-center">
        <svg viewBox="0 0 160 160" className="w-40 h-40 -rotate-[225deg]" aria-hidden="true">
          <circle
            cx="80"
            cy="80"
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeWidth="12"
            strokeDasharray={`${arcLength} ${circumference}`}
            strokeLinecap="round"
            className="text-slate-200 dark:text-slate-800"
          />
          <circle
            cx="80"
            cy="80"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth="12"
            strokeDasharray={`${filledLength} ${circumference}`}
            strokeLinecap="round"
            className="transition-all duration-700 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center pt-2">
          <span className="text-4xl font-bold font-mono tabular-nums text-slate-900 dark:text-white leading-none">
            {score}
          </span>
          <span className="mt-1 text-xs font-medium text-slate-500 dark:text-slate-400">
            out of 100
          </span>
        </div>
      </div>
      <div
        className="mt-1 inline-flex items-center gap-1.5 text-xs font-bold px-2.5 py-1 rounded-md bg-slate-100 dark:bg-slate-800/90"
        style={{ color: strokeColor }}
      >
        <span>Grade {grade}</span>
        <span aria-hidden="true">·</span>
        <span>{label}</span>
      </div>
    </div>
  );
}

export function OverviewPage({
  scan,
  isDark,
  onUpdateExecutiveSummary,
  onAskAi,
  onOpenReports,
  onStartNew,
  onNotify,
}: OverviewPageProps) {
  const [loadingSummary, setLoadingSummary] = useState(false);
  const [summaryError, setSummaryError] = useState<string | null>(null);

  if (!scan) {
    return (
      <div className="max-w-2xl mx-auto py-16 text-center rounded-xl border border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/70 p-8">
        <Shield className="w-10 h-10 mx-auto text-slate-400" />
        <h2 className="mt-4 text-lg font-semibold text-slate-900 dark:text-white">
          No assessment selected
        </h2>
        <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
          Run your first vulnerability scan to view the combined risk score, severity analytics, and client executive summary.
        </p>
        <button
          type="button"
          onClick={onStartNew}
          className="mt-5 inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors"
        >
          Start New Scan
          <ArrowRight className="w-4 h-4" />
        </button>
      </div>
    );
  }

  const { score, grade, label } = calculateSecurityScore(scan.findings);
  const counts = countBySeverity(scan.findings);

  const severityChartData = SEVERITY_ORDER.map((sev) => ({
    name: sev,
    count: counts[sev],
    fill: SEVERITY_HEX[sev],
  }));

  const toolChartData: Array<{ name: string; id: ToolId; count: number; fill: string }> = [
    {
      name: 'OWASP ZAP',
      id: 'zap',
      count: scan.findings.filter((f) => f.tool === 'zap').length,
      fill: '#06b6d4',
    },
    {
      name: 'Nmap',
      id: 'nmap',
      count: scan.findings.filter((f) => f.tool === 'nmap').length,
      fill: '#3b82f6',
    },
    {
      name: 'sqlmap',
      id: 'sqlmap',
      count: scan.findings.filter((f) => f.tool === 'sqlmap').length,
      fill: '#f97316',
    },
  ];

  const top5Findings = [...scan.findings]
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
    .slice(0, 5);

  const handleRegenerateSummary = async () => {
    setLoadingSummary(true);
    setSummaryError(null);
    try {
      const summary = await generateExecutiveSummary(scan);
      onUpdateExecutiveSummary(scan.id, summary);
      onNotify('success', 'Executive summary updated', 'Generated in plain language by Gemini.');
    } catch (err) {
      const message =
        err instanceof Error ? err.message : 'Unable to generate executive summary.';
      setSummaryError(message);
      onNotify('error', 'Summary generation failed', message);
    } finally {
      setLoadingSummary(false);
    }
  };

  const axisColor = isDark ? '#94a3b8' : '#475569';
  const gridColor = isDark ? '#1e293b' : '#e2e8f0';
  const tooltipStyle = {
    backgroundColor: isDark ? '#0f172a' : '#ffffff',
    borderColor: isDark ? '#334155' : '#cbd5e1',
    borderRadius: '0.5rem',
    color: isDark ? '#f8fafc' : '#0f172a',
    fontSize: '12px',
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
            <span className="font-semibold text-slate-700 dark:text-slate-200">{scan.client}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono truncate max-w-md">{scan.url}</span>
            <span aria-hidden="true">·</span>
            <span>{formatDateShort(scan.startedAt)}</span>
          </div>
          <h1 className="mt-1 text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white">
            Security Posture Overview
          </h1>
        </div>

        <button
          type="button"
          onClick={() => onOpenReports()}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <FileBarChart2 className="w-4 h-4" />
          Explore 3 Tool Reports
        </button>
      </div>

      {/* Top Row: Gauge + Combined Totals */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 backdrop-blur-md p-5 flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              Overall Security Risk Score
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Weighted across Critical, High, Medium, Low, and Info findings
            </p>
          </div>
          <RiskGauge score={score} grade={grade} label={label} />
        </div>

        <div className="lg:col-span-8 grid grid-cols-2 sm:grid-cols-3 gap-4">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 p-5 flex flex-col justify-between">
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Combined Findings
            </span>
            <span className="mt-3 text-3xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">
              {counts.total}
            </span>
            <span className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Across {scan.tools.length} active scanners
            </span>
          </div>

          <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-white/90 dark:bg-slate-900/75 p-5 flex flex-col justify-between">
            <span className="text-xs font-medium text-red-700 dark:text-red-400">
              Critical
            </span>
            <span className="mt-3 text-3xl font-bold font-mono tabular-nums text-red-800 dark:text-red-300">
              {counts.Critical}
            </span>
            <span className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Immediate remediation
            </span>
          </div>

          <div className="rounded-xl border border-red-200/80 dark:border-red-500/30 bg-white/90 dark:bg-slate-900/75 p-5 flex flex-col justify-between">
            <span className="text-xs font-medium text-red-600 dark:text-red-400">
              High
            </span>
            <span className="mt-3 text-3xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400">
              {counts.High}
            </span>
            <span className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Fix within 7 days
            </span>
          </div>

          <div className="rounded-xl border border-orange-200/80 dark:border-orange-500/30 bg-white/90 dark:bg-slate-900/75 p-5 flex flex-col justify-between">
            <span className="text-xs font-medium text-orange-600 dark:text-orange-400">
              Medium
            </span>
            <span className="mt-3 text-3xl font-bold font-mono tabular-nums text-orange-600 dark:text-orange-400">
              {counts.Medium}
            </span>
            <span className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Hardening backlog
            </span>
          </div>

          <div className="rounded-xl border border-amber-200/80 dark:border-amber-500/30 bg-white/90 dark:bg-slate-900/75 p-5 flex flex-col justify-between">
            <span className="text-xs font-medium text-amber-700 dark:text-amber-400">
              Low
            </span>
            <span className="mt-3 text-3xl font-bold font-mono tabular-nums text-amber-600 dark:text-amber-400">
              {counts.Low}
            </span>
            <span className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Defense in depth
            </span>
          </div>

          <div className="rounded-xl border border-sky-200/80 dark:border-sky-500/30 bg-white/90 dark:bg-slate-900/75 p-5 flex flex-col justify-between">
            <span className="text-xs font-medium text-sky-700 dark:text-sky-400">
              Informational
            </span>
            <span className="mt-3 text-3xl font-bold font-mono tabular-nums text-sky-600 dark:text-sky-400">
              {counts.Info}
            </span>
            <span className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Inventory & notes
            </span>
          </div>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 p-5">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
            Findings by Severity
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Distribution of issues across risk tiers
          </p>
          <div className="mt-4 h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityChartData} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} vertical={false} />
                <XAxis dataKey="name" tick={{ fill: axisColor, fontSize: 12 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: axisColor, fontSize: 12 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: isDark ? 'rgba(148,163,184,0.08)' : 'rgba(15,23,42,0.04)' }} />
                <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={44}>
                  {severityChartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 p-5">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Findings by Scanner Tool
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Volume discovered per assessment module
              </p>
            </div>
          </div>
          <div className="mt-4 h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={toolChartData} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} vertical={false} />
                <XAxis dataKey="name" tick={{ fill: axisColor, fontSize: 12 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: axisColor, fontSize: 12 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: isDark ? 'rgba(148,163,184,0.08)' : 'rgba(15,23,42,0.04)' }} />
                <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={56}>
                  {toolChartData.map((entry) => (
                    <Cell key={entry.id} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Bottom Row: Top 5 Critical Issues + Gemini Executive Summary */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Top 5 Most Critical Issues
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Highest priority vulnerabilities requiring action first
              </p>
            </div>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800/80">
            {top5Findings.length === 0 ? (
              <div className="p-6 text-sm text-slate-500 dark:text-slate-400">
                No vulnerabilities detected in this scan.
              </div>
            ) : (
              top5Findings.map((finding) => (
                <div
                  key={finding.id}
                  className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-slate-50 dark:hover:bg-slate-800/35 transition-colors"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={finding.severity} size="xs" />
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        {TOOL_LABELS[finding.tool]}
                      </span>
                    </div>
                    <p className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100">
                      {finding.title}
                    </p>
                    <p className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {finding.location}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onAskAi(finding)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-cyan-500/40 text-cyan-700 dark:text-cyan-300 hover:bg-cyan-50 dark:hover:bg-cyan-950/50 transition-colors whitespace-nowrap shrink-0 self-start sm:self-center"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    Ask AI how to fix
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Executive Summary */}
        <div className="xl:col-span-6 rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 p-5 flex flex-col">
          <div className="flex items-start justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Executive Summary
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Plain-language client briefing generated by Gemini
              </p>
            </div>
            <button
              type="button"
              onClick={handleRegenerateSummary}
              disabled={loadingSummary}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingSummary ? 'animate-spin' : ''}`} />
              {scan.executiveSummary ? 'Regenerate' : 'Generate Summary'}
            </button>
          </div>

          <div className="mt-4 flex-1">
            {loadingSummary ? (
              <div className="space-y-3 animate-pulse" aria-label="Generating executive summary">
                <div className="h-4 bg-slate-200 dark:bg-slate-800 rounded w-1/3" />
                <div className="h-3.5 bg-slate-200 dark:bg-slate-800 rounded w-full" />
                <div className="h-3.5 bg-slate-200 dark:bg-slate-800 rounded w-11/12" />
                <div className="h-4 bg-slate-200 dark:bg-slate-800 rounded w-2/5 mt-4" />
                <div className="h-3.5 bg-slate-200 dark:bg-slate-800 rounded w-full" />
                <div className="h-3.5 bg-slate-200 dark:bg-slate-800 rounded w-5/6" />
              </div>
            ) : summaryError ? (
              <div className="rounded-lg border border-red-300 dark:border-red-500/40 bg-red-50 dark:bg-red-950/30 p-4 text-xs text-red-800 dark:text-red-300 flex items-start gap-2.5">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold">Unable to generate summary</p>
                  <p className="mt-1">{summaryError}</p>
                </div>
              </div>
            ) : scan.executiveSummary ? (
              <MarkdownRenderer content={scan.executiveSummary} />
            ) : (
              <div className="py-10 text-center space-y-3">
                <Sparkles className="w-7 h-7 mx-auto text-cyan-500" />
                <p className="text-sm text-slate-600 dark:text-slate-400 max-w-sm mx-auto">
                  Generate a plain-language executive briefing tailored for {scan.client} leadership based on these scan findings.
                </p>
                <button
                  type="button"
                  onClick={handleRegenerateSummary}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  Generate Executive Summary
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
