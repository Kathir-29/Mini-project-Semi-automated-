import { useMemo, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  FileDown,
  RefreshCw,
  Shield,
  Sparkles,
  XCircle,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useAppContext } from '../context/AppContext';
import type { AiErrorState, AppRoute, ToolId } from '../types';
import {
  formatDateTime,
  formatDuration,
  getRiskLabelForGrade,
  SEVERITY_ORDER,
  SEVERITY_RANK,
  TOOL_LABELS,
} from '../utils/security';
import { requestExecutiveSummary } from '../services/aiClient';
import { exportFullPdfReport } from '../utils/pdfExport';
import { BackendOfflineCard } from './BackendOfflineCard';
import { MarkdownRenderer } from './MarkdownRenderer';
import { SEVERITY_HEX, SeverityBadge } from './SeverityBadge';

const TOOL_REPORT_ROUTES: Record<ToolId, AppRoute> = {
  nmap: '/reports/nmap',
  zap: '/reports/zap',
  sqlmap: '/reports/sqlmap',
};

function ScoreGauge({ score, grade }: { score: number; grade: 'A' | 'B' | 'C' | 'D' | 'F' }) {
  const radius = 64;
  const circumference = 2 * Math.PI * radius;
  const arcLen = circumference * 0.75;
  const filled = arcLen * (Math.max(0, Math.min(100, score)) / 100);

  const color =
    grade === 'A'
      ? '#10b981'
      : grade === 'B'
        ? '#06b6d4'
        : grade === 'C'
          ? '#eab308'
          : grade === 'D'
            ? '#f97316'
            : '#ef4444';

  return (
    <div className="flex flex-col items-center justify-center py-2">
      <div className="relative w-44 h-36 flex items-center justify-center">
        <svg viewBox="0 0 160 160" className="w-40 h-40 -rotate-[225deg]" aria-hidden="true">
          <circle
            cx="80"
            cy="80"
            r={radius}
            fill="none"
            stroke="#1e293b"
            strokeWidth="12"
            strokeDasharray={`${arcLen} ${circumference}`}
            strokeLinecap="round"
          />
          <circle
            cx="80"
            cy="80"
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth="12"
            strokeDasharray={`${filled} ${circumference}`}
            strokeLinecap="round"
            className="transition-all duration-500 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center pt-2">
          <span className="text-4xl font-bold font-mono tabular-nums text-white leading-none">
            {score}
          </span>
          <span className="mt-1 text-xs text-slate-400">out of 100</span>
        </div>
      </div>
      <div
        className="mt-1 inline-flex items-center gap-1.5 text-xs font-bold px-2.5 py-1 rounded-md bg-slate-800/90"
        style={{ color }}
      >
        <span>Grade {grade}</span>
        <span aria-hidden="true">·</span>
        <span>{getRiskLabelForGrade(grade)}</span>
      </div>
    </div>
  );
}

export function OverviewPage() {
  const {
    currentScan,
    scanLoading,
    scanError,
    demoMode,
    navigate,
    askAiAboutFinding,
    executiveSummaries,
    setExecutiveSummaryForScan,
    notify,
  } = useAppContext();

  const [aiSummaryLoading, setAiSummaryLoading] = useState(false);
  const [aiSummaryError, setAiSummaryError] = useState<AiErrorState | null>(null);

  const activeFindings = useMemo(
    () => (currentScan ? currentScan.findings.filter((f) => f.status !== 'false_positive') : []),
    [currentScan]
  );

  const owaspChartData = useMemo(() => {
    const map = new Map<string, number>();
    for (const f of activeFindings) {
      const key = f.owasp?.trim() || 'Uncategorized';
      map.set(key, (map.get(key) ?? 0) + 1);
    }
    return Array.from(map.entries())
      .map(([name, count]) => ({
        name: name.length > 26 ? `${name.slice(0, 24)}…` : name,
        fullName: name,
        count,
      }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);
  }, [activeFindings]);

  if (scanLoading) {
    return (
      <div className="space-y-5 animate-pulse" aria-label="Loading overview">
        <div className="h-10 w-64 rounded-lg bg-slate-800" />
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <div className="lg:col-span-4 h-56 rounded-xl bg-slate-800/80" />
          <div className="lg:col-span-8 h-56 rounded-xl bg-slate-800/80" />
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="h-64 rounded-xl bg-slate-800/80" />
          <div className="h-64 rounded-xl bg-slate-800/80" />
          <div className="h-64 rounded-xl bg-slate-800/80" />
        </div>
      </div>
    );
  }

  if (scanError && !currentScan) {
    return <BackendOfflineCard reason={scanError} />;
  }

  if (!currentScan) {
    return (
      <div className="max-w-xl mx-auto my-12 text-center rounded-xl border border-slate-800 bg-[#0d1629]/90 p-8">
        <Shield className="w-10 h-10 mx-auto text-slate-500" />
        <h2 className="mt-4 text-lg font-semibold text-white">
          No scan yet – start one from New Scan
        </h2>
        <p className="mt-1.5 text-sm text-slate-400">
          Run an authorised assessment or open a completed scan from Scan History to view the security score and charts.
        </p>
        <button
          type="button"
          onClick={() => navigate('/new-scan')}
          className="mt-5 inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors"
        >
          Go to New Scan
          <ArrowRight className="w-4 h-4" />
        </button>
      </div>
    );
  }

  const { summary } = currentScan;
  const summaryText = executiveSummaries[currentScan.id];

  const donutData = SEVERITY_ORDER.map((sev) => ({
    name: sev,
    value: summary[sev],
    color: SEVERITY_HEX[sev],
  })).filter((d) => d.value > 0);

  const toolBarData: Array<{ name: string; count: number; fill: string }> = [
    { name: 'Nmap', count: summary.per_tool?.nmap?.total ?? 0, fill: '#06b6d4' },
    { name: 'OWASP ZAP', count: summary.per_tool?.zap?.total ?? 0, fill: '#14b8a6' },
    { name: 'sqlmap', count: summary.per_tool?.sqlmap?.total ?? 0, fill: '#3b82f6' },
  ];

  const top5Issues = [...activeFindings]
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
    .slice(0, 5);

  const handleGenerateSummary = async () => {
    setAiSummaryLoading(true);
    setAiSummaryError(null);
    try {
      const text = await requestExecutiveSummary(currentScan);
      setExecutiveSummaryForScan(currentScan.id, text);
      notify('success', 'Executive summary generated');
    } catch (err) {
      const aiErr = (err && typeof err === 'object' && 'cause' in err
        ? err
        : {
            cause: 'unknown',
            message: err instanceof Error ? err.message : 'Failed to generate summary.',
          }) as AiErrorState;
      setAiSummaryError(aiErr);
    } finally {
      setAiSummaryLoading(false);
    }
  };

  const handleDownloadFullPdf = () => {
    exportFullPdfReport(currentScan, summaryText, demoMode);
    notify('success', 'Full PDF report downloaded');
  };

  const tooltipStyle = {
    backgroundColor: '#0f172a',
    borderColor: '#334155',
    borderRadius: '0.5rem',
    color: '#f8fafc',
    fontSize: '12px',
  };

  const getToolStatus = (tool: ToolId): { state: 'completed' | 'failed' | 'stopped' | 'skipped'; error?: string } => {
    if (!currentScan.request.tools.includes(tool)) {
      return { state: 'skipped' };
    }
    const metaErr = currentScan.meta?.[tool]?.error;
    if (metaErr) return { state: 'failed', error: metaErr };
    if (currentScan.status === 'stopped') return { state: 'stopped' };
    if (currentScan.status === 'failed') return { state: 'failed', error: 'Scanner exited with error.' };
    return { state: 'completed' };
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-400">
            <span className="font-semibold text-slate-200">{currentScan.request.client}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-cyan-300 break-all">{currentScan.request.url}</span>
            <span aria-hidden="true">·</span>
            <span>Tester: {currentScan.request.tester}</span>
            <span aria-hidden="true">·</span>
            <span>{formatDateTime(currentScan.created)}</span>
            <span aria-hidden="true">·</span>
            <span>Duration: {formatDuration(currentScan.meta.duration_seconds)}</span>
            <span aria-hidden="true">·</span>
            <span>{currentScan.request.mode === 'full' ? 'Full (active)' : 'Safe (passive)'}</span>
          </div>
          <h1 className="mt-1 text-2xl sm:text-3xl font-bold tracking-tight text-white">
            Overview
          </h1>
        </div>

        <button
          type="button"
          onClick={handleDownloadFullPdf}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors whitespace-nowrap shrink-0 self-start lg:self-auto"
        >
          <FileDown className="w-4 h-4" />
          Download full report (PDF)
        </button>
      </div>

      {/* Score Gauge + 5 Severity Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-4 rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5 flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-semibold text-white">Security Risk Score</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              False positives excluded · {summary.total} active findings
            </p>
          </div>
          <ScoreGauge score={summary.score} grade={summary.grade} />
        </div>

        <div className="lg:col-span-8 grid grid-cols-2 sm:grid-cols-5 gap-3">
          {SEVERITY_ORDER.map((sev) => (
            <div
              key={sev}
              className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-4 flex flex-col justify-between"
            >
              <span
                className="text-xs font-semibold"
                style={{ color: SEVERITY_HEX[sev] }}
              >
                {sev}
              </span>
              <span className="mt-4 text-3xl font-bold font-mono tabular-nums text-white">
                {summary[sev]}
              </span>
              <span className="mt-2 text-[11px] text-slate-500">
                {sev === 'Info' ? '0 pts weight' : sev === 'Critical' ? '-15 pts each' : sev === 'High' ? '-10 pts each' : sev === 'Medium' ? '-2 pts each' : '-1 pt each'}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Per-Tool Status Row */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {(['nmap', 'zap', 'sqlmap'] as ToolId[]).map((tool) => {
          const st = getToolStatus(tool);
          const count = summary.per_tool?.[tool]?.total ?? 0;
          return (
            <div
              key={tool}
              className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-4 flex flex-col justify-between gap-2"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-semibold text-white">{TOOL_LABELS[tool]}</span>
                {st.state === 'completed' ? (
                  <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Completed
                  </span>
                ) : st.state === 'failed' ? (
                  <span className="inline-flex items-center gap-1 text-xs font-medium text-red-400">
                    <XCircle className="w-3.5 h-3.5" /> Failed
                  </span>
                ) : st.state === 'stopped' ? (
                  <span className="inline-flex items-center gap-1 text-xs font-medium text-amber-400">
                    <AlertCircle className="w-3.5 h-3.5" /> Stopped
                  </span>
                ) : (
                  <span className="text-xs text-slate-500">Not selected</span>
                )}
              </div>

              {st.error ? (
                <p className="text-xs text-red-300 font-mono break-words">{st.error}</p>
              ) : (
                <p className="text-xs text-slate-400 tabular-nums">
                  {count} active {count === 1 ? 'finding' : 'findings'}
                </p>
              )}

              <button
                type="button"
                onClick={() => navigate(TOOL_REPORT_ROUTES[tool])}
                className="text-xs font-medium text-cyan-400 hover:text-cyan-300 hover:underline self-start"
              >
                Open {TOOL_LABELS[tool]} Report →
              </button>
            </div>
          );
        })}
      </div>

      {/* 3 Charts: Severity Donut, By Tool Bar, OWASP Top 10 Bar */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Donut by Severity */}
        <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5">
          <h2 className="text-sm font-semibold text-white">Findings by Severity</h2>
          <div className="mt-3 h-52 w-full">
            {donutData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No active findings
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={donutData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={46}
                    outerRadius={76}
                    paddingAngle={2}
                  >
                    {donutData.map((d) => (
                      <Cell key={d.name} fill={d.color} stroke="none" />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={tooltipStyle} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
          <div className="mt-2 flex flex-wrap justify-center gap-x-3 gap-y-1 text-xs text-slate-400">
            {SEVERITY_ORDER.map((sev) => (
              <span key={sev} className="inline-flex items-center gap-1.5 tabular-nums">
                <span className="w-2 h-2 rounded-xs" style={{ backgroundColor: SEVERITY_HEX[sev] }} />
                {sev}: {summary[sev]}
              </span>
            ))}
          </div>
        </div>

        {/* Bar by Tool */}
        <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5">
          <h2 className="text-sm font-semibold text-white">Findings by Tool</h2>
          <div className="mt-3 h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={toolBarData} margin={{ top: 10, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 12 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(148,163,184,0.08)' }} />
                <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={48}>
                  {toolBarData.map((entry) => (
                    <Cell key={entry.name} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Bar by OWASP Top 10 */}
        <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5">
          <h2 className="text-sm font-semibold text-white">OWASP Top 10 Categories</h2>
          <div className="mt-3 h-56 w-full">
            {owaspChartData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">
                No OWASP categories recorded
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={owaspChartData}
                  layout="vertical"
                  margin={{ top: 4, right: 12, left: 4, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                  <XAxis type="number" allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={false} tickLine={false} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={132}
                    tick={{ fill: '#cbd5e1', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: 'rgba(148,163,184,0.08)' }} />
                  <Bar dataKey="count" fill="#22d3ee" radius={[0, 5, 5, 0]} maxBarSize={20} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Top 5 Issues + AI Executive Summary */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-6 rounded-xl border border-slate-800 bg-[#0d1629]/90 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800">
            <h2 className="text-sm font-semibold text-white">Top 5 issues to fix first</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Sorted by severity (false positives excluded)
            </p>
          </div>
          <div className="divide-y divide-slate-800/80">
            {top5Issues.length === 0 ? (
              <div className="p-6 text-sm text-slate-400">
                No active issues found in this assessment.
              </div>
            ) : (
              top5Issues.map((finding) => (
                <div
                  key={finding.id}
                  className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-slate-800/35 transition-colors"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={finding.severity} size="xs" />
                      <span className="text-xs text-slate-400">{TOOL_LABELS[finding.tool]}</span>
                    </div>
                    <p className="mt-1 text-sm font-medium text-white">{finding.title}</p>
                    <p className="text-xs font-mono text-slate-400 truncate mt-0.5">
                      {finding.location}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => askAiAboutFinding(finding)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-cyan-500/40 text-cyan-300 hover:bg-cyan-950/50 transition-colors whitespace-nowrap shrink-0 self-start sm:self-center"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    Ask AI how to fix
                  </button>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="xl:col-span-6 rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5 flex flex-col">
          <div className="flex items-start justify-between gap-3 pb-4 border-b border-slate-800">
            <div>
              <h2 className="text-sm font-semibold text-white">AI executive summary</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Plain-language client briefing generated from real findings
              </p>
            </div>
            <button
              type="button"
              onClick={handleGenerateSummary}
              disabled={aiSummaryLoading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-white transition-colors whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${aiSummaryLoading ? 'animate-spin' : ''}`} />
              {summaryText ? 'Regenerate' : 'AI executive summary'}
            </button>
          </div>

          <div className="mt-4 flex-1">
            {aiSummaryLoading ? (
              <div className="space-y-3 animate-pulse" aria-label="Generating executive summary">
                <div className="h-4 bg-slate-800 rounded w-1/3" />
                <div className="h-3.5 bg-slate-800 rounded w-full" />
                <div className="h-3.5 bg-slate-800 rounded w-11/12" />
                <div className="h-4 bg-slate-800 rounded w-2/5 mt-4" />
                <div className="h-3.5 bg-slate-800 rounded w-5/6" />
              </div>
            ) : aiSummaryError ? (
              <div
                role="alert"
                className="rounded-lg border border-red-500/40 bg-red-950/35 p-4 text-xs text-red-200 space-y-2.5"
              >
                <div className="flex items-start gap-2">
                  <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                  <div>
                    <p className="font-semibold">AI executive summary failed ({aiSummaryError.cause})</p>
                    <p className="mt-1 leading-relaxed">{aiSummaryError.message}</p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleGenerateSummary}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-100 font-semibold"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Retry
                </button>
              </div>
            ) : summaryText ? (
              <MarkdownRenderer content={summaryText} />
            ) : (
              <div className="py-10 text-center space-y-3">
                <Sparkles className="w-7 h-7 mx-auto text-cyan-400" />
                <p className="text-xs text-slate-400 max-w-sm mx-auto leading-relaxed">
                  Click &ldquo;AI executive summary&rdquo; to generate a concise non-technical summary from this scan&apos;s verified score and top findings.
                </p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
