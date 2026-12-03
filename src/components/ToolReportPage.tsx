import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  FileDown,
  Info,
  ShieldAlert,
  Sparkles,
  Terminal,
} from 'lucide-react';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useAppContext } from '../context/AppContext';
import type { Finding, FindingStatus, Severity, ToolId } from '../types';
import {
  calculateSummaryFromFindings,
  SEVERITY_ORDER,
  SEVERITY_RANK,
  TOOL_LABELS,
} from '../utils/security';
import { exportToolPdfReport } from '../utils/pdfExport';
import { SEVERITY_HEX, SeverityBadge } from './SeverityBadge';

interface ToolReportPageProps {
  tool: ToolId;
}

const FAILURE_HINTS: Record<ToolId, string> = {
  nmap: 'Verify Nmap is installed on the backend host (nmap --version) and that the service user has permission to run network scans.',
  zap: 'Start OWASP ZAP in daemon mode on the backend (e.g. zap.sh -daemon -host 127.0.0.1 -port 8090) and verify ZAP_API_KEY matches.',
  sqlmap: 'Verify sqlmap is installed on PATH on the backend and that the target exposes URLs with query or form parameters.',
};

const CROSS_CHECK_GUIDES: Record<ToolId, string> = {
  nmap: 'Run the exact Nmap command shown above from your authorised testing machine against the same host, then compare open ports, states, and service version banners.',
  zap: 'Open OWASP ZAP desktop or query the ZAP REST API endpoints listed above against the same base URL, then compare alert plugin IDs, CWE numbers, and affected URLs.',
  sqlmap: 'Run the command template above substituting any tested URL from the list below in a non-destructive batch session (--batch --smart) and compare detected parameters and DBMS fingerprints.',
};

function CopyTextButton({
  text,
  label = 'Copy',
  ariaLabel,
}: {
  text: string;
  label?: string;
  ariaLabel?: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // clipboard unavailable
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label={ariaLabel || label}
      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-slate-700 text-slate-300 hover:bg-slate-800 hover:text-white transition-colors whitespace-nowrap shrink-0"
    >
      {copied ? (
        <>
          <Check className="w-3.5 h-3.5 text-cyan-400" />
          <span>Copied</span>
        </>
      ) : (
        <>
          <Copy className="w-3.5 h-3.5" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}

function StatusSelect({
  finding,
  onChange,
}: {
  finding: Finding;
  onChange: (status: FindingStatus) => void;
}) {
  return (
    <select
      aria-label={`Review status for ${finding.title}`}
      value={finding.status}
      onChange={(e) => onChange(e.target.value as FindingStatus)}
      className={`text-xs rounded-md border px-2 py-1 font-medium focus:outline-none focus:border-cyan-500 ${
        finding.status === 'confirmed'
          ? 'border-emerald-500/40 bg-emerald-950/40 text-emerald-300'
          : finding.status === 'false_positive'
            ? 'border-slate-600 bg-slate-900 text-slate-400 line-through'
            : 'border-slate-700 bg-slate-900 text-slate-200'
      }`}
    >
      <option value="unreviewed">Unreviewed</option>
      <option value="confirmed">Confirmed</option>
      <option value="false_positive">False positive</option>
    </select>
  );
}

export function ToolReportPage({ tool }: ToolReportPageProps) {
  const {
    currentScan,
    scanLoading,
    demoMode,
    navigate,
    updateFindingReviewStatus,
    askAiAboutFinding,
    notify,
  } = useAppContext();

  const [zapRiskFilter, setZapRiskFilter] = useState<Severity | 'All'>('All');
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const toolFindings = useMemo(() => {
    if (!currentScan) return [];
    return currentScan.findings
      .filter((f) => f.tool === tool)
      .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  }, [currentScan, tool]);

  const toolSummary = useMemo(() => calculateSummaryFromFindings(toolFindings), [toolFindings]);

  const filteredZapFindings = useMemo(() => {
    if (tool !== 'zap') return [];
    if (zapRiskFilter === 'All') return toolFindings;
    return toolFindings.filter((f) => f.severity === zapRiskFilter);
  }, [tool, toolFindings, zapRiskFilter]);

  const zapGroupedByOwasp = useMemo(() => {
    if (tool !== 'zap') return [];
    const map = new Map<string, Finding[]>();
    for (const f of filteredZapFindings) {
      const cat = f.owasp?.trim() || 'Uncategorized';
      const arr = map.get(cat) ?? [];
      arr.push(f);
      map.set(cat, arr);
    }
    return Array.from(map.entries());
  }, [tool, filteredZapFindings]);

  if (scanLoading) {
    return (
      <div className="space-y-4 animate-pulse" aria-label={`Loading ${TOOL_LABELS[tool]} report`}>
        <div className="h-10 w-56 rounded-lg bg-slate-800" />
        <div className="h-32 rounded-xl bg-slate-800/80" />
        <div className="h-72 rounded-xl bg-slate-800/80" />
      </div>
    );
  }

  if (!currentScan) {
    return (
      <div className="max-w-xl mx-auto my-12 text-center rounded-xl border border-slate-800 bg-[#0d1629]/90 p-8">
        <ShieldAlert className="w-10 h-10 mx-auto text-slate-500" />
        <h2 className="mt-4 text-lg font-semibold text-white">
          No scan yet – start one from New Scan
        </h2>
        <p className="mt-1.5 text-sm text-slate-400">
          Run an assessment or select a saved scan from Scan History to inspect the {TOOL_LABELS[tool]} report.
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

  const metaError = currentScan.meta?.[tool]?.error;
  const toolVersion =
    tool === 'nmap'
      ? currentScan.meta.nmap?.nmap_version
      : tool === 'zap'
        ? currentScan.meta.zap?.zap_version
        : currentScan.meta.sqlmap?.sqlmap_version;

  const exactCommandText =
    tool === 'nmap'
      ? currentScan.meta.nmap?.command || ''
      : tool === 'zap'
        ? (currentScan.meta.zap?.api_calls || []).join('\n')
        : currentScan.meta.sqlmap?.command_template || '';

  const chartData = SEVERITY_ORDER.map((sev) => ({
    name: sev,
    count: toolSummary[sev],
    fill: SEVERITY_HEX[sev],
  }));

  const falsePositiveCount = toolFindings.filter((f) => f.status === 'false_positive').length;

  const formatFindingClipboard = (f: Finding): string =>
    `[${f.severity}] ${f.title}\nTool: ${TOOL_LABELS[f.tool]}\nLocation: ${f.location}\nStatus: ${f.status}\nEvidence: ${f.evidence}\nRemediation: ${f.remediation}`;

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleDownloadPdf = () => {
    exportToolPdfReport(currentScan, tool, demoMode);
    notify('success', `${TOOL_LABELS[tool]} PDF downloaded`);
  };

  const testedUrls = currentScan.meta.sqlmap?.tested_urls ?? [];
  const sqlNotes = currentScan.meta.sqlmap?.notes ?? [];
  const confirmedSqlFindings = toolFindings.filter(
    (f) => f.status !== 'false_positive' && f.confirmed !== false
  );

  return (
    <div className="space-y-6">
      {/* Report Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-400">
            <span className="font-semibold text-slate-200">{currentScan.request.client}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-cyan-300 break-all">{currentScan.request.url}</span>
            {toolVersion && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-slate-300">{toolVersion}</span>
              </>
            )}
          </div>
          <h1 className="mt-1 text-2xl sm:text-3xl font-bold tracking-tight text-white">
            {TOOL_LABELS[tool]} Report
          </h1>
        </div>

        <button
          type="button"
          onClick={handleDownloadPdf}
          className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors whitespace-nowrap shrink-0 self-start lg:self-auto"
        >
          <FileDown className="w-4 h-4" />
          Download PDF
        </button>
      </div>

      {/* Tool Failure Box (Real meta.<tool>.error + Fix Hint) */}
      {metaError && (
        <div
          role="alert"
          className="rounded-xl border border-red-500/45 bg-red-950/35 p-5 space-y-2"
        >
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-red-200">
                {TOOL_LABELS[tool]} reported an execution error
              </h2>
              <p className="mt-1 text-xs font-mono text-red-100 break-words">{metaError}</p>
              <p className="mt-2 text-xs text-slate-300">
                <strong>Fix hint:</strong> {FAILURE_HINTS[tool]}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Command / API Steps + How to Cross-Check */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-[#0d1629]/90 p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-white">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span>
                {tool === 'zap' ? 'ZAP API Steps Executed' : 'Exact Command Executed'}
              </span>
            </div>
            {exactCommandText && (
              <CopyTextButton text={exactCommandText} label="Copy command" />
            )}
          </div>

          <pre className="p-3 rounded-lg border border-slate-800 bg-[#060b16] font-mono text-xs text-cyan-200 overflow-x-auto whitespace-pre-wrap break-all">
            {exactCommandText || `No ${TOOL_LABELS[tool]} command metadata returned by backend.`}
          </pre>

          {tool === 'nmap' && (currentScan.meta.nmap?.ip || currentScan.meta.nmap?.host_state) && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
              {currentScan.meta.nmap?.ip && (
                <span>
                  Resolved IP: <span className="font-mono text-slate-200">{currentScan.meta.nmap.ip}</span>
                </span>
              )}
              {currentScan.meta.nmap?.host_state && (
                <span>
                  Host state: <span className="font-mono text-emerald-400">{currentScan.meta.nmap.host_state}</span>
                </span>
              )}
            </div>
          )}

          {tool === 'zap' &&
            (typeof currentScan.meta.zap?.urls_discovered === 'number' ||
              typeof currentScan.meta.zap?.raw_alerts === 'number') && (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400 tabular-nums">
                {typeof currentScan.meta.zap?.urls_discovered === 'number' && (
                  <span>
                    URLs discovered: <strong className="text-slate-200">{currentScan.meta.zap.urls_discovered}</strong>
                  </span>
                )}
                {typeof currentScan.meta.zap?.raw_alerts === 'number' && (
                  <span>
                    Raw ZAP alerts: <strong className="text-slate-200">{currentScan.meta.zap.raw_alerts}</strong>
                  </span>
                )}
              </div>
            )}
        </div>

        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0d1629]/90 p-4 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
              <Info className="w-4 h-4 shrink-0" />
              <span>How to cross-check manually</span>
            </div>
            <p className="mt-2 text-xs text-slate-300 leading-relaxed">
              {CROSS_CHECK_GUIDES[tool]}
            </p>
          </div>
          <p className="mt-3 pt-2.5 border-t border-slate-800 text-[11px] text-slate-400">
            Changing a finding to <strong>False positive</strong> immediately excludes it from the overall score and moves it to a separate section in PDF exports.
          </p>
        </div>
      </div>

      {/* Tool Severity Summary Cards + Mini Chart */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 grid grid-cols-2 sm:grid-cols-5 gap-2.5">
          {SEVERITY_ORDER.map((sev) => (
            <div
              key={sev}
              className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-3.5 flex flex-col justify-between"
            >
              <span className="text-xs font-semibold" style={{ color: SEVERITY_HEX[sev] }}>
                {sev}
              </span>
              <span className="mt-3 text-2xl font-bold font-mono tabular-nums text-white">
                {toolSummary[sev]}
              </span>
            </div>
          ))}
        </div>

        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-[#0d1629]/90 p-4">
          <div className="flex items-center justify-between text-xs mb-1">
            <span className="font-semibold text-white">{TOOL_LABELS[tool]} Breakdown</span>
            <span className="text-slate-400 tabular-nums">
              {toolSummary.total} active · {falsePositiveCount} false positive
            </span>
          </div>
          <div className="h-24 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 4, right: 6, left: -24, bottom: 0 }}>
                <XAxis dataKey="name" tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    color: '#f8fafc',
                    fontSize: '12px',
                  }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={32}>
                  {chartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* TOOL-SPECIFIC TABLES */}
      {tool === 'nmap' && (
        <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">
              Discovered Ports &amp; Services ({toolFindings.length})
            </h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs text-slate-400 bg-slate-950/50">
                  <th className="py-2.5 px-3 font-medium">Port</th>
                  <th className="py-2.5 px-3 font-medium">Protocol</th>
                  <th className="py-2.5 px-3 font-medium">State</th>
                  <th className="py-2.5 px-3 font-medium">Service</th>
                  <th className="py-2.5 px-3 font-medium">Product + Version</th>
                  <th className="py-2.5 px-3 font-medium">Risk</th>
                  <th className="py-2.5 px-3 font-medium">Recommendation</th>
                  <th className="py-2.5 px-3 font-medium">Status</th>
                  <th className="py-2.5 px-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {toolFindings.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="py-8 px-4 text-center text-sm text-slate-400">
                      No open ports or Nmap findings recorded.
                    </td>
                  </tr>
                ) : (
                  toolFindings.map((f) => {
                    const productVersion = [f.product, f.version].filter(Boolean).join(' ') || f.evidence;
                    const isFp = f.status === 'false_positive';
                    return (
                      <tr
                        key={f.id}
                        className={`transition-colors ${
                          isFp ? 'opacity-55' : 'hover:bg-slate-800/35'
                        }`}
                      >
                        <td className="py-3 px-3 font-mono font-semibold tabular-nums text-white">
                          {f.port ?? f.location}
                        </td>
                        <td className="py-3 px-3 font-mono text-xs uppercase text-slate-300">
                          {f.protocol || 'tcp'}
                        </td>
                        <td className="py-3 px-3 text-xs font-medium text-emerald-400">
                          {f.state || 'open'}
                        </td>
                        <td className="py-3 px-3 font-mono text-xs text-slate-200">
                          {f.service || '—'}
                        </td>
                        <td className="py-3 px-3 font-mono text-xs text-slate-300 max-w-[200px]">
                          {productVersion}
                        </td>
                        <td className="py-3 px-3">
                          <SeverityBadge severity={f.severity} size="xs" />
                        </td>
                        <td className="py-3 px-3 text-xs text-slate-300 max-w-xs">
                          {f.remediation}
                        </td>
                        <td className="py-3 px-3">
                          <StatusSelect
                            finding={f}
                            onChange={(status) => void updateFindingReviewStatus(f.id, status)}
                          />
                        </td>
                        <td className="py-3 px-3 text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => askAiAboutFinding(f)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-cyan-500/40 text-cyan-300 hover:bg-cyan-950/50 whitespace-nowrap"
                            >
                              <Sparkles className="w-3.5 h-3.5" />
                              Ask AI how to fix
                            </button>
                            <CopyTextButton
                              text={formatFindingClipboard(f)}
                              label="Copy"
                              ariaLabel={`Copy details for ${f.title}`}
                            />
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {tool === 'zap' && (
        <div className="space-y-4">
          {/* Risk Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-semibold text-white">
              OWASP ZAP Alerts Grouped by OWASP Category ({filteredZapFindings.length})
            </h2>
            <div className="flex flex-wrap items-center gap-1.5">
              {(['All', ...SEVERITY_ORDER] as const).map((risk) => (
                <button
                  key={risk}
                  type="button"
                  onClick={() => setZapRiskFilter(risk)}
                  className={`px-2.5 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                    zapRiskFilter === risk
                      ? 'bg-cyan-600 text-white'
                      : 'bg-slate-900 border border-slate-800 text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  {risk}
                </button>
              ))}
            </div>
          </div>

          {zapGroupedByOwasp.length === 0 ? (
            <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-8 text-center text-sm text-slate-400">
              No OWASP ZAP alerts match the selected risk filter.
            </div>
          ) : (
            zapGroupedByOwasp.map(([owaspCategory, alerts]) => (
              <div
                key={owaspCategory}
                className="rounded-xl border border-slate-800 bg-[#0d1629]/90 overflow-hidden"
              >
                <div className="px-5 py-3 border-b border-slate-800 bg-slate-950/50 flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-cyan-300">{owaspCategory}</h3>
                  <span className="text-xs font-mono tabular-nums text-slate-400">
                    {alerts.length} {alerts.length === 1 ? 'alert' : 'alerts'}
                  </span>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-sm">
                    <thead>
                      <tr className="border-b border-slate-800 text-xs text-slate-400">
                        <th className="py-2.5 pl-4 pr-2 w-8">
                          <span className="sr-only">Expand</span>
                        </th>
                        <th className="py-2.5 px-3 font-medium">Alert</th>
                        <th className="py-2.5 px-3 font-medium">Risk</th>
                        <th className="py-2.5 px-3 font-medium">Confidence</th>
                        <th className="py-2.5 px-3 font-medium">CWE</th>
                        <th className="py-2.5 px-3 font-medium">OWASP</th>
                        <th className="py-2.5 px-3 font-medium text-right">Instances</th>
                        <th className="py-2.5 px-3 font-medium">Status</th>
                        <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/80">
                      {alerts.map((f) => {
                        const open = Boolean(expandedIds[f.id]);
                        const instanceList =
                          f.instances && f.instances.length > 0 ? f.instances : [f.location];
                        const count = f.count ?? instanceList.length;
                        const isFp = f.status === 'false_positive';

                        return (
                          <React.Fragment key={f.id}>
                            <tr
                              className={`transition-colors ${
                                isFp ? 'opacity-55' : 'hover:bg-slate-800/35'
                              }`}
                            >
                              <td className="py-3 pl-4 pr-2 align-top">
                                <button
                                  type="button"
                                  onClick={() => toggleExpand(f.id)}
                                  aria-expanded={open}
                                  aria-label={`Expand ${f.title}`}
                                  className="p-1 rounded text-slate-400 hover:text-white hover:bg-slate-800"
                                >
                                  {open ? (
                                    <ChevronDown className="w-4 h-4" />
                                  ) : (
                                    <ChevronRight className="w-4 h-4" />
                                  )}
                                </button>
                              </td>
                              <td className="py-3 px-3 align-top">
                                <button
                                  type="button"
                                  onClick={() => toggleExpand(f.id)}
                                  className="text-left font-medium text-white hover:text-cyan-300"
                                >
                                  {f.title}
                                </button>
                              </td>
                              <td className="py-3 px-3 align-top">
                                <SeverityBadge severity={f.severity} size="xs" />
                              </td>
                              <td className="py-3 px-3 align-top text-xs text-slate-300">
                                {f.confidence || '—'}
                              </td>
                              <td className="py-3 px-3 align-top font-mono text-xs text-slate-300 whitespace-nowrap">
                                {f.cwe || '—'}
                              </td>
                              <td className="py-3 px-3 align-top text-xs text-slate-400 max-w-[160px]">
                                {f.owasp || '—'}
                              </td>
                              <td className="py-3 px-3 align-top text-right font-mono tabular-nums text-xs text-slate-200">
                                {count}
                              </td>
                              <td className="py-3 px-3 align-top">
                                <StatusSelect
                                  finding={f}
                                  onChange={(status) => void updateFindingReviewStatus(f.id, status)}
                                />
                              </td>
                              <td className="py-3 px-4 align-top text-right">
                                <div className="inline-flex items-center gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() => askAiAboutFinding(f)}
                                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-cyan-500/40 text-cyan-300 hover:bg-cyan-950/50 whitespace-nowrap"
                                  >
                                    <Sparkles className="w-3.5 h-3.5" />
                                    Ask AI how to fix
                                  </button>
                                  <CopyTextButton
                                    text={formatFindingClipboard(f)}
                                    label="Copy"
                                    ariaLabel={`Copy details for ${f.title}`}
                                  />
                                </div>
                              </td>
                            </tr>
                            {open && (
                              <tr className="bg-[#081020]">
                                <td colSpan={9} className="px-6 py-5">
                                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 text-xs">
                                    <div className="space-y-3">
                                      <div>
                                        <h4 className="font-semibold text-slate-400">Description</h4>
                                        <p className="mt-1 text-slate-200 leading-relaxed">
                                          {f.description}
                                        </p>
                                      </div>
                                      <div>
                                        <h4 className="font-semibold text-slate-400">
                                          Affected URLs / Parameters ({instanceList.length})
                                        </h4>
                                        <ul className="mt-1.5 space-y-1 font-mono text-[11px] text-cyan-300">
                                          {instanceList.map((inst, idx) => (
                                            <li key={idx} className="break-all">
                                              {inst}
                                            </li>
                                          ))}
                                        </ul>
                                      </div>
                                    </div>
                                    <div className="space-y-3">
                                      <div>
                                        <h4 className="font-semibold text-slate-400">Evidence</h4>
                                        <pre className="mt-1 p-3 rounded-lg border border-slate-800 bg-[#050912] font-mono text-[11px] text-slate-200 whitespace-pre-wrap break-all">
                                          {f.evidence || 'No evidence captured.'}
                                        </pre>
                                      </div>
                                      <div>
                                        <h4 className="font-semibold text-slate-400">Solution</h4>
                                        <p className="mt-1 text-slate-200 leading-relaxed">
                                          {f.remediation}
                                        </p>
                                      </div>
                                      {f.references && f.references.length > 0 && (
                                        <div>
                                          <h4 className="font-semibold text-slate-400">References</h4>
                                          <ul className="mt-1 space-y-1 font-mono text-[11px] text-slate-400">
                                            {f.references.map((refUrl, idx) => (
                                              <li key={idx} className="break-all">
                                                {refUrl}
                                              </li>
                                            ))}
                                          </ul>
                                        </div>
                                      )}
                                    </div>
                                  </div>
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {tool === 'sqlmap' && (
        <div className="space-y-5">
          <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">
                Confirmed SQL Injection Parameters ({confirmedSqlFindings.length})
              </h2>
            </div>

            {toolFindings.length === 0 ? (
              <div className="p-8 text-center">
                <CheckCircle2 className="w-8 h-8 mx-auto text-emerald-400" />
                <p className="mt-2.5 text-sm font-medium text-white">
                  No SQL injection confirmed on {testedUrls.length} tested URL(s)
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  Review tested URLs and heuristic notes below to verify full endpoint coverage.
                </p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-800 text-xs text-slate-400 bg-slate-950/50">
                      <th className="py-2.5 px-3 font-medium">Parameter</th>
                      <th className="py-2.5 px-3 font-medium">Place</th>
                      <th className="py-2.5 px-3 font-medium">Techniques</th>
                      <th className="py-2.5 px-3 font-medium">DBMS</th>
                      <th className="py-2.5 px-3 font-medium">Tested URL</th>
                      <th className="py-2.5 px-3 font-medium">Verification</th>
                      <th className="py-2.5 px-3 font-medium">Review</th>
                      <th className="py-2.5 px-3 font-medium text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {toolFindings.map((f) => {
                      const isFp = f.status === 'false_positive';
                      return (
                        <tr
                          key={f.id}
                          className={`transition-colors ${
                            isFp ? 'opacity-55' : 'hover:bg-slate-800/35'
                          }`}
                        >
                          <td className="py-3 px-3 font-mono font-semibold text-white">
                            {f.parameter || '—'}
                          </td>
                          <td className="py-3 px-3 font-mono text-xs text-slate-300">
                            {f.place || 'GET'}
                          </td>
                          <td className="py-3 px-3 text-xs text-slate-300">
                            {f.techniques && f.techniques.length > 0
                              ? f.techniques.join(', ')
                              : f.title}
                          </td>
                          <td className="py-3 px-3 font-mono text-xs text-cyan-300">
                            {f.dbms || 'Unknown'}
                          </td>
                          <td className="py-3 px-3 font-mono text-xs text-slate-300 max-w-xs break-all">
                            {f.location}
                          </td>
                          <td className="py-3 px-3 text-xs font-semibold">
                            {f.confirmed !== false ? (
                              <span className="inline-flex items-center gap-1 text-red-400">
                                <AlertTriangle className="w-3.5 h-3.5" />
                                Confirmed
                              </span>
                            ) : (
                              <span className="text-amber-300">Not confirmed – manual review needed</span>
                            )}
                          </td>
                          <td className="py-3 px-3">
                            <StatusSelect
                              finding={f}
                              onChange={(status) => void updateFindingReviewStatus(f.id, status)}
                            />
                          </td>
                          <td className="py-3 px-3 text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => askAiAboutFinding(f)}
                                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-cyan-500/40 text-cyan-300 hover:bg-cyan-950/50 whitespace-nowrap"
                              >
                                <Sparkles className="w-3.5 h-3.5" />
                                Ask AI how to fix
                              </button>
                              <CopyTextButton
                                text={formatFindingClipboard(f)}
                                label="Copy"
                                ariaLabel={`Copy details for ${f.title}`}
                              />
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Tested URLs & Heuristic Notes */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5">
              <h3 className="text-sm font-semibold text-white">
                Tested URLs ({testedUrls.length})
              </h3>
              {testedUrls.length === 0 ? (
                <p className="mt-2 text-xs text-slate-400">
                  No parameterized URLs were reported in <span className="font-mono">meta.sqlmap.tested_urls</span>.
                </p>
              ) : (
                <ul className="mt-3 space-y-1.5 font-mono text-xs text-slate-300">
                  {testedUrls.map((u, idx) => (
                    <li
                      key={idx}
                      className="px-3 py-2 rounded-lg border border-slate-800 bg-[#070d19] break-all"
                    >
                      {u}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5">
              <h3 className="text-sm font-semibold text-white">
                Heuristic Notes &amp; Manual Review ({sqlNotes.length})
              </h3>
              {sqlNotes.length === 0 ? (
                <p className="mt-2 text-xs text-slate-400">
                  No heuristic warnings or additional notes recorded by sqlmap.
                </p>
              ) : (
                <ul className="mt-3 space-y-2 text-xs">
                  {sqlNotes.map((note, idx) => (
                    <li
                      key={idx}
                      className="rounded-lg border border-amber-500/35 bg-amber-950/25 p-3 text-amber-100 space-y-1"
                    >
                      <span className="block text-[11px] font-semibold text-amber-400">
                        Not confirmed – manual review needed
                      </span>
                      <p className="leading-relaxed">{note}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
