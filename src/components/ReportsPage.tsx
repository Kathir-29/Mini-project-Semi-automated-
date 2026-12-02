import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowDownUp,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  FileDown,
  Radar,
  Search,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import type { Finding, ScanRecord, Severity, ToolId } from '../types/scan';
import {
  countBySeverity,
  extractNmapPortDetail,
  extractSqlmapDetail,
  filterAndSortFindings,
  formatDateShort,
  SEVERITY_ORDER,
  SortDirection,
  SortField,
  TOOL_LABELS,
} from '../utils/security';
import { PrintableReport } from './PrintableReport';
import { SEVERITY_HEX, SeverityBadge } from './SeverityBadge';

interface ReportsPageProps {
  scan: ScanRecord | null;
  activeTab: ToolId;
  onChangeTab: (tool: ToolId) => void;
  isDark: boolean;
  onAskAi: (finding: Finding) => void;
  onStartNew: () => void;
  onNotify: (type: 'success' | 'info', title: string, description?: string) => void;
}

const REPORT_TABS: Array<{ id: ToolId; label: string; icon: typeof Radar }> = [
  { id: 'nmap', label: 'Nmap Report', icon: Radar },
  { id: 'zap', label: 'ZAP Report', icon: ShieldAlert },
  { id: 'sqlmap', label: 'sqlmap Report', icon: Database },
];

export function ReportsPage({
  scan,
  activeTab,
  onChangeTab,
  isDark,
  onAskAi,
  onStartNew,
  onNotify,
}: ReportsPageProps) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'All'>('All');
  const [sortField, setSortField] = useState<SortField>('severity');
  const [sortDirection, setSortDirection] = useState<SortDirection>('desc');
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const toolFindings = useMemo(() => {
    if (!scan) return [];
    return scan.findings.filter((f) => f.tool === activeTab);
  }, [scan, activeTab]);

  const counts = useMemo(() => countBySeverity(toolFindings), [toolFindings]);

  const filteredFindings = useMemo(
    () =>
      filterAndSortFindings(toolFindings, {
        search,
        severity: severityFilter,
        sortField,
        sortDirection,
      }),
    [toolFindings, search, severityFilter, sortField, sortDirection]
  );

  if (!scan) {
    return (
      <div className="max-w-2xl mx-auto py-16 text-center rounded-xl border border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/70 p-8">
        <ShieldAlert className="w-10 h-10 mx-auto text-slate-400" />
        <h2 className="mt-4 text-lg font-semibold text-slate-900 dark:text-white">
          No reports available yet
        </h2>
        <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
          Run a scan to generate dedicated Nmap, OWASP ZAP, and sqlmap security reports with PDF export.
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

  const pieData = SEVERITY_ORDER.map((sev) => ({
    name: sev,
    value: counts[sev],
    color: SEVERITY_HEX[sev],
  })).filter((d) => d.value > 0);

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDirection((prev) => (prev === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortField(field);
      setSortDirection(field === 'severity' ? 'desc' : 'asc');
    }
  };

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handlePrintPdf = () => {
    onNotify(
      'info',
      `Preparing ${TOOL_LABELS[activeTab]} PDF report`,
      'Choose "Save as PDF" in your browser print dialog.'
    );
    window.setTimeout(() => {
      window.print();
    }, 120);
  };

  // ZAP grouping by OWASP Top 10
  const zapByOwasp = useMemo(() => {
    if (activeTab !== 'zap') return [];
    const map = new Map<string, Finding[]>();
    for (const f of toolFindings) {
      const key = f.owasp || 'General Web Security';
      const arr = map.get(key) ?? [];
      arr.push(f);
      map.set(key, arr);
    }
    return Array.from(map.entries());
  }, [activeTab, toolFindings]);

  // Nmap port rows
  const nmapRows = useMemo(() => {
    if (activeTab !== 'nmap') return [];
    return toolFindings
      .map((f) => ({ finding: f, detail: extractNmapPortDetail(f) }))
      .sort((a, b) => a.detail.port - b.detail.port);
  }, [activeTab, toolFindings]);

  // sqlmap rows
  const sqlmapRows = useMemo(() => {
    if (activeTab !== 'sqlmap') return [];
    return toolFindings.map((f) => ({ finding: f, detail: extractSqlmapDetail(f) }));
  }, [activeTab, toolFindings]);

  const tooltipStyle = {
    backgroundColor: isDark ? '#0f172a' : '#ffffff',
    borderColor: isDark ? '#334155' : '#cbd5e1',
    borderRadius: '0.5rem',
    color: isDark ? '#f8fafc' : '#0f172a',
    fontSize: '12px',
  };

  return (
    <>
      <div className="no-print space-y-6">
        {/* Report Header + Tabs */}
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
              <span className="font-semibold text-slate-700 dark:text-slate-200">{scan.client}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono truncate max-w-md">{scan.url}</span>
              <span aria-hidden="true">·</span>
              <span>{formatDateShort(scan.startedAt)}</span>
            </div>
            <h1 className="mt-1 text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white">
              Scanner Reports
            </h1>
          </div>

          <button
            type="button"
            onClick={handlePrintPdf}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors whitespace-nowrap shrink-0 self-start lg:self-auto"
          >
            <FileDown className="w-4 h-4" />
            Download this report (PDF)
          </button>
        </div>

        {/* 3 Separate Report Tabs */}
        <div
          role="tablist"
          aria-label="Tool reports"
          className="flex flex-wrap items-center gap-1.5 p-1.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-slate-900/75 w-fit"
        >
          {REPORT_TABS.map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            const count = scan.findings.filter((f) => f.tool === tab.id).length;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => {
                  onChangeTab(tab.id);
                  setSearch('');
                  setSeverityFilter('All');
                }}
                className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-white dark:bg-slate-800 text-cyan-700 dark:text-cyan-300 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Icon className="w-4 h-4" />
                <span>{tab.label}</span>
                <span className="font-mono text-xs tabular-nums opacity-75">({count})</span>
              </button>
            );
          })}
        </div>

        {/* Summary Cards + Severity Donut Chart */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-7 grid grid-cols-2 sm:grid-cols-4 gap-3.5">
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 p-4 flex flex-col justify-between">
              <span className="text-xs text-slate-500 dark:text-slate-400">Total Issues</span>
              <span className="mt-3 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">
                {counts.total}
              </span>
            </div>
            <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-white/90 dark:bg-slate-900/75 p-4 flex flex-col justify-between">
              <span className="text-xs text-red-700 dark:text-red-400">Critical / High</span>
              <span className="mt-3 text-2xl font-bold font-mono tabular-nums text-red-700 dark:text-red-400">
                {counts.Critical + counts.High}
              </span>
            </div>
            <div className="rounded-xl border border-orange-200 dark:border-orange-500/30 bg-white/90 dark:bg-slate-900/75 p-4 flex flex-col justify-between">
              <span className="text-xs text-orange-700 dark:text-orange-400">Medium</span>
              <span className="mt-3 text-2xl font-bold font-mono tabular-nums text-orange-600 dark:text-orange-400">
                {counts.Medium}
              </span>
            </div>
            <div className="rounded-xl border border-sky-200 dark:border-sky-500/30 bg-white/90 dark:bg-slate-900/75 p-4 flex flex-col justify-between">
              <span className="text-xs text-sky-700 dark:text-sky-400">Low / Info</span>
              <span className="mt-3 text-2xl font-bold font-mono tabular-nums text-sky-700 dark:text-sky-400">
                {counts.Low + counts.Info}
              </span>
            </div>
          </div>

          <div className="lg:col-span-5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 p-4 flex items-center gap-4">
            <div className="w-32 h-32 shrink-0">
              {pieData.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={pieData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={32}
                      outerRadius={54}
                      paddingAngle={2}
                    >
                      {pieData.map((entry) => (
                        <Cell key={entry.name} fill={entry.color} stroke="none" />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={tooltipStyle} />
                  </PieChart>
                </ResponsiveContainer>
              ) : (
                <div className="w-full h-full flex items-center justify-center text-xs text-slate-400">
                  No issues
                </div>
              )}
            </div>
            <div className="flex-1 min-w-0 space-y-1.5">
              <h2 className="text-xs font-semibold text-slate-900 dark:text-white">
                {TOOL_LABELS[activeTab]} Severity Mix
              </h2>
              {SEVERITY_ORDER.map((sev) => (
                <div key={sev} className="flex items-center justify-between text-xs">
                  <span className="flex items-center gap-2 text-slate-600 dark:text-slate-400">
                    <span
                      className="w-2.5 h-2.5 rounded-xs shrink-0"
                      style={{ backgroundColor: SEVERITY_HEX[sev] }}
                    />
                    {sev}
                  </span>
                  <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-200">
                    {counts[sev]}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Tool-Specific Dedicated Analysis View */}
        {activeTab === 'nmap' && (
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                  Discovered Network Ports &amp; Services
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Risky exposures such as public databases, FTP, or Telnet are highlighted below.
                </p>
              </div>
              <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                {nmapRows.length} ports
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 bg-slate-50/80 dark:bg-slate-950/40">
                    <th className="py-2.5 px-4 font-medium">Port</th>
                    <th className="py-2.5 px-4 font-medium">Protocol</th>
                    <th className="py-2.5 px-4 font-medium">State</th>
                    <th className="py-2.5 px-4 font-medium">Service</th>
                    <th className="py-2.5 px-4 font-medium">Version</th>
                    <th className="py-2.5 px-4 font-medium">Risk Assessment</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                  {nmapRows.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-6 px-4 text-center text-xs text-slate-500">
                        No open ports recorded in this Nmap report.
                      </td>
                    </tr>
                  ) : (
                    nmapRows.map(({ finding, detail }) => (
                      <tr
                        key={`port-${finding.id}`}
                        className={
                          detail.risky
                            ? 'bg-red-50/70 dark:bg-red-950/20'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/30'
                        }
                      >
                        <td className="py-3 px-4 font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                          {detail.port || '—'}
                        </td>
                        <td className="py-3 px-4 font-mono text-xs uppercase text-slate-600 dark:text-slate-400">
                          {detail.protocol}
                        </td>
                        <td className="py-3 px-4 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                          {detail.state}
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-800 dark:text-slate-200">
                          {detail.service}
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-600 dark:text-slate-300">
                          {detail.version}
                        </td>
                        <td className="py-3 px-4 text-xs">
                          {detail.risky ? (
                            <span className="inline-flex items-center gap-1.5 font-semibold text-red-700 dark:text-red-400">
                              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                              {detail.riskReason || 'High-risk exposed service'}
                            </span>
                          ) : (
                            <span className="text-slate-500 dark:text-slate-400">
                              Standard surface
                            </span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === 'zap' && (
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 p-5 space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                OWASP Top 10 &amp; Risk Grouping
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Web application alerts grouped by OWASP category with affected endpoints.
              </p>
            </div>
            {zapByOwasp.length === 0 ? (
              <p className="text-xs text-slate-500 py-4">No ZAP alerts recorded for this scan.</p>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {zapByOwasp.map(([category, alerts]) => (
                  <div
                    key={category}
                    className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-4 space-y-3"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-xs font-semibold text-slate-900 dark:text-white">
                        {category}
                      </h3>
                      <span className="text-xs font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {alerts.length} {alerts.length === 1 ? 'alert' : 'alerts'}
                      </span>
                    </div>
                    <div className="space-y-2.5">
                      {alerts.map((alert) => (
                        <div
                          key={alert.id}
                          className="pt-2 border-t border-slate-200/80 dark:border-slate-800/80 first:border-t-0 first:pt-0"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-medium text-slate-800 dark:text-slate-200">
                              {alert.title}
                            </span>
                            <SeverityBadge severity={alert.severity} size="xs" />
                          </div>
                          <div className="mt-1 space-y-0.5">
                            {(alert.affectedUrls && alert.affectedUrls.length > 0
                              ? alert.affectedUrls
                              : [alert.location]
                            ).map((u, idx) => (
                              <p
                                key={idx}
                                className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate"
                              >
                                {u}
                              </p>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeTab === 'sqlmap' && (
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                SQL Injection Parameter Matrix
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Evaluated input parameters, injection vector types, detected database engines, and confirmation status.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 bg-slate-50/80 dark:bg-slate-950/40">
                    <th className="py-2.5 px-4 font-medium">Parameter</th>
                    <th className="py-2.5 px-4 font-medium">Injection Type</th>
                    <th className="py-2.5 px-4 font-medium">DBMS Detected</th>
                    <th className="py-2.5 px-4 font-medium">Tested URL</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                  {sqlmapRows.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="py-6 px-4 text-center text-xs text-slate-500">
                        No SQL injection findings recorded in this sqlmap report.
                      </td>
                    </tr>
                  ) : (
                    sqlmapRows.map(({ finding, detail }) => (
                      <tr
                        key={`sql-${finding.id}`}
                        className={
                          detail.confirmed
                            ? 'bg-red-50/70 dark:bg-red-950/20'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/30'
                        }
                      >
                        <td className="py-3 px-4 font-mono font-semibold text-slate-900 dark:text-white">
                          {detail.parameter}
                        </td>
                        <td className="py-3 px-4 text-xs text-slate-700 dark:text-slate-300">
                          {detail.injectionType}
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-700 dark:text-slate-300">
                          {detail.dbms}
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-600 dark:text-slate-400 max-w-xs truncate">
                          {detail.testedUrl}
                        </td>
                        <td className="py-3 px-4 text-xs font-semibold">
                          {detail.confirmed ? (
                            <span className="inline-flex items-center gap-1.5 text-red-700 dark:text-red-400">
                              <AlertTriangle className="w-3.5 h-3.5" />
                              Confirmed
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              Not Confirmed (Heuristic)
                            </span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* Searchable, Sortable, Filterable Findings Table */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 overflow-hidden">
          <div className="p-4 sm:p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="relative flex-1 max-w-md">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                aria-label="Search findings"
                placeholder="Search findings by title, location, or evidence..."
                className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/80 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(['All', ...SEVERITY_ORDER] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`px-2.5 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap ${
                    severityFilter === sev
                      ? 'bg-cyan-600 text-white'
                      : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-slate-700'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 bg-slate-50/80 dark:bg-slate-950/40">
                  <th className="py-2.5 pl-4 pr-2 w-8">
                    <span className="sr-only">Expand</span>
                  </th>
                  <th className="py-2.5 px-3 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort('severity')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white"
                    >
                      Severity
                      <ArrowDownUp className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-3 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort('title')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white"
                    >
                      Finding
                      <ArrowDownUp className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-3 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort('location')}
                      className="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white"
                    >
                      Location
                      <ArrowDownUp className="w-3 h-3" />
                    </button>
                  </th>
                  <th className="py-2.5 px-3 font-medium hidden xl:table-cell">Evidence</th>
                  <th className="py-2.5 px-4 font-medium text-right">Remediation AI</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
                {filteredFindings.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-10 px-4 text-center text-sm text-slate-500">
                      No findings match your current search or severity filter.
                    </td>
                  </tr>
                ) : (
                  filteredFindings.map((finding) => {
                    const isOpen = Boolean(expandedIds[finding.id]);
                    return (
                      <React.Fragment key={finding.id}>
                        <tr className="hover:bg-slate-50 dark:hover:bg-slate-800/35 transition-colors">
                          <td className="py-3 pl-4 pr-2 align-top">
                            <button
                              type="button"
                              onClick={() => toggleExpand(finding.id)}
                              aria-expanded={isOpen}
                              aria-label={`Toggle details for ${finding.title}`}
                              className="p-1 rounded text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-200/70 dark:hover:bg-slate-700/70 transition-colors"
                            >
                              {isOpen ? (
                                <ChevronDown className="w-4 h-4" />
                              ) : (
                                <ChevronRight className="w-4 h-4" />
                              )}
                            </button>
                          </td>
                          <td className="py-3 px-3 align-top">
                            <SeverityBadge severity={finding.severity} />
                          </td>
                          <td className="py-3 px-3 align-top max-w-sm">
                            <button
                              type="button"
                              onClick={() => toggleExpand(finding.id)}
                              className="text-left font-medium text-slate-900 dark:text-slate-100 hover:text-cyan-700 dark:hover:text-cyan-300 transition-colors"
                            >
                              {finding.title}
                            </button>
                            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 line-clamp-2">
                              {finding.description}
                            </p>
                          </td>
                          <td className="py-3 px-3 align-top font-mono text-xs text-slate-700 dark:text-slate-300 max-w-xs break-all">
                            {finding.location}
                          </td>
                          <td className="py-3 px-3 align-top hidden xl:table-cell font-mono text-xs text-slate-500 dark:text-slate-400 max-w-xs truncate">
                            {finding.evidence}
                          </td>
                          <td className="py-3 px-4 align-top text-right">
                            <button
                              type="button"
                              onClick={() => onAskAi(finding)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-cyan-500/40 text-cyan-700 dark:text-cyan-300 hover:bg-cyan-50 dark:hover:bg-cyan-950/50 transition-colors whitespace-nowrap"
                            >
                              <Sparkles className="w-3.5 h-3.5" />
                              Ask AI how to fix
                            </button>
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="bg-slate-50/90 dark:bg-slate-950/60">
                            <td colSpan={6} className="px-6 py-5">
                              <div className="grid grid-cols-1 md:grid-cols-2 gap-5 text-sm">
                                <div className="space-y-3">
                                  <div>
                                    <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                                      What it is
                                    </h4>
                                    <p className="mt-1 text-sm text-slate-800 dark:text-slate-200 leading-relaxed">
                                      {finding.description}
                                    </p>
                                  </div>
                                  <div>
                                    <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                                      Business Risk
                                    </h4>
                                    <p className="mt-1 text-sm text-slate-800 dark:text-slate-200 leading-relaxed">
                                      {finding.businessRisk ||
                                        'Unaddressed security findings increase exposure to unauthorized access or service disruption.'}
                                    </p>
                                  </div>
                                </div>

                                <div className="space-y-3">
                                  <div>
                                    <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                                      Observed Evidence ({finding.owasp})
                                    </h4>
                                    <pre className="mt-1 p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 text-cyan-200 font-mono text-xs whitespace-pre-wrap break-all">
                                      {finding.evidence}
                                    </pre>
                                  </div>
                                  <div>
                                    <h4 className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                                      Recommended Fix
                                    </h4>
                                    <p className="mt-1 text-sm text-slate-800 dark:text-slate-200 leading-relaxed">
                                      {finding.remediation}
                                    </p>
                                  </div>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Print-Only PDF Report Layout */}
      <PrintableReport scan={scan} tool={activeTab} findings={toolFindings} />
    </>
  );
}
