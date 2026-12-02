import { useEffect, useRef } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Database,
  FileBarChart2,
  Loader2,
  Radar,
  ShieldAlert,
  Sparkles,
  Square,
  Terminal,
  XCircle,
} from 'lucide-react';
import type { Finding, ScanRecord, ToolId, ToolStatus } from '../types/scan';
import {
  computeOverallProgress,
  formatDuration,
  TOOL_LABELS,
} from '../utils/security';
import { SeverityBadge } from './SeverityBadge';

interface LiveScanPageProps {
  scan: ScanRecord | null;
  elapsedSeconds: number;
  connectionNotice: string | null;
  onStopScan: () => void;
  onOpenReports: (tool?: ToolId) => void;
  onOpenOverview: () => void;
  onAskAi: (finding: Finding) => void;
  onStartNew: () => void;
}

const TOOL_META: Record<
  ToolId,
  { name: string; icon: typeof ShieldAlert }
> = {
  zap: { name: 'OWASP ZAP', icon: ShieldAlert },
  nmap: { name: 'Nmap', icon: Radar },
  sqlmap: { name: 'sqlmap', icon: Database },
};

function StatusLabel({ status }: { status: ToolStatus }) {
  if (status === 'Running') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-600 dark:text-cyan-400">
        <Loader2 className="w-3.5 h-3.5 animate-spin" />
        Running
      </span>
    );
  }
  if (status === 'Completed') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-600 dark:text-emerald-400">
        <CheckCircle2 className="w-3.5 h-3.5" />
        Completed
      </span>
    );
  }
  if (status === 'Failed') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-600 dark:text-red-400">
        <XCircle className="w-3.5 h-3.5" />
        Failed
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400">
      <Clock className="w-3.5 h-3.5" />
      Queued
    </span>
  );
}

function LogConsole({ logs }: { logs: string[] }) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (el) {
      el.scrollTop = el.scrollHeight;
    }
  }, [logs.length]);

  return (
    <div
      ref={containerRef}
      className="mt-3 h-40 overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-300 space-y-1.5"
    >
      {logs.length === 0 ? (
        <div className="text-slate-500">Waiting for worker telemetry...</div>
      ) : (
        logs.map((line, idx) => (
          <div key={idx} className="break-words">
            <span className="text-slate-500 mr-2 select-none tabular-nums">
              {String(idx + 1).padStart(2, '0')}
            </span>
            <span>{line}</span>
          </div>
        ))
      )}
    </div>
  );
}

export function LiveScanPage({
  scan,
  elapsedSeconds,
  connectionNotice,
  onStopScan,
  onOpenReports,
  onOpenOverview,
  onAskAi,
  onStartNew,
}: LiveScanPageProps) {
  if (!scan) {
    return (
      <div className="max-w-2xl mx-auto py-16 text-center rounded-xl border border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/70 p-8">
        <Terminal className="w-10 h-10 mx-auto text-slate-400" />
        <h2 className="mt-4 text-lg font-semibold text-slate-900 dark:text-white">
          No active scan session
        </h2>
        <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
          Start a new authorized assessment to watch live progress logs and findings stream in real time.
        </p>
        <button
          type="button"
          onClick={onStartNew}
          className="mt-5 inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors"
        >
          Configure New Scan
          <ArrowRight className="w-4 h-4" />
        </button>
      </div>
    );
  }

  const overallProgress = computeOverallProgress(scan);
  const isRunning = scan.status === 'Running';
  const orderedTools: ToolId[] = ['zap', 'nmap', 'sqlmap'];

  return (
    <div className="space-y-6">
      {/* Top Progress Header */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 backdrop-blur-md p-5 sm:p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
              <span className="font-semibold text-slate-700 dark:text-slate-200">
                {scan.client}
              </span>
              <span aria-hidden="true">·</span>
              <span>Tester: {scan.tester}</span>
              <span aria-hidden="true">·</span>
              <span>{scan.mode === 'full' ? 'Full active scan' : 'Safe passive scan'}</span>
              {scan.isDemo && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="text-cyan-600 dark:text-cyan-400 font-medium">Demo mode</span>
                </>
              )}
            </div>
            <h1 className="mt-1.5 text-lg sm:text-xl font-bold font-mono text-slate-900 dark:text-white truncate">
              {scan.url}
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <div className="flex items-center gap-2 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 text-sm font-mono tabular-nums text-slate-800 dark:text-slate-200">
              <Clock className="w-4 h-4 text-cyan-500" />
              <span>{formatDuration(isRunning ? elapsedSeconds : scan.durationSeconds)}</span>
            </div>

            {isRunning ? (
              <button
                type="button"
                onClick={onStopScan}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold text-white bg-red-600 hover:bg-red-700 transition-colors whitespace-nowrap"
              >
                <Square className="w-3.5 h-3.5 fill-current" />
                Stop Scan
              </button>
            ) : (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onOpenOverview}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                >
                  Overview
                </button>
                <button
                  type="button"
                  onClick={() => onOpenReports()}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors whitespace-nowrap"
                >
                  <FileBarChart2 className="w-4 h-4" />
                  View 3 Reports
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Overall Progress Bar */}
        <div className="mt-5">
          <div className="flex items-center justify-between text-xs mb-1.5">
            <span className="font-medium text-slate-700 dark:text-slate-300">
              {isRunning
                ? 'Assessment in progress across selected modules'
                : scan.status === 'Stopped'
                  ? 'Scan stopped by operator'
                  : scan.status === 'Failed'
                    ? 'Scan finished with errors'
                    : 'All modules completed'}
            </span>
            <span className="font-mono font-semibold tabular-nums text-cyan-700 dark:text-cyan-400">
              {overallProgress}%
            </span>
          </div>
          <div className="h-2.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
            <div
              className={`h-full rounded-full transition-all duration-300 ${
                scan.status === 'Stopped'
                  ? 'bg-amber-500'
                  : scan.status === 'Failed'
                    ? 'bg-red-500'
                    : 'bg-cyan-500'
              }`}
              style={{ width: `${overallProgress}%` }}
            />
          </div>
        </div>

        {connectionNotice && (
          <div
            role="status"
            className="mt-4 flex items-center gap-2 rounded-lg border border-amber-300 dark:border-amber-500/40 bg-amber-50 dark:bg-amber-950/30 px-3.5 py-2 text-xs text-amber-900 dark:text-amber-200"
          >
            <AlertTriangle className="w-4 h-4 shrink-0 text-amber-500" />
            <span>{connectionNotice}</span>
          </div>
        )}
      </div>

      {/* Three Tool Cards Side by Side */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {orderedTools.map((toolId) => {
          const state = scan.toolStates[toolId];
          const meta = TOOL_META[toolId];
          const Icon = meta.icon;
          const toolFindingCount = scan.findings.filter((f) => f.tool === toolId).length;

          return (
            <div
              key={toolId}
              className={`rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 backdrop-blur-md p-4 flex flex-col ${
                !state.enabled ? 'opacity-60' : ''
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <Icon className="w-4 h-4 text-cyan-600 dark:text-cyan-400 shrink-0" />
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-white truncate">
                    {meta.name}
                  </h2>
                </div>
                {state.enabled ? (
                  <StatusLabel status={state.status} />
                ) : (
                  <span className="text-xs text-slate-500">Skipped</span>
                )}
              </div>

              <div className="mt-3 flex items-center justify-between text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                <span>
                  {toolFindingCount} {toolFindingCount === 1 ? 'finding' : 'findings'} detected
                </span>
                <span className="font-mono font-medium text-slate-700 dark:text-slate-300">
                  {state.enabled ? `${state.progress}%` : '—'}
                </span>
              </div>

              <div className="mt-1.5 h-1.5 w-full rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    state.status === 'Failed'
                      ? 'bg-red-500'
                      : state.status === 'Completed'
                        ? 'bg-emerald-500'
                        : 'bg-cyan-500'
                  }`}
                  style={{ width: `${state.enabled ? state.progress : 0}%` }}
                />
              </div>

              <LogConsole logs={state.logs} />

              {!isRunning && state.enabled && (
                <button
                  type="button"
                  onClick={() => onOpenReports(toolId)}
                  className="mt-3 text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:underline self-start"
                >
                  Open {meta.name} Report →
                </button>
              )}
            </div>
          );
        })}
      </div>

      {/* Real-Time Findings Stream */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 backdrop-blur-md overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Live Findings Feed
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Issues appear below as OWASP ZAP, Nmap, and sqlmap report discoveries.
            </p>
          </div>
          <span className="text-xs font-mono font-semibold tabular-nums text-slate-700 dark:text-slate-300">
            {scan.findings.length} total
          </span>
        </div>

        {scan.findings.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            {isRunning
              ? 'Waiting for first finding from active scanners...'
              : 'No vulnerabilities were reported during this scan.'}
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800/80">
            {[...scan.findings].reverse().map((finding) => (
              <div
                key={finding.id}
                className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-slate-50 dark:hover:bg-slate-800/35 transition-colors"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={finding.severity} size="xs" />
                    <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
                      {TOOL_LABELS[finding.tool]}
                    </span>
                    <span aria-hidden="true" className="text-slate-400">
                      ·
                    </span>
                    <span className="text-xs font-mono text-slate-600 dark:text-slate-400 truncate max-w-md">
                      {finding.location}
                    </span>
                  </div>
                  <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                    {finding.title}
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
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
