import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  Database,
  Loader2,
  Radar,
  ShieldAlert,
  Sparkles,
  Square,
  Terminal,
  XCircle,
} from 'lucide-react';
import { useAppContext } from '../context/AppContext';
import type { ToolId, ToolRunStatus } from '../types';
import { TOOL_LABELS } from '../utils/security';
import { ConfirmDialog } from './ConfirmDialog';
import { SeverityBadge } from './SeverityBadge';

const TOOL_ICONS: Record<ToolId, typeof Radar> = {
  nmap: Radar,
  zap: ShieldAlert,
  sqlmap: Database,
};

function ToolStatusBadge({ status }: { status: ToolRunStatus }) {
  if (status === 'running') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-400">
        <Loader2 className="w-3.5 h-3.5 animate-spin" />
        Running
      </span>
    );
  }
  if (status === 'completed') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400">
        <CheckCircle2 className="w-3.5 h-3.5" />
        Completed
      </span>
    );
  }
  if (status === 'failed') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-400">
        <XCircle className="w-3.5 h-3.5" />
        Failed
      </span>
    );
  }
  if (status === 'stopped') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400">
        <AlertTriangle className="w-3.5 h-3.5" />
        Stopped
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400">
      <Clock className="w-3.5 h-3.5" />
      Queued
    </span>
  );
}

function LogConsole({ logs }: { logs: string[] }) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const el = ref.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [logs.length]);

  return (
    <div
      ref={ref}
      className="mt-3 h-48 overflow-y-auto rounded-lg border border-slate-800 bg-[#060b16] p-3 font-mono text-[11px] leading-relaxed text-slate-300 space-y-1"
    >
      {logs.length === 0 ? (
        <div className="text-slate-500">Waiting for real log lines from backend...</div>
      ) : (
        logs.map((line, i) => (
          <div key={i} className="break-words">
            <span className="text-slate-600 mr-2 select-none tabular-nums">
              {String(i + 1).padStart(3, '0')}
            </span>
            <span>{line}</span>
          </div>
        ))
      )}
    </div>
  );
}

export function LiveScanPage() {
  const { liveScan, stopLiveScan, askAiAboutFinding, navigate } = useAppContext();
  const [confirmStopOpen, setConfirmStopOpen] = useState(false);

  if (!liveScan) {
    return (
      <div className="max-w-xl mx-auto my-12 text-center rounded-xl border border-slate-800 bg-[#0d1629]/90 p-8">
        <Terminal className="w-10 h-10 mx-auto text-slate-500" />
        <h2 className="mt-4 text-lg font-semibold text-white">
          No scan yet – start one from New Scan
        </h2>
        <p className="mt-1.5 text-sm text-slate-400">
          When you start a scan against your FastAPI backend, real-time EventSource progress, logs, and findings stream here.
        </p>
        <button
          type="button"
          onClick={() => navigate('/new-scan')}
          className="mt-5 inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors"
        >
          Start New Scan
          <ArrowRight className="w-4 h-4" />
        </button>
      </div>
    );
  }

  const selectedTools = liveScan.request.tools;
  const isRunning = liveScan.status === 'running';

  return (
    <div className="space-y-6">
      {/* Header Bar */}
      <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-400">
            <span className="font-semibold text-slate-200">{liveScan.request.client}</span>
            <span aria-hidden="true">·</span>
            <span>Tester: {liveScan.request.tester}</span>
            <span aria-hidden="true">·</span>
            <span>{liveScan.request.mode === 'full' ? 'Full (active)' : 'Safe (passive)'}</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">Scan ID: {liveScan.scanId}</span>
          </div>
          <h1 className="mt-1.5 text-lg sm:text-xl font-bold font-mono text-white truncate">
            {liveScan.request.url}
          </h1>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          {isRunning ? (
            <button
              type="button"
              onClick={() => setConfirmStopOpen(true)}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold text-white bg-red-600 hover:bg-red-700 transition-colors whitespace-nowrap"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              Stop Scan
            </button>
          ) : (
            <button
              type="button"
              onClick={() => navigate('/overview')}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors whitespace-nowrap"
            >
              Open Overview
              <ArrowRight className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {liveScan.reconnectingMessage && (
        <div
          role="status"
          className="rounded-xl border border-amber-500/40 bg-amber-950/35 px-4 py-3 text-xs text-amber-200 flex items-center gap-2.5"
        >
          <Loader2 className="w-4 h-4 animate-spin text-amber-400 shrink-0" />
          <span>{liveScan.reconnectingMessage}</span>
        </div>
      )}

      {liveScan.streamError && (
        <div
          role="alert"
          className="rounded-xl border border-red-500/40 bg-red-950/35 px-4 py-3 text-xs text-red-200 flex items-center gap-2.5"
        >
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
          <span>{liveScan.streamError}</span>
        </div>
      )}

      {/* One Card per Selected Tool */}
      <div
        className={`grid grid-cols-1 ${
          selectedTools.length === 1
            ? 'lg:grid-cols-1'
            : selectedTools.length === 2
              ? 'lg:grid-cols-2'
              : 'lg:grid-cols-3'
        } gap-4`}
      >
        {selectedTools.map((toolId) => {
          const state = liveScan.tools[toolId];
          const Icon = TOOL_ICONS[toolId];
          return (
            <div
              key={toolId}
              className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-4 flex flex-col"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Icon className="w-4 h-4 text-cyan-400" />
                  <h2 className="text-sm font-semibold text-white">{TOOL_LABELS[toolId]}</h2>
                </div>
                <ToolStatusBadge status={state.status} />
              </div>

              <div className="mt-3 flex items-center justify-between text-xs text-slate-400 tabular-nums">
                <span>{state.logs.length} log lines</span>
                <span className="font-mono font-semibold text-slate-200">{state.progress}%</span>
              </div>

              <div className="mt-1.5 h-2 w-full rounded-full bg-slate-800 overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    state.status === 'failed'
                      ? 'bg-red-500'
                      : state.status === 'completed'
                        ? 'bg-emerald-500'
                        : 'bg-cyan-500'
                  }`}
                  style={{ width: `${state.progress}%` }}
                />
              </div>

              <LogConsole logs={state.logs} />
            </div>
          );
        })}
      </div>

      {/* Live Findings Feed */}
      <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-white">Live Findings Feed</h2>
            <p className="text-xs text-slate-400">
              Findings streamed directly from your backend scanners
            </p>
          </div>
          <span className="text-xs font-mono font-semibold tabular-nums text-slate-300">
            {liveScan.findings.length} total
          </span>
        </div>

        {liveScan.findings.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-400">
            {isRunning
              ? 'Waiting for findings from the backend EventSource stream...'
              : 'No findings reported.'}
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {[...liveScan.findings].reverse().map((finding) => (
              <div
                key={finding.id}
                className="px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-slate-800/35 transition-colors"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={finding.severity} size="xs" />
                    <span className="text-xs text-slate-400">{TOOL_LABELS[finding.tool]}</span>
                    <span aria-hidden="true" className="text-slate-600">
                      ·
                    </span>
                    <span className="text-xs font-mono text-slate-400 truncate max-w-md">
                      {finding.location}
                    </span>
                  </div>
                  <p className="text-sm font-medium text-white">{finding.title}</p>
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
            ))}
          </div>
        )}
      </div>

      <ConfirmDialog
        open={confirmStopOpen}
        title="Stop active scan?"
        description="This sends POST /api/scans/{id}/stop to terminate running tools on your backend. Partial findings will be loaded into Overview."
        confirmLabel="Stop Scan"
        onCancel={() => setConfirmStopOpen(false)}
        onConfirm={() => {
          setConfirmStopOpen(false);
          void stopLiveScan();
        }}
      />
    </div>
  );
}
