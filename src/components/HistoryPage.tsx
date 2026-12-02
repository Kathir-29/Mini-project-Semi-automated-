import { useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  GitCompareArrows,
  History,
  PlusCircle,
  Trash2,
  X,
} from 'lucide-react';
import type { ScanComparison, ScanRecord } from '../types/scan';
import {
  calculateSecurityScore,
  compareScans,
  countBySeverity,
  formatDateShort,
  TOOL_LABELS,
} from '../utils/security';
import { ConfirmDialog } from './ConfirmDialog';
import { SeverityBadge } from './SeverityBadge';

interface HistoryPageProps {
  scans: ScanRecord[];
  activeScanId: string | null;
  onOpenScan: (scanId: string) => void;
  onDeleteScan: (scanId: string) => void;
  onStartNew: () => void;
}

export function HistoryPage({
  scans,
  activeScanId,
  onOpenScan,
  onDeleteScan,
  onStartNew,
}: HistoryPageProps) {
  const [pendingDelete, setPendingDelete] = useState<ScanRecord | null>(null);
  const [comparison, setComparison] = useState<ScanComparison | null>(null);

  const handleCompareWithPrevious = (index: number) => {
    const current = scans[index];
    const previous = scans[index + 1];
    if (!current || !previous) return;
    setComparison(compareScans(current, previous));
  };

  if (scans.length === 0) {
    return (
      <div className="max-w-2xl mx-auto py-16 text-center rounded-xl border border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/70 p-8">
        <History className="w-10 h-10 mx-auto text-slate-400" />
        <h2 className="mt-4 text-lg font-semibold text-slate-900 dark:text-white">
          No scan history saved
        </h2>
        <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
          Completed assessments are automatically stored in your browser so you can reopen reports or compare posture over time.
        </p>
        <button
          type="button"
          onClick={onStartNew}
          className="mt-5 inline-flex items-center gap-2 px-5 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors"
        >
          Start First Scan
          <ArrowRight className="w-4 h-4" />
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white">
            Scan History
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Reopen past assessments, compare posture against previous runs, or remove old records.
          </p>
        </div>
        <button
          type="button"
          onClick={onStartNew}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
        >
          <PlusCircle className="w-4 h-4" />
          New Scan
        </button>
      </div>

      {/* Inline Comparison Drawer */}
      {comparison && (
        <div className="rounded-xl border border-cyan-500/40 bg-white/95 dark:bg-slate-900/90 p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Scan Comparison: {comparison.currentScan.client}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Comparing {formatDateShort(comparison.currentScan.startedAt)} against previous run on{' '}
                {formatDateShort(comparison.previousScan.startedAt)}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setComparison(null)}
              aria-label="Close scan comparison"
              className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 bg-slate-50/70 dark:bg-slate-950/50">
              <span className="text-xs text-slate-500 dark:text-slate-400">Risk Score Change</span>
              <p
                className={`mt-1 text-xl font-bold font-mono tabular-nums ${
                  comparison.scoreDelta > 0
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : comparison.scoreDelta < 0
                      ? 'text-red-600 dark:text-red-400'
                      : 'text-slate-700 dark:text-slate-300'
                }`}
              >
                {comparison.scoreDelta > 0 ? `+${comparison.scoreDelta}` : comparison.scoreDelta} pts
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 bg-slate-50/70 dark:bg-slate-950/50">
              <span className="text-xs text-emerald-700 dark:text-emerald-400">Resolved Issues</span>
              <p className="mt-1 text-xl font-bold font-mono tabular-nums text-emerald-600 dark:text-emerald-400">
                {comparison.resolvedFindings.length}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 bg-slate-50/70 dark:bg-slate-950/50">
              <span className="text-xs text-red-700 dark:text-red-400">New Issues</span>
              <p className="mt-1 text-xl font-bold font-mono tabular-nums text-red-600 dark:text-red-400">
                {comparison.newFindings.length}
              </p>
            </div>
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 p-3.5 bg-slate-50/70 dark:bg-slate-950/50">
              <span className="text-xs text-slate-500 dark:text-slate-400">Unchanged Issues</span>
              <p className="mt-1 text-xl font-bold font-mono tabular-nums text-slate-800 dark:text-slate-200">
                {comparison.persistingFindings.length}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-1">
            <div>
              <h3 className="text-xs font-semibold text-emerald-700 dark:text-emerald-400 mb-2">
                Resolved Since Previous Scan ({comparison.resolvedFindings.length})
              </h3>
              {comparison.resolvedFindings.length === 0 ? (
                <p className="text-xs text-slate-500">No findings were resolved between these runs.</p>
              ) : (
                <ul className="space-y-1.5">
                  {comparison.resolvedFindings.map((f) => (
                    <li
                      key={f.id}
                      className="text-xs flex items-center gap-2 text-slate-700 dark:text-slate-300"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                      <SeverityBadge severity={f.severity} size="xs" />
                      <span className="truncate">{f.title}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <h3 className="text-xs font-semibold text-red-700 dark:text-red-400 mb-2">
                Newly Introduced Findings ({comparison.newFindings.length})
              </h3>
              {comparison.newFindings.length === 0 ? (
                <p className="text-xs text-slate-500">No newly introduced vulnerabilities detected.</p>
              ) : (
                <ul className="space-y-1.5">
                  {comparison.newFindings.map((f) => (
                    <li
                      key={f.id}
                      className="text-xs flex items-center gap-2 text-slate-700 dark:text-slate-300"
                    >
                      <SeverityBadge severity={f.severity} size="xs" />
                      <span className="text-slate-500">{TOOL_LABELS[f.tool]}</span>
                      <span className="truncate">{f.title}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </div>
      )}

      {/* History Table */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400 bg-slate-50/80 dark:bg-slate-950/40">
                <th className="py-3 px-4 font-medium">Client &amp; Target URL</th>
                <th className="py-3 px-4 font-medium">Date</th>
                <th className="py-3 px-4 font-medium">Risk Score</th>
                <th className="py-3 px-4 font-medium">Issue Breakdown</th>
                <th className="py-3 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
              {scans.map((scan, index) => {
                const { score, grade } = calculateSecurityScore(scan.findings);
                const counts = countBySeverity(scan.findings);
                const isSelected = scan.id === activeScanId;
                const hasPrevious = index < scans.length - 1;

                return (
                  <tr
                    key={scan.id}
                    className={`transition-colors ${
                      isSelected
                        ? 'bg-cyan-50/50 dark:bg-cyan-950/20'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/35'
                    }`}
                  >
                    <td className="py-3.5 px-4">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-900 dark:text-white">
                          {scan.client}
                        </span>
                        {isSelected && (
                          <span className="text-[11px] font-medium text-cyan-700 dark:text-cyan-400">
                            · Active
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 text-xs font-mono text-slate-500 dark:text-slate-400 truncate max-w-sm">
                        {scan.url}
                      </div>
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap tabular-nums">
                      {formatDateShort(scan.startedAt)}
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <span className="font-mono font-bold tabular-nums text-slate-900 dark:text-white">
                        {score}/100
                      </span>
                      <span className="ml-1.5 text-xs font-semibold text-slate-500 dark:text-slate-400">
                        (Grade {grade})
                      </span>
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <div className="flex items-center gap-2 text-xs font-mono tabular-nums">
                        <span className="text-red-700 dark:text-red-400 font-semibold">
                          {counts.Critical}C
                        </span>
                        <span className="text-red-600 dark:text-red-400">{counts.High}H</span>
                        <span className="text-orange-600 dark:text-orange-400">
                          {counts.Medium}M
                        </span>
                        <span className="text-amber-600 dark:text-amber-400">{counts.Low}L</span>
                        <span className="text-slate-500">{counts.Info}I</span>
                      </div>
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => onOpenScan(scan.id)}
                          aria-label={`Open scan for ${scan.client}`}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                        >
                          <ExternalLink className="w-3.5 h-3.5" />
                          Open
                        </button>
                        {hasPrevious && (
                          <button
                            type="button"
                            onClick={() => handleCompareWithPrevious(index)}
                            aria-label={`Compare ${scan.client} scan with previous`}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border border-cyan-500/40 text-cyan-700 dark:text-cyan-300 hover:bg-cyan-50 dark:hover:bg-cyan-950/50 transition-colors"
                          >
                            <GitCompareArrows className="w-3.5 h-3.5" />
                            Compare
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => setPendingDelete(scan)}
                          aria-label={`Delete scan for ${scan.client}`}
                          className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 transition-colors"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(pendingDelete)}
        title="Delete scan record?"
        description={
          pendingDelete
            ? `Permanently remove the assessment for ${pendingDelete.client} (${pendingDelete.url}) from local history? This cannot be undone.`
            : ''
        }
        confirmLabel="Delete Scan"
        onCancel={() => setPendingDelete(null)}
        onConfirm={() => {
          if (pendingDelete) {
            onDeleteScan(pendingDelete.id);
            if (
              comparison &&
              (comparison.currentScan.id === pendingDelete.id ||
                comparison.previousScan.id === pendingDelete.id)
            ) {
              setComparison(null);
            }
          }
          setPendingDelete(null);
        }}
      />
    </div>
  );
}
