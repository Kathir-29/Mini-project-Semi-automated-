import { useCallback, useEffect, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  GitCompareArrows,
  History,
  Loader2,
  RefreshCw,
  X,
} from 'lucide-react';
import { useAppContext } from '../context/AppContext';
import type { ScanComparisonResult, ScanListItem } from '../types';
import { ApiError, getScanDetail, listScans } from '../services/api';
import { DEMO_SCAN_LIST, getDemoScanById } from '../data/demoData';
import { compareTwoScans, formatDateTime, TOOL_LABELS } from '../utils/security';
import { BackendOfflineCard } from './BackendOfflineCard';
import { SeverityBadge } from './SeverityBadge';

export function HistoryPage() {
  const { demoMode, currentScan, loadScanById, navigate, notify } = useAppContext();

  const [scans, setScans] = useState<ScanListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [compareA, setCompareA] = useState<string>('');
  const [compareB, setCompareB] = useState<string>('');
  const [comparing, setComparing] = useState(false);
  const [comparison, setComparison] = useState<ScanComparisonResult | null>(null);

  const fetchHistory = useCallback(async () => {
    setLoading(true);
    setError(null);
    if (demoMode) {
      setScans(DEMO_SCAN_LIST);
      setLoading(false);
      return;
    }
    try {
      const items = await listScans();
      setScans(Array.isArray(items) ? items : []);
    } catch (err) {
      const msg = err instanceof ApiError ? err.detail : 'Failed to load scan history.';
      setError(msg);
      setScans([]);
    } finally {
      setLoading(false);
    }
  }, [demoMode]);

  useEffect(() => {
    void fetchHistory();
  }, [fetchHistory]);

  const handleRunCompare = async () => {
    if (!compareA || !compareB || compareA === compareB) {
      notify('warning', 'Select two different scans to compare');
      return;
    }
    setComparing(true);
    try {
      const [detailA, detailB] = demoMode
        ? [getDemoScanById(compareA), getDemoScanById(compareB)]
        : await Promise.all([getScanDetail(compareA), getScanDetail(compareB)]);

      if (!detailA || !detailB) {
        notify('error', 'Comparison failed', 'One of the selected scans could not be loaded.');
        return;
      }

      const [newer, older] =
        new Date(detailA.created).getTime() >= new Date(detailB.created).getTime()
          ? [detailA, detailB]
          : [detailB, detailA];

      setComparison(compareTwoScans(newer, older));
    } catch (err) {
      const msg = err instanceof ApiError ? err.detail : 'Failed to compare scans.';
      notify('error', 'Comparison failed', msg);
    } finally {
      setComparing(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4 animate-pulse" aria-label="Loading scan history">
        <div className="h-9 w-48 rounded-lg bg-slate-800" />
        <div className="h-64 rounded-xl bg-slate-800/80" />
      </div>
    );
  }

  if (error) {
    return <BackendOfflineCard reason={error} onRetry={() => void fetchHistory()} />;
  }

  if (scans.length === 0) {
    return (
      <div className="max-w-xl mx-auto my-12 text-center rounded-xl border border-slate-800 bg-[#0d1629]/90 p-8">
        <History className="w-10 h-10 mx-auto text-slate-500" />
        <h2 className="mt-4 text-lg font-semibold text-white">
          No scan yet – start one from New Scan
        </h2>
        <p className="mt-1.5 text-sm text-slate-400">
          Completed scans stored on your FastAPI backend will appear here.
        </p>
        <button
          type="button"
          onClick={() => navigate('/new-scan')}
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
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">Scan History</h1>
          <p className="mt-1 text-sm text-slate-400">
            Saved assessments from <span className="font-mono">GET /api/scans</span>
          </p>
        </div>
        <button
          type="button"
          onClick={() => void fetchHistory()}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium border border-slate-700 text-slate-300 hover:bg-slate-800 self-start sm:self-auto"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {/* Compare Two Scans Control */}
      {scans.length >= 2 && (
        <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-4 flex flex-col lg:flex-row lg:items-end gap-3">
          <div className="flex-1 grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="compare-scan-a" className="block text-xs font-medium text-slate-300 mb-1">
                First scan (Baseline / Newer)
              </label>
              <select
                id="compare-scan-a"
                value={compareA}
                onChange={(e) => setCompareA(e.target.value)}
                className="w-full px-3 py-2 text-xs rounded-lg border border-slate-700 bg-slate-950 text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="">Select a scan...</option>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {formatDateTime(s.created)} · {s.request.url} ({s.summary.score}/100)
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="compare-scan-b" className="block text-xs font-medium text-slate-300 mb-1">
                Second scan
              </label>
              <select
                id="compare-scan-b"
                value={compareB}
                onChange={(e) => setCompareB(e.target.value)}
                className="w-full px-3 py-2 text-xs rounded-lg border border-slate-700 bg-slate-950 text-slate-200 focus:outline-none focus:border-cyan-500"
              >
                <option value="">Select a second scan...</option>
                {scans.map((s) => (
                  <option key={s.id} value={s.id}>
                    {formatDateTime(s.created)} · {s.request.url} ({s.summary.score}/100)
                  </option>
                ))}
              </select>
            </div>
          </div>

          <button
            type="button"
            disabled={!compareA || !compareB || compareA === compareB || comparing}
            onClick={() => void handleRunCompare()}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold text-white bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-800 disabled:text-slate-500 transition-colors whitespace-nowrap shrink-0"
          >
            {comparing ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <GitCompareArrows className="w-3.5 h-3.5" />
            )}
            Compare two scans
          </button>
        </div>
      )}

      {/* Comparison Results */}
      {comparison && (
        <div className="rounded-xl border border-cyan-500/40 bg-[#0d1629] p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h2 className="text-base font-semibold text-white">Scan Comparison</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Newer ({formatDateTime(comparison.newerScan.created)}) vs Older ({formatDateTime(comparison.olderScan.created)}) · Matched by tool + title + location
              </p>
            </div>
            <button
              type="button"
              onClick={() => setComparison(null)}
              aria-label="Close comparison"
              className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <span className="text-xs text-slate-400">Score Delta</span>
              <p
                className={`mt-1 text-xl font-bold font-mono tabular-nums ${
                  comparison.scoreDelta > 0
                    ? 'text-emerald-400'
                    : comparison.scoreDelta < 0
                      ? 'text-red-400'
                      : 'text-slate-300'
                }`}
              >
                {comparison.scoreDelta > 0 ? `+${comparison.scoreDelta}` : comparison.scoreDelta}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <span className="text-xs text-red-400">New Findings</span>
              <p className="mt-1 text-xl font-bold font-mono tabular-nums text-red-400">
                {comparison.newFindings.length}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <span className="text-xs text-emerald-400">Fixed Findings</span>
              <p className="mt-1 text-xl font-bold font-mono tabular-nums text-emerald-400">
                {comparison.fixedFindings.length}
              </p>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <span className="text-xs text-slate-400">Still Open</span>
              <p className="mt-1 text-xl font-bold font-mono tabular-nums text-white">
                {comparison.stillOpenFindings.length}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <h3 className="text-xs font-semibold text-red-400 mb-2">
                New ({comparison.newFindings.length})
              </h3>
              {comparison.newFindings.length === 0 ? (
                <p className="text-xs text-slate-500">None</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {comparison.newFindings.map((f) => (
                    <li key={f.id} className="flex items-center gap-2 text-slate-200">
                      <SeverityBadge severity={f.severity} size="xs" />
                      <span className="truncate">{f.title}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <h3 className="text-xs font-semibold text-emerald-400 mb-2">
                Fixed ({comparison.fixedFindings.length})
              </h3>
              {comparison.fixedFindings.length === 0 ? (
                <p className="text-xs text-slate-500">None</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {comparison.fixedFindings.map((f) => (
                    <li key={f.id} className="flex items-center gap-2 text-slate-200">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span className="truncate">{f.title}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div>
              <h3 className="text-xs font-semibold text-slate-300 mb-2">
                Still Open ({comparison.stillOpenFindings.length})
              </h3>
              {comparison.stillOpenFindings.length === 0 ? (
                <p className="text-xs text-slate-500">None</p>
              ) : (
                <ul className="space-y-1.5 text-xs">
                  {comparison.stillOpenFindings.slice(0, 8).map((f) => (
                    <li key={f.id} className="flex items-center gap-2 text-slate-400">
                      <SeverityBadge severity={f.severity} size="xs" />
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
      <div className="rounded-xl border border-slate-800 bg-[#0d1629]/90 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs text-slate-400 bg-slate-950/50">
                <th className="py-3 px-4 font-medium">Date</th>
                <th className="py-3 px-4 font-medium">Target</th>
                <th className="py-3 px-4 font-medium">Mode</th>
                <th className="py-3 px-4 font-medium">Tools</th>
                <th className="py-3 px-4 font-medium">Score / Grade</th>
                <th className="py-3 px-4 font-medium">Status</th>
                <th className="py-3 px-4 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {scans.map((scan) => {
                const isSelected = currentScan?.id === scan.id;
                return (
                  <tr
                    key={scan.id}
                    className={`transition-colors ${
                      isSelected ? 'bg-cyan-950/25' : 'hover:bg-slate-800/35'
                    }`}
                  >
                    <td className="py-3.5 px-4 text-xs text-slate-300 whitespace-nowrap tabular-nums">
                      {formatDateTime(scan.created)}
                    </td>
                    <td className="py-3.5 px-4">
                      <p className="font-mono text-xs text-white truncate max-w-xs">
                        {scan.request.url}
                      </p>
                      <p className="text-[11px] text-slate-400">{scan.request.client}</p>
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-300 capitalize">
                      {scan.request.mode}
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-400 whitespace-nowrap">
                      {scan.request.tools.map((t) => TOOL_LABELS[t]).join(' · ')}
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap font-mono tabular-nums">
                      <span className="font-bold text-white">{scan.summary.score}/100</span>
                      <span className="ml-1.5 text-xs text-cyan-400">Grade {scan.summary.grade}</span>
                    </td>
                    <td className="py-3.5 px-4 text-xs capitalize text-slate-300">
                      {scan.status}
                    </td>
                    <td className="py-3.5 px-4 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => void loadScanById(scan.id, true)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white transition-colors"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        Open
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
