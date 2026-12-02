import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  FileBarChart2,
  History,
  LayoutDashboard,
  Menu,
  MessageSquareCode,
  Moon,
  PlusCircle,
  Settings,
  Shield,
  Sparkles,
  Sun,
  X,
} from 'lucide-react';
import type {
  AppSettings,
  ChatMessage,
  Finding,
  PageId,
  ScanRecord,
  ScanRequestPayload,
  ToastItem,
  ToolId,
} from './types/scan';
import {
  buildDemoSimulationTimeline,
  buildSeedHistory,
  createInitialToolStates,
} from './data/demoData';
import {
  fetchRealBackendScan,
  sendAiChatMessage,
  startRealBackendScan,
  stopRealBackendScan,
  subscribeToScanSSE,
} from './services/scanApi';
import {
  clearAllStorage,
  loadScanHistory,
  loadSettings,
  saveScanHistory,
  saveSettings,
  TOOL_LABELS,
} from './utils/security';
import { AiChatPanel } from './components/AiChatPanel';
import { HistoryPage } from './components/HistoryPage';
import { LiveScanPage } from './components/LiveScanPage';
import { NewScanPage } from './components/NewScanPage';
import { OverviewPage } from './components/OverviewPage';
import { ReportsPage } from './components/ReportsPage';
import { SettingsPage } from './components/SettingsPage';
import { ToastContainer } from './components/ToastContainer';

const NAV_ITEMS: Array<{
  id: PageId;
  label: string;
  icon: typeof Shield;
}> = [
  { id: 'new-scan', label: 'New Scan', icon: PlusCircle },
  { id: 'live-scan', label: 'Live Scan', icon: Activity },
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'reports', label: 'Reports', icon: FileBarChart2 },
  { id: 'ai-chat', label: 'AI Chat', icon: MessageSquareCode },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const PAGE_TITLES: Record<PageId, string> = {
  'new-scan': 'New Scan',
  'live-scan': 'Live Scan',
  overview: 'Overview',
  reports: 'Reports',
  'ai-chat': 'AI Remediation Chat',
  history: 'Scan History',
  settings: 'Settings',
};

export default function App() {
  const [settings, setSettings] = useState<AppSettings>(() => loadSettings());
  const [scans, setScans] = useState<ScanRecord[]>(() => loadScanHistory(buildSeedHistory()));
  const [activePage, setActivePage] = useState<PageId>('new-scan');
  const [activeScanId, setActiveScanId] = useState<string | null>(() => {
    const initial = loadScanHistory(buildSeedHistory());
    return initial[0]?.id ?? null;
  });
  const [liveScan, setLiveScan] = useState<ScanRecord | null>(null);
  const [elapsedSeconds, setElapsedSeconds] = useState(0);
  const [connectionNotice, setConnectionNotice] = useState<string | null>(null);
  const [activeReportTab, setActiveReportTab] = useState<ToolId>('nmap');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  // AI Chat state (shared between floating drawer and full page)
  const [chatDrawerOpen, setChatDrawerOpen] = useState(false);
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);
  const [chatFinding, setChatFinding] = useState<Finding | null>(null);
  const [chatLoading, setChatLoading] = useState(false);
  const [chatError, setChatError] = useState<string | null>(null);

  // Toasts
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  // Active scan timers / subscriptions refs
  const demoTimersRef = useRef<number[]>([]);
  const elapsedTimerRef = useRef<number | null>(null);
  const sseUnsubRef = useRef<(() => void) | null>(null);
  const liveScanRef = useRef<ScanRecord | null>(null);
  liveScanRef.current = liveScan;

  const notify = useCallback(
    (type: ToastItem['type'], title: string, description?: string) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [...prev.slice(-3), { id, type, title, description }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    []
  );

  // Sync Tailwind dark class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (settings.theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    saveSettings(settings);
  }, [settings]);

  // Persist scan history inside try/catch helper
  useEffect(() => {
    saveScanHistory(scans);
  }, [scans]);

  // Clean up timers on unmount
  useEffect(() => {
    return () => {
      for (const t of demoTimersRef.current) window.clearTimeout(t);
      if (elapsedTimerRef.current !== null) window.clearInterval(elapsedTimerRef.current);
      sseUnsubRef.current?.();
    };
  }, []);

  const stopActiveTimers = useCallback(() => {
    for (const t of demoTimersRef.current) window.clearTimeout(t);
    demoTimersRef.current = [];
    if (elapsedTimerRef.current !== null) {
      window.clearInterval(elapsedTimerRef.current);
      elapsedTimerRef.current = null;
    }
    if (sseUnsubRef.current) {
      sseUnsubRef.current();
      sseUnsubRef.current = null;
    }
  }, []);

  const upsertScanInHistory = useCallback((record: ScanRecord) => {
    setScans((prev) => {
      const exists = prev.some((s) => s.id === record.id);
      if (exists) {
        return prev.map((s) => (s.id === record.id ? record : s));
      }
      return [record, ...prev];
    });
  }, []);

  const startElapsedClock = useCallback(() => {
    setElapsedSeconds(0);
    if (elapsedTimerRef.current !== null) window.clearInterval(elapsedTimerRef.current);
    const startTs = Date.now();
    elapsedTimerRef.current = window.setInterval(() => {
      setElapsedSeconds(Math.floor((Date.now() - startTs) / 1000));
    }, 1000);
  }, []);

  const runDemoScan = useCallback(
    (initialScan: ScanRecord) => {
      stopActiveTimers();
      const scanRecord: ScanRecord = { ...initialScan, isDemo: true };
      setLiveScan(scanRecord);
      setActiveScanId(scanRecord.id);
      setActivePage('live-scan');
      setConnectionNotice(null);
      startElapsedClock();

      const timeline = buildDemoSimulationTimeline(
        scanRecord.url,
        scanRecord.tools,
        scanRecord.mode
      );
      const startTs = Date.now();

      for (const step of timeline) {
        const timerId = window.setTimeout(() => {
          setLiveScan((prev) => {
            if (!prev || prev.id !== scanRecord.id || prev.status !== 'Running') return prev;
            const prevTool = prev.toolStates[step.tool];
            const nextToolStates = {
              ...prev.toolStates,
              [step.tool]: {
                ...prevTool,
                status: step.status,
                progress: step.progress,
                logs: [...prevTool.logs, step.log],
              },
            };
            const nextFindings =
              step.finding && !prev.findings.some((f) => f.id === step.finding?.id)
                ? [...prev.findings, step.finding]
                : prev.findings;

            const allDone = prev.tools.every(
              (t) =>
                nextToolStates[t].status === 'Completed' || nextToolStates[t].status === 'Failed'
            );

            const durationSeconds = Math.max(1, Math.round((Date.now() - startTs) / 1000));
            const updated: ScanRecord = {
              ...prev,
              findings: nextFindings,
              toolStates: nextToolStates,
              durationSeconds,
              status: allDone ? 'Completed' : 'Running',
              completedAt: allDone ? new Date().toISOString() : undefined,
            };

            if (allDone) {
              if (elapsedTimerRef.current !== null) {
                window.clearInterval(elapsedTimerRef.current);
                elapsedTimerRef.current = null;
              }
              upsertScanInHistory(updated);
              notify(
                'success',
                'Assessment completed',
                `${updated.findings.length} findings compiled across ${updated.tools.length} scanner reports.`
              );
            }
            return updated;
          });
        }, step.delayMs);
        demoTimersRef.current.push(timerId);
      }
    },
    [notify, startElapsedClock, stopActiveTimers, upsertScanInHistory]
  );

  const handleStartScan = useCallback(
    async (payload: ScanRequestPayload) => {
      stopActiveTimers();
      const startedAt = new Date().toISOString();
      const baseScan: ScanRecord = {
        id: `scan-${Date.now()}`,
        url: payload.url,
        client: payload.client,
        tester: payload.tester,
        mode: payload.mode,
        tools: payload.tools,
        status: 'Running',
        startedAt,
        durationSeconds: 0,
        isDemo: settings.demoMode,
        findings: [],
        toolStates: createInitialToolStates(payload.tools),
      };

      if (settings.demoMode) {
        notify('info', 'Starting scan in Demo Mode', `Scanning ${payload.url}`);
        runDemoScan(baseScan);
        return;
      }

      // Attempt real backend API first; gracefully fall back to Demo Mode if unreachable
      try {
        const { id } = await startRealBackendScan(settings.backendUrl, payload);
        const liveRecord: ScanRecord = { ...baseScan, id, isDemo: false };
        setLiveScan(liveRecord);
        setActiveScanId(id);
        setActivePage('live-scan');
        setConnectionNotice(null);
        startElapsedClock();
        notify('info', 'Connected to scanner backend', `Live scan #${id} started.`);

        const startTs = Date.now();
        sseUnsubRef.current = subscribeToScanSSE(settings.backendUrl, id, {
          onEvent: (evt) => {
            setConnectionNotice(null);
            setLiveScan((prev) => {
              if (!prev || prev.id !== id) return prev;
              const currentTool = prev.toolStates[evt.tool];
              const nextToolStates = {
                ...prev.toolStates,
                [evt.tool]: {
                  ...currentTool,
                  status: evt.status ?? currentTool.status,
                  progress:
                    typeof evt.progress === 'number' ? evt.progress : currentTool.progress,
                  logs: evt.log ? [...currentTool.logs, evt.log] : currentTool.logs,
                },
              };
              const nextFindings =
                evt.finding && !prev.findings.some((f) => f.id === evt.finding?.id)
                  ? [...prev.findings, evt.finding]
                  : prev.findings;

              const allDone = prev.tools.every(
                (t) =>
                  nextToolStates[t].status === 'Completed' || nextToolStates[t].status === 'Failed'
              );
              const updated: ScanRecord = {
                ...prev,
                findings: nextFindings,
                toolStates: nextToolStates,
                durationSeconds: Math.max(1, Math.round((Date.now() - startTs) / 1000)),
                status: allDone ? 'Completed' : 'Running',
                completedAt: allDone ? new Date().toISOString() : undefined,
              };
              if (allDone) {
                stopActiveTimers();
                upsertScanInHistory(updated);
                notify('success', 'Live scan completed', `${updated.findings.length} findings saved.`);
              }
              return updated;
            });
          },
          onConnectionIssue: (msg) => {
            setConnectionNotice(msg);
          },
          onComplete: async () => {
            stopActiveTimers();
            const full = await fetchRealBackendScan(settings.backendUrl, id);
            setLiveScan((prev) => {
              if (!prev) return prev;
              const merged: ScanRecord = {
                ...prev,
                findings: Array.isArray(full?.findings) ? full.findings : prev.findings,
                status: 'Completed',
                completedAt: new Date().toISOString(),
                durationSeconds: Math.max(1, Math.round((Date.now() - startTs) / 1000)),
              };
              upsertScanInHistory(merged);
              return merged;
            });
            notify('success', 'Scan completed', 'Full report results synchronized.');
          },
          onFatalError: async (msg) => {
            setConnectionNotice(msg);
            const full = await fetchRealBackendScan(settings.backendUrl, id);
            stopActiveTimers();
            setLiveScan((prev) => {
              if (!prev) return prev;
              const finalScan: ScanRecord = {
                ...prev,
                findings: Array.isArray(full?.findings) ? full.findings : prev.findings,
                status: full?.findings ? 'Completed' : 'Failed',
                completedAt: new Date().toISOString(),
                durationSeconds: Math.max(1, Math.round((Date.now() - startTs) / 1000)),
              };
              upsertScanInHistory(finalScan);
              return finalScan;
            });
            notify('warning', 'Backend stream interrupted', msg);
          },
        });
      } catch {
        // Backend unreachable -> activate Demo Mode gracefully
        setSettings((prev) => ({ ...prev, demoMode: true }));
        notify(
          'warning',
          'Backend unreachable — switched to Demo Mode',
          `Could not reach ${settings.backendUrl}. Running realistic local simulation instead.`
        );
        runDemoScan({ ...baseScan, isDemo: true });
      }
    },
    [
      notify,
      runDemoScan,
      settings.backendUrl,
      settings.demoMode,
      startElapsedClock,
      stopActiveTimers,
      upsertScanInHistory,
    ]
  );

  const handleStopScan = useCallback(async () => {
    const current = liveScanRef.current;
    if (!current || current.status !== 'Running') return;
    stopActiveTimers();
    if (!current.isDemo) {
      await stopRealBackendScan(settings.backendUrl, current.id);
    }
    const stopped: ScanRecord = {
      ...current,
      status: 'Stopped',
      completedAt: new Date().toISOString(),
      durationSeconds: Math.max(1, elapsedSeconds),
    };
    setLiveScan(stopped);
    upsertScanInHistory(stopped);
    notify('warning', 'Scan stopped', 'Partial findings have been saved to scan history.');
  }, [elapsedSeconds, notify, settings.backendUrl, stopActiveTimers, upsertScanInHistory]);

  // Currently selected scan for Overview / Reports / Chat
  const activeScan = useMemo(() => {
    if (liveScan && liveScan.id === activeScanId) return liveScan;
    return scans.find((s) => s.id === activeScanId) ?? scans[0] ?? liveScan ?? null;
  }, [activeScanId, liveScan, scans]);

  const sendChatToGemini = useCallback(
    async (userText: string, overrideFinding?: Finding | null) => {
      const findingContext = overrideFinding !== undefined ? overrideFinding : chatFinding;
      const userMsg: ChatMessage = {
        id: `msg-${Date.now()}-u`,
        role: 'user',
        content: userText,
        timestamp: new Date().toISOString(),
        findingContext: findingContext ?? undefined,
      };

      const nextHistory = [...chatMessages, userMsg];
      setChatMessages(nextHistory);
      setChatLoading(true);
      setChatError(null);

      try {
        const reply = await sendAiChatMessage({
          messages: nextHistory.map((m) => ({ role: m.role, content: m.content })),
          finding: findingContext ?? undefined,
        });
        const assistantMsg: ChatMessage = {
          id: `msg-${Date.now()}-a`,
          role: 'assistant',
          content: reply,
          timestamp: new Date().toISOString(),
        };
        setChatMessages((prev) => [...prev, assistantMsg]);
      } catch (err) {
        const message =
          err instanceof Error
            ? err.message
            : 'Unable to reach Gemini AI right now. Please try again.';
        setChatError(message);
      } finally {
        setChatLoading(false);
      }
    },
    [chatFinding, chatMessages]
  );

  const handleAskAiForFinding = useCallback(
    (finding: Finding) => {
      setChatFinding(finding);
      setChatError(null);
      if (activePage !== 'ai-chat') {
        setChatDrawerOpen(true);
      }
      const prompt = `How do I fix this vulnerability?\n- Title: ${finding.title}\n- Severity: ${finding.severity}\n- Scanner: ${TOOL_LABELS[finding.tool]}\n- Location: ${finding.location}\n- Evidence: ${finding.evidence}`;
      sendChatToGemini(prompt, finding);
    },
    [activePage, sendChatToGemini]
  );

  const handleUpdateExecutiveSummary = useCallback((scanId: string, summary: string) => {
    setScans((prev) =>
      prev.map((s) => (s.id === scanId ? { ...s, executiveSummary: summary } : s))
    );
    setLiveScan((prev) => (prev && prev.id === scanId ? { ...prev, executiveSummary: summary } : prev));
  }, []);

  const handleDeleteScan = useCallback(
    (scanId: string) => {
      setScans((prev) => {
        const next = prev.filter((s) => s.id !== scanId);
        if (activeScanId === scanId) {
          setActiveScanId(next[0]?.id ?? null);
        }
        return next;
      });
      if (liveScan?.id === scanId) {
        setLiveScan(null);
      }
      notify('info', 'Scan deleted', 'Removed from local scan history.');
    },
    [activeScanId, liveScan?.id, notify]
  );

  const handleImportScans = useCallback((imported: ScanRecord[]) => {
    setScans((prev) => {
      const map = new Map<string, ScanRecord>();
      for (const s of imported) map.set(s.id, s);
      for (const s of prev) if (!map.has(s.id)) map.set(s.id, s);
      const merged = Array.from(map.values()).sort(
        (a, b) => new Date(b.startedAt).getTime() - new Date(a.startedAt).getTime()
      );
      if (merged[0]) setActiveScanId(merged[0].id);
      return merged;
    });
  }, []);

  const handleClearAllData = useCallback(() => {
    stopActiveTimers();
    clearAllStorage();
    setScans([]);
    setLiveScan(null);
    setActiveScanId(null);
    setChatMessages([]);
    setChatFinding(null);
    notify('info', 'All local data cleared', 'Scan history has been reset.');
  }, [notify, stopActiveTimers]);

  const isScanning = liveScan?.status === 'Running';
  const showDemoBadge = settings.demoMode || Boolean(activeScan?.isDemo);

  const handleNavClick = (page: PageId) => {
    setActivePage(page);
    setMobileNavOpen(false);
    if (page === 'ai-chat') {
      setChatDrawerOpen(false);
    }
  };

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#090e1a] text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="no-print hidden lg:flex lg:flex-col lg:w-64 lg:fixed lg:inset-y-0 border-r border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0b1120] z-30">
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-200 dark:border-slate-800/90">
          <div className="w-8 h-8 rounded-lg bg-cyan-600 text-white flex items-center justify-center shrink-0">
            <Shield className="w-4 h-4" />
          </div>
          <span className="text-base font-bold tracking-tight text-slate-900 dark:text-white whitespace-nowrap">
            SecAssess
          </span>
        </div>

        <nav aria-label="Main navigation" className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNavClick(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-cyan-50 dark:bg-cyan-500/12 text-cyan-700 dark:text-cyan-300'
                    : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {item.id === 'live-scan' && isScanning && (
                  <span
                    className="w-2 h-2 rounded-full bg-cyan-500 animate-pulse"
                    aria-label="Scan active"
                  />
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-slate-800/90 text-xs text-slate-500 dark:text-slate-400">
          {activeScan ? (
            <div className="space-y-0.5">
              <div className="font-medium text-slate-700 dark:text-slate-300 truncate">
                {activeScan.client}
              </div>
              <div className="font-mono text-[11px] truncate">{activeScan.url}</div>
            </div>
          ) : (
            <div>No active target loaded</div>
          )}
        </div>
      </aside>

      {/* Mobile Navigation Drawer */}
      {mobileNavOpen && (
        <div className="no-print fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/70 backdrop-blur-xs"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative w-72 max-w-[85vw] bg-white dark:bg-[#0b1120] border-r border-slate-200 dark:border-slate-800 flex flex-col h-full z-10">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-cyan-600 text-white flex items-center justify-center">
                  <Shield className="w-4 h-4" />
                </div>
                <span className="text-base font-bold tracking-tight text-slate-900 dark:text-white">
                  SecAssess
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation menu"
                className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav aria-label="Mobile navigation" className="flex-1 px-3 py-4 space-y-1">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleNavClick(item.id)}
                    aria-current={active ? 'page' : undefined}
                    className={`w-full flex items-center gap-3 px-3 py-3 rounded-lg text-sm font-medium transition-colors ${
                      active
                        ? 'bg-cyan-50 dark:bg-cyan-500/12 text-cyan-700 dark:text-cyan-300'
                        : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0 lg:pl-64">
        {/* Top Header */}
        <header className="no-print sticky top-0 z-20 h-16 border-b border-slate-200 dark:border-slate-800/90 bg-white/85 dark:bg-[#090e1a]/85 backdrop-blur-md px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-1 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                {PAGE_TITLES[activePage]}
              </span>
              {showDemoBadge && (
                <span className="px-2 py-0.5 text-[11px] font-semibold rounded border border-cyan-500/40 bg-cyan-50 dark:bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 whitespace-nowrap shrink-0">
                  Demo mode
                </span>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={() =>
                setSettings((prev) => ({
                  ...prev,
                  theme: prev.theme === 'dark' ? 'light' : 'dark',
                }))
              }
              aria-label={`Switch to ${settings.theme === 'dark' ? 'light' : 'dark'} theme`}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
            >
              {settings.theme === 'dark' ? (
                <>
                  <Sun className="w-3.5 h-3.5 text-amber-400" />
                  <span className="hidden sm:inline">Light</span>
                </>
              ) : (
                <>
                  <Moon className="w-3.5 h-3.5 text-slate-600" />
                  <span className="hidden sm:inline">Dark</span>
                </>
              )}
            </button>
          </div>
        </header>

        {/* Page Content */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8 pb-24">
          {activePage === 'new-scan' && (
            <NewScanPage
              onStartScan={handleStartScan}
              demoMode={settings.demoMode}
              isScanning={isScanning}
            />
          )}

          {activePage === 'live-scan' && (
            <LiveScanPage
              scan={liveScan}
              elapsedSeconds={elapsedSeconds}
              connectionNotice={connectionNotice}
              onStopScan={handleStopScan}
              onOpenReports={(tool) => {
                if (tool) setActiveReportTab(tool);
                setActivePage('reports');
              }}
              onOpenOverview={() => setActivePage('overview')}
              onAskAi={handleAskAiForFinding}
              onStartNew={() => setActivePage('new-scan')}
            />
          )}

          {activePage === 'overview' && (
            <OverviewPage
              scan={activeScan}
              isDark={settings.theme === 'dark'}
              onUpdateExecutiveSummary={handleUpdateExecutiveSummary}
              onAskAi={handleAskAiForFinding}
              onOpenReports={(tool) => {
                if (tool) setActiveReportTab(tool);
                setActivePage('reports');
              }}
              onStartNew={() => setActivePage('new-scan')}
              onNotify={notify}
            />
          )}

          {activePage === 'reports' && (
            <ReportsPage
              scan={activeScan}
              activeTab={activeReportTab}
              onChangeTab={setActiveReportTab}
              isDark={settings.theme === 'dark'}
              onAskAi={handleAskAiForFinding}
              onStartNew={() => setActivePage('new-scan')}
              onNotify={notify}
            />
          )}

          {activePage === 'ai-chat' && (
            <AiChatPanel
              mode="page"
              messages={chatMessages}
              activeFinding={chatFinding}
              activeScan={activeScan}
              isLoading={chatLoading}
              error={chatError}
              onSendMessage={(text) => sendChatToGemini(text)}
              onClearContext={() => setChatFinding(null)}
              onClearChat={() => {
                setChatMessages([]);
                setChatError(null);
              }}
              onSelectFinding={(f) => setChatFinding(f)}
            />
          )}

          {activePage === 'history' && (
            <HistoryPage
              scans={scans}
              activeScanId={activeScan?.id ?? null}
              onOpenScan={(id) => {
                setActiveScanId(id);
                setActivePage('overview');
              }}
              onDeleteScan={handleDeleteScan}
              onStartNew={() => setActivePage('new-scan')}
            />
          )}

          {activePage === 'settings' && (
            <SettingsPage
              settings={settings}
              scans={scans}
              onUpdateSettings={(patch) => setSettings((prev) => ({ ...prev, ...patch }))}
              onImportScans={handleImportScans}
              onClearAllData={handleClearAllData}
              onNotify={notify}
            />
          )}
        </main>

        {/* Footer */}
        <footer className="no-print border-t border-slate-200 dark:border-slate-800/80 px-6 py-4 text-center sm:text-left text-xs text-slate-500 dark:text-slate-400">
          SecAssess – Authorized security testing only.
        </footer>
      </div>

      {/* Floating AI Chat Button (Bottom-Right) */}
      {activePage !== 'ai-chat' && !chatDrawerOpen && (
        <button
          type="button"
          onClick={() => setChatDrawerOpen(true)}
          aria-label="Open AI Remediation Chat"
          className="no-print fixed bottom-4 right-5 z-30 inline-flex items-center gap-2 px-3.5 py-2.5 rounded-full bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold shadow-lg shadow-cyan-950/30 transition-transform hover:scale-[1.02] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
        >
          <Sparkles className="w-4 h-4" />
          <span>AI Fix Advisor</span>
        </button>
      )}

      {/* Slide-Over AI Chat Drawer */}
      {chatDrawerOpen && activePage !== 'ai-chat' && (
        <div className="no-print fixed inset-0 z-40 flex justify-end">
          <div
            className="fixed inset-0 bg-slate-950/50 backdrop-blur-[1px]"
            onClick={() => setChatDrawerOpen(false)}
          />
          <div
            role="dialog"
            aria-label="AI Remediation Chat Drawer"
            className="relative z-10 w-full max-w-lg h-full border-l border-slate-200 dark:border-slate-800 shadow-2xl"
          >
            <AiChatPanel
              mode="drawer"
              messages={chatMessages}
              activeFinding={chatFinding}
              activeScan={activeScan}
              isLoading={chatLoading}
              error={chatError}
              onSendMessage={(text) => sendChatToGemini(text)}
              onClearContext={() => setChatFinding(null)}
              onClearChat={() => {
                setChatMessages([]);
                setChatError(null);
              }}
              onCloseDrawer={() => setChatDrawerOpen(false)}
              onExpandToPage={() => {
                setChatDrawerOpen(false);
                setActivePage('ai-chat');
              }}
            />
          </div>
        </div>
      )}

      {/* Toasts */}
      <ToastContainer
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
