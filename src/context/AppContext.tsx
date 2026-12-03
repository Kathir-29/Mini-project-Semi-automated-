import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import type {
  AiChatMessage,
  AiErrorState,
  AppRoute,
  CreateScanPayload,
  Finding,
  FindingStatus,
  HealthResponse,
  LiveScanState,
  LiveToolState,
  ScanDetail,
  ToastMessage,
  ToolId,
} from '../types';
import {
  ApiError,
  createScan,
  getBackendHealth,
  getScanDetail,
  getStoredActiveScanId,
  getStoredBackendUrl,
  getStoredDemoMode,
  patchFindingStatus,
  setStoredActiveScanId,
  setStoredBackendUrl,
  setStoredDemoMode,
  stopScan,
  subscribeToScanEvents,
} from '../services/api';
import { DEMO_HEALTH, DEMO_SCAN_LATEST, getDemoScanById } from '../data/demoData';
import { buildFindingAiPrompt, calculateSummaryFromFindings } from '../utils/security';
import { streamAiAdvice } from '../services/aiClient';

const MAX_LOG_LINES = 2000;

const VALID_ROUTES: AppRoute[] = [
  '/new-scan',
  '/overview',
  '/live-scan',
  '/reports/nmap',
  '/reports/zap',
  '/reports/sqlmap',
  '/ai-advisor',
  '/history',
  '/settings',
];

function parseRoute(pathname: string): AppRoute {
  if (VALID_ROUTES.includes(pathname as AppRoute)) {
    return pathname as AppRoute;
  }
  return '/new-scan';
}

function createInitialLiveTools(tools: ToolId[]): Record<ToolId, LiveToolState> {
  const all: ToolId[] = ['nmap', 'zap', 'sqlmap'];
  const map = {} as Record<ToolId, LiveToolState>;
  for (const t of all) {
    map[t] = {
      tool: t,
      status: tools.includes(t) ? 'queued' : 'completed',
      progress: tools.includes(t) ? 0 : 100,
      logs: [],
    };
  }
  return map;
}

interface AppContextValue {
  route: AppRoute;
  navigate: (to: AppRoute) => void;

  backendUrl: string;
  updateBackendUrl: (url: string) => void;
  demoMode: boolean;
  setDemoMode: (enabled: boolean) => void;
  health: HealthResponse | null;
  healthLoading: boolean;
  healthError: string | null;
  refreshHealth: (overrideUrl?: string) => Promise<HealthResponse | null>;

  currentScan: ScanDetail | null;
  scanLoading: boolean;
  scanError: string | null;
  loadScanById: (scanId: string, navigateToOverview?: boolean) => Promise<void>;
  startNewScan: (payload: CreateScanPayload) => Promise<void>;
  stopLiveScan: () => Promise<void>;
  liveScan: LiveScanState | null;
  updateFindingReviewStatus: (findingId: string, status: FindingStatus) => Promise<void>;

  executiveSummaries: Record<string, string>;
  setExecutiveSummaryForScan: (scanId: string, summary: string) => void;

  aiMessages: AiChatMessage[];
  aiFindingContext: Finding | null;
  aiLoading: boolean;
  aiError: AiErrorState | null;
  setAiFindingContext: (finding: Finding | null) => void;
  askAiAboutFinding: (finding: Finding) => void;
  sendAiMessage: (text: string) => Promise<void>;
  retryLastAiMessage: () => Promise<void>;
  clearAiChat: () => void;

  toasts: ToastMessage[];
  notify: (type: ToastMessage['type'], title: string, description?: string) => void;
  dismissToast: (id: string) => void;
}

const AppContext = createContext<AppContextValue | null>(null);

export function AppProvider({ children }: { children: React.ReactNode }) {
  const [route, setRoute] = useState<AppRoute>(() => parseRoute(window.location.pathname));
  const [backendUrl, setBackendUrl] = useState<string>(() => getStoredBackendUrl());
  const [demoMode, setDemoModeState] = useState<boolean>(() => getStoredDemoMode());

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthLoading, setHealthLoading] = useState<boolean>(false);
  const [healthError, setHealthError] = useState<string | null>(null);

  const [currentScan, setCurrentScan] = useState<ScanDetail | null>(null);
  const [scanLoading, setScanLoading] = useState<boolean>(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [liveScan, setLiveScan] = useState<LiveScanState | null>(null);

  const [executiveSummaries, setExecutiveSummaries] = useState<Record<string, string>>({});

  const [aiMessages, setAiMessages] = useState<AiChatMessage[]>([]);
  const [aiFindingContext, setAiFindingContext] = useState<Finding | null>(null);
  const [aiLoading, setAiLoading] = useState<boolean>(false);
  const [aiError, setAiError] = useState<AiErrorState | null>(null);
  const lastAiHistoryRef = useRef<Array<{ role: 'user' | 'model'; text: string }> | null>(null);

  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const sseUnsubRef = useRef<(() => void) | null>(null);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const notify = useCallback(
    (type: ToastMessage['type'], title: string, description?: string) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [...prev.slice(-3), { id, type, title, description }]);
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 4500);
    },
    []
  );

  const navigate = useCallback((to: AppRoute) => {
    if (window.location.pathname !== to) {
      window.history.pushState({}, '', to);
    }
    setRoute(to);
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setRoute(parseRoute(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Normalize unknown paths (including legacy /login or /register) to /new-scan
  useEffect(() => {
    if (!VALID_ROUTES.includes(window.location.pathname as AppRoute)) {
      window.history.replaceState({}, '', '/new-scan');
    }
  }, []);

  const refreshHealth = useCallback(
    async (overrideUrl?: string): Promise<HealthResponse | null> => {
      if (demoMode && !overrideUrl) {
        setHealth(DEMO_HEALTH);
        setHealthError(null);
        setHealthLoading(false);
        return DEMO_HEALTH;
      }
      setHealthLoading(true);
      setHealthError(null);
      try {
        const data = await getBackendHealth(overrideUrl);
        setHealth(data);
        return data;
      } catch (err) {
        const msg = err instanceof ApiError ? err.detail : 'Backend is offline or unreachable.';
        setHealth(null);
        setHealthError(msg);
        return null;
      } finally {
        setHealthLoading(false);
      }
    },
    [demoMode]
  );

  const loadScanById = useCallback(
    async (scanId: string, navigateToOverview = false) => {
      setScanLoading(true);
      setScanError(null);
      try {
        if (demoMode) {
          const demoScan = getDemoScanById(scanId) ?? structuredClone(DEMO_SCAN_LATEST);
          setCurrentScan(demoScan);
          setStoredActiveScanId(demoScan.id);
          if (navigateToOverview) navigate('/overview');
          return;
        }
        const detail = await getScanDetail(scanId);
        setCurrentScan(detail);
        setStoredActiveScanId(detail.id);
        if (navigateToOverview) navigate('/overview');
      } catch (err) {
        const msg = err instanceof ApiError ? err.detail : 'Failed to load scan details.';
        setScanError(msg);
        notify('error', 'Could not load scan', msg);
      } finally {
        setScanLoading(false);
      }
    },
    [demoMode, navigate, notify]
  );

  // Restore last active scan from localStorage scan ID via GET /api/scans/{id}
  useEffect(() => {
    if (demoMode) {
      const storedId = getStoredActiveScanId();
      const restored = (storedId ? getDemoScanById(storedId) : null) ?? structuredClone(DEMO_SCAN_LATEST);
      setCurrentScan(restored);
      setStoredActiveScanId(restored.id);
      setHealth(DEMO_HEALTH);
      setHealthError(null);
      return;
    }

    refreshHealth();
    const storedId = getStoredActiveScanId();
    if (storedId && !storedId.startsWith('demo-')) {
      loadScanById(storedId, false);
    } else {
      setCurrentScan(null);
    }
  }, [demoMode, refreshHealth, loadScanById]);

  // Clean up EventSource on unmount
  useEffect(() => {
    return () => {
      sseUnsubRef.current?.();
      sseUnsubRef.current = null;
    };
  }, []);

  const updateBackendUrl = useCallback((url: string) => {
    const clean = setStoredBackendUrl(url);
    setBackendUrl(clean);
  }, []);

  const setDemoMode = useCallback((enabled: boolean) => {
    setStoredDemoMode(enabled);
    setDemoModeState(enabled);
    if (enabled) {
      setHealth(DEMO_HEALTH);
      setHealthError(null);
      setCurrentScan(structuredClone(DEMO_SCAN_LATEST));
      setStoredActiveScanId(DEMO_SCAN_LATEST.id);
    } else {
      setHealth(null);
      setCurrentScan(null);
      setStoredActiveScanId(null);
    }
  }, []);

  const startNewScan = useCallback(
    async (payload: CreateScanPayload) => {
      if (demoMode) {
        const sample = structuredClone(DEMO_SCAN_LATEST);
        setCurrentScan(sample);
        setStoredActiveScanId(sample.id);
        notify(
          'warning',
          'Demo mode: real scans require a backend',
          'Loaded the fixed sample dataset in Overview. Turn off Demo mode in Settings to run real scans.'
        );
        navigate('/overview');
        return;
      }

      const { id } = await createScan(payload);
      setStoredActiveScanId(id);

      sseUnsubRef.current?.();
      sseUnsubRef.current = null;

      const initialLive: LiveScanState = {
        scanId: id,
        request: payload,
        startedAt: new Date().toISOString(),
        status: 'running',
        tools: createInitialLiveTools(payload.tools),
        findings: [],
        reconnectingMessage: null,
        streamError: null,
      };
      setLiveScan(initialLive);
      navigate('/live-scan');

      sseUnsubRef.current = subscribeToScanEvents(id, {
        onReset: () => {
          setLiveScan((prev) =>
            prev && prev.scanId === id
              ? {
                  ...prev,
                  tools: createInitialLiveTools(prev.request.tools),
                  findings: [],
                  reconnectingMessage: null,
                  streamError: null,
                }
              : prev
          );
        },
        onEvent: (evt) => {
          setLiveScan((prev) => {
            if (!prev || prev.scanId !== id) return prev;
            const nextTools = { ...prev.tools };
            if (evt.tool && nextTools[evt.tool]) {
              const curr = nextTools[evt.tool];
              const nextLogs = evt.log
                ? [...curr.logs, evt.log].slice(-MAX_LOG_LINES)
                : curr.logs;
              nextTools[evt.tool] = {
                ...curr,
                status: evt.status ?? curr.status,
                progress:
                  typeof evt.progress === 'number'
                    ? Math.max(0, Math.min(100, evt.progress))
                    : curr.progress,
                logs: nextLogs,
              };
            }

            const nextFindings =
              evt.finding && !prev.findings.some((f) => f.id === evt.finding?.id)
                ? [...prev.findings, evt.finding]
                : prev.findings;

            return {
              ...prev,
              tools: nextTools,
              findings: nextFindings,
              reconnectingMessage: null,
              streamError: null,
            };
          });
        },
        onReconnecting: (attempt, max) => {
          setLiveScan((prev) =>
            prev && prev.scanId === id
              ? {
                  ...prev,
                  reconnectingMessage: `Live stream interrupted. Reconnecting (attempt ${attempt}/${max})...`,
                }
              : prev
          );
        },
        onDone: async () => {
          sseUnsubRef.current?.();
          sseUnsubRef.current = null;
          setLiveScan((prev) =>
            prev && prev.scanId === id
              ? { ...prev, status: 'completed', reconnectingMessage: null }
              : prev
          );
          try {
            const finalScan = await getScanDetail(id);
            setCurrentScan(finalScan);
            setStoredActiveScanId(finalScan.id);
            notify('success', 'Scan complete', `${finalScan.summary.total} findings recorded.`);
            navigate('/overview');
          } catch (err) {
            const msg = err instanceof ApiError ? err.detail : 'Failed to load final scan results.';
            notify('error', 'Scan finished, failed to fetch results', msg);
          }
        },
        onError: (message) => {
          setLiveScan((prev) =>
            prev && prev.scanId === id
              ? { ...prev, reconnectingMessage: null, streamError: message }
              : prev
          );
          notify('error', 'Live scan stream error', message);
        },
      });
    },
    [demoMode, navigate, notify]
  );

  const stopLiveScan = useCallback(async () => {
    if (!liveScan) return;
    try {
      await stopScan(liveScan.scanId);
      sseUnsubRef.current?.();
      sseUnsubRef.current = null;
      setLiveScan((prev) => (prev ? { ...prev, status: 'stopped' } : prev));
      notify('warning', 'Scan stopped', 'Loading partial results from the backend.');
      await loadScanById(liveScan.scanId, true);
    } catch (err) {
      const msg = err instanceof ApiError ? err.detail : 'Could not stop scan.';
      notify('error', 'Stop request failed', msg);
    }
  }, [liveScan, loadScanById, notify]);

  const updateFindingReviewStatus = useCallback(
    async (findingId: string, status: FindingStatus) => {
      if (!currentScan) return;

      const previousScan = currentScan;
      const optimisticFindings = currentScan.findings.map((f) =>
        f.id === findingId ? { ...f, status } : f
      );
      const optimisticSummary = calculateSummaryFromFindings(optimisticFindings);

      setCurrentScan({
        ...currentScan,
        findings: optimisticFindings,
        summary: optimisticSummary,
      });

      if (demoMode) {
        notify('info', 'Status updated (Demo)', `Score recalculated to ${optimisticSummary.score}/100.`);
        return;
      }

      try {
        const res = await patchFindingStatus(currentScan.id, findingId, status);
        setCurrentScan((prev) =>
          prev && prev.id === currentScan.id
            ? {
                ...prev,
                findings: prev.findings.map((f) => (f.id === findingId ? { ...f, status } : f)),
                summary: res.summary ?? optimisticSummary,
              }
            : prev
        );
        notify('success', 'Finding status saved');
      } catch (err) {
        setCurrentScan(previousScan);
        const msg = err instanceof ApiError ? err.detail : 'Failed to update finding status.';
        notify('error', 'Status update failed', msg);
      }
    },
    [currentScan, demoMode, notify]
  );

  const setExecutiveSummaryForScan = useCallback((scanId: string, summary: string) => {
    setExecutiveSummaries((prev) => ({ ...prev, [scanId]: summary }));
  }, []);

  const runAiStream = useCallback(async (historyPayload: Array<{ role: 'user' | 'model'; text: string }>) => {
    lastAiHistoryRef.current = historyPayload;
    setAiLoading(true);
    setAiError(null);

    const assistantId = `ai-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setAiMessages((prev) => [
      ...prev,
      {
        id: assistantId,
        role: 'model',
        text: '',
        timestamp: new Date().toISOString(),
        streaming: true,
      },
    ]);

    try {
      await streamAiAdvice({
        messages: historyPayload,
        onChunk: (delta) => {
          setAiMessages((prev) =>
            prev.map((m) => (m.id === assistantId ? { ...m, text: m.text + delta } : m))
          );
        },
      });
      setAiMessages((prev) =>
        prev.map((m) => (m.id === assistantId ? { ...m, streaming: false } : m))
      );
    } catch (err) {
      // Remove empty assistant placeholder bubble on failure
      setAiMessages((prev) => prev.filter((m) => !(m.id === assistantId && m.text.trim() === '')));
      const aiErr = (err && typeof err === 'object' && 'cause' in err
        ? err
        : {
            cause: 'unknown',
            message: err instanceof Error ? err.message : 'AI request failed.',
          }) as AiErrorState;
      setAiError(aiErr);
    } finally {
      setAiLoading(false);
    }
  }, []);

  const sendAiMessage = useCallback(
    async (text: string) => {
      const trimmed = text.trim();
      if (!trimmed || aiLoading) return;

      const userMsg: AiChatMessage = {
        id: `usr-${Date.now()}`,
        role: 'user',
        text: trimmed,
        timestamp: new Date().toISOString(),
        findingId: aiFindingContext?.id,
      };

      const nextHistory = [
        ...aiMessages.map((m) => ({ role: m.role, text: m.text })),
        { role: 'user' as const, text: trimmed },
      ];
      setAiMessages((prev) => [...prev, userMsg]);
      await runAiStream(nextHistory);
    },
    [aiFindingContext?.id, aiLoading, aiMessages, runAiStream]
  );

  const askAiAboutFinding = useCallback(
    (finding: Finding) => {
      setAiFindingContext(finding);
      setAiError(null);
      const prompt = buildFindingAiPrompt(finding);
      const userMsg: AiChatMessage = {
        id: `usr-${Date.now()}`,
        role: 'user',
        text: prompt,
        timestamp: new Date().toISOString(),
        findingId: finding.id,
      };
      const nextHistory = [
        ...aiMessages.map((m) => ({ role: m.role, text: m.text })),
        { role: 'user' as const, text: prompt },
      ];
      setAiMessages((prev) => [...prev, userMsg]);
      navigate('/ai-advisor');
      void runAiStream(nextHistory);
    },
    [aiMessages, navigate, runAiStream]
  );

  const retryLastAiMessage = useCallback(async () => {
    if (!lastAiHistoryRef.current || aiLoading) return;
    await runAiStream(lastAiHistoryRef.current);
  }, [aiLoading, runAiStream]);

  const clearAiChat = useCallback(() => {
    setAiMessages([]);
    setAiError(null);
    lastAiHistoryRef.current = null;
  }, []);

  return (
    <AppContext.Provider
      value={{
        route,
        navigate,
        backendUrl,
        updateBackendUrl,
        demoMode,
        setDemoMode,
        health,
        healthLoading,
        healthError,
        refreshHealth,
        currentScan,
        scanLoading,
        scanError,
        loadScanById,
        startNewScan,
        stopLiveScan,
        liveScan,
        updateFindingReviewStatus,
        executiveSummaries,
        setExecutiveSummaryForScan,
        aiMessages,
        aiFindingContext,
        aiLoading,
        aiError,
        setAiFindingContext,
        askAiAboutFinding,
        sendAiMessage,
        retryLastAiMessage,
        clearAiChat,
        toasts,
        notify,
        dismissToast,
      }}
    >
      {children}
    </AppContext.Provider>
  );
}

export function useAppContext(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) {
    throw new Error('useAppContext must be used inside AppProvider');
  }
  return ctx;
}
