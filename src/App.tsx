import { useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Database,
  History,
  LayoutDashboard,
  Menu,
  MessageSquareCode,
  PlusCircle,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  X,
} from 'lucide-react';
import { AppProvider, useAppContext } from './context/AppContext';
import type { AppRoute } from './types';
import { AiAdvisorPage } from './components/AiAdvisorPage';
import { HistoryPage } from './components/HistoryPage';
import { LiveScanPage } from './components/LiveScanPage';
import { NewScanPage } from './components/NewScanPage';
import { OverviewPage } from './components/OverviewPage';
import { PageErrorBoundary } from './components/PageErrorBoundary';
import { SettingsPage } from './components/SettingsPage';
import { ToastContainer } from './components/ToastContainer';
import { ToolReportPage } from './components/ToolReportPage';

// Exact sidebar navigation order from Section 2
const SIDEBAR_ITEMS: Array<{
  route: AppRoute;
  label: string;
  icon: typeof Shield;
}> = [
  { route: '/new-scan', label: 'New Scan', icon: PlusCircle },
  { route: '/overview', label: 'Overview', icon: LayoutDashboard },
  { route: '/live-scan', label: 'Live Scan', icon: Activity },
  { route: '/reports/nmap', label: 'Nmap Report', icon: Radar },
  { route: '/reports/zap', label: 'OWASP ZAP Report', icon: ShieldAlert },
  { route: '/reports/sqlmap', label: 'sqlmap Report', icon: Database },
  { route: '/ai-advisor', label: 'AI Advisor', icon: MessageSquareCode },
  { route: '/history', label: 'Scan History', icon: History },
  { route: '/settings', label: 'Settings', icon: Settings },
];

const ROUTE_TITLES: Record<AppRoute, string> = {
  '/new-scan': 'New Scan',
  '/overview': 'Overview',
  '/live-scan': 'Live Scan',
  '/reports/nmap': 'Nmap Report',
  '/reports/zap': 'OWASP ZAP Report',
  '/reports/sqlmap': 'sqlmap Report',
  '/ai-advisor': 'AI Advisor',
  '/history': 'Scan History',
  '/settings': 'Settings',
};

function DashboardShell() {
  const {
    route,
    navigate,
    demoMode,
    liveScan,
    currentScan,
    toasts,
    dismissToast,
  } = useAppContext();

  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const isLiveRunning = liveScan?.status === 'running';

  const handleNav = (target: AppRoute) => {
    navigate(target);
    setMobileNavOpen(false);
  };

  return (
    <div className="min-h-screen flex bg-[#070d19] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:fixed lg:inset-y-0 border-r border-slate-800/90 bg-[#0a1122] z-30">
        <div className="h-16 px-5 flex items-center gap-2.5 border-b border-slate-800/90">
          <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/40 text-cyan-400 flex items-center justify-center shrink-0">
            <Shield className="w-4 h-4" />
          </div>
          <span className="text-base font-bold tracking-tight text-white whitespace-nowrap">
            SecAssess
          </span>
        </div>

        <nav aria-label="Main navigation" className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
          {SIDEBAR_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = route === item.route;
            return (
              <button
                key={item.route}
                type="button"
                onClick={() => handleNav(item.route)}
                aria-current={active ? 'page' : undefined}
                className={`w-full flex items-center justify-between gap-2.5 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {item.route === '/live-scan' && isLiveRunning && (
                  <span
                    className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse"
                    aria-label="Live scan running"
                  />
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-800/90 text-xs text-slate-400">
          {currentScan ? (
            <div className="space-y-0.5">
              <div className="font-semibold text-slate-200 truncate">
                {currentScan.request.client}
              </div>
              <div className="font-mono text-[11px] text-slate-400 truncate">
                {currentScan.request.url}
              </div>
            </div>
          ) : (
            <div className="text-slate-500">No active scan loaded</div>
          )}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-slate-950/75 backdrop-blur-xs"
            onClick={() => setMobileNavOpen(false)}
          />
          <aside className="relative z-10 w-72 max-w-[85vw] bg-[#0a1122] border-r border-slate-800 flex flex-col h-full">
            <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/40 text-cyan-400 flex items-center justify-center">
                  <Shield className="w-4 h-4" />
                </div>
                <span className="text-base font-bold text-white">SecAssess</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileNavOpen(false)}
                aria-label="Close navigation menu"
                className="p-2 rounded-lg text-slate-400 hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav aria-label="Mobile navigation" className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
              {SIDEBAR_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = route === item.route;
                return (
                  <button
                    key={item.route}
                    type="button"
                    onClick={() => handleNav(item.route)}
                    aria-current={active ? 'page' : undefined}
                    className={`w-full flex items-center gap-3 px-3 py-3 rounded-lg text-sm font-medium transition-colors ${
                      active
                        ? 'bg-cyan-500/15 text-cyan-300'
                        : 'text-slate-300 hover:bg-slate-800'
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

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 lg:pl-64">
        {/* Mandatory Red Demo Banner on every page when Demo mode is ON */}
        {demoMode && (
          <div
            role="status"
            className="bg-red-700 text-white text-center text-xs font-bold tracking-wide py-2 px-4 flex items-center justify-center gap-2"
          >
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>DEMO DATA – NOT A REAL SCAN</span>
          </div>
        )}

        {/* Top Bar */}
        <header className="sticky top-0 z-20 h-16 border-b border-slate-800/90 bg-[#070d19]/90 backdrop-blur-md px-4 sm:px-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-2 -ml-1 rounded-lg text-slate-300 hover:bg-slate-800"
            >
              <Menu className="w-5 h-5" />
            </button>
            <span className="text-sm font-semibold text-white whitespace-nowrap truncate">
              {ROUTE_TITLES[route]}
            </span>
          </div>
        </header>

        {/* Protected Page Content with Per-Page ErrorBoundary */}
        <main className="flex-1 p-4 sm:p-6 lg:p-8">
          {route === '/new-scan' && (
            <PageErrorBoundary pageName="New Scan">
              <NewScanPage />
            </PageErrorBoundary>
          )}
          {route === '/overview' && (
            <PageErrorBoundary pageName="Overview">
              <OverviewPage />
            </PageErrorBoundary>
          )}
          {route === '/live-scan' && (
            <PageErrorBoundary pageName="Live Scan">
              <LiveScanPage />
            </PageErrorBoundary>
          )}
          {route === '/reports/nmap' && (
            <PageErrorBoundary pageName="Nmap Report">
              <ToolReportPage tool="nmap" />
            </PageErrorBoundary>
          )}
          {route === '/reports/zap' && (
            <PageErrorBoundary pageName="OWASP ZAP Report">
              <ToolReportPage tool="zap" />
            </PageErrorBoundary>
          )}
          {route === '/reports/sqlmap' && (
            <PageErrorBoundary pageName="sqlmap Report">
              <ToolReportPage tool="sqlmap" />
            </PageErrorBoundary>
          )}
          {route === '/ai-advisor' && (
            <PageErrorBoundary pageName="AI Advisor">
              <AiAdvisorPage />
            </PageErrorBoundary>
          )}
          {route === '/history' && (
            <PageErrorBoundary pageName="Scan History">
              <HistoryPage />
            </PageErrorBoundary>
          )}
          {route === '/settings' && (
            <PageErrorBoundary pageName="Settings">
              <SettingsPage />
            </PageErrorBoundary>
          )}
        </main>

        {/* Footer */}
        <footer className="border-t border-slate-800/80 px-6 py-4 text-center sm:text-left text-xs text-slate-500">
          For authorised security testing only.
        </footer>
      </div>

      <ToastContainer toasts={toasts} onDismiss={dismissToast} />
    </div>
  );
}

export default function App() {
  return (
    <AppProvider>
      <DashboardShell />
    </AppProvider>
  );
}
