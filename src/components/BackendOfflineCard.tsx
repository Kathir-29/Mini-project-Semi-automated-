import { RefreshCw, ServerOff, Settings } from 'lucide-react';
import { useAppContext } from '../context/AppContext';

interface BackendOfflineCardProps {
  reason: string;
  onRetry?: () => void;
  retrying?: boolean;
}

export function BackendOfflineCard({ reason, onRetry, retrying }: BackendOfflineCardProps) {
  const { navigate, backendUrl } = useAppContext();

  return (
    <div
      role="alert"
      className="rounded-xl border border-red-500/35 bg-red-950/25 p-5 sm:p-6 text-slate-100"
    >
      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
        <div className="flex items-start gap-3.5 min-w-0">
          <div className="p-2.5 rounded-lg bg-red-500/15 text-red-400 shrink-0">
            <ServerOff className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <h2 className="text-base font-semibold text-white">Backend offline</h2>
            <p className="mt-1 text-sm text-red-200/90 leading-relaxed">{reason}</p>
            <p className="mt-2 text-xs font-mono text-slate-400 break-all">
              Configured URL: {backendUrl}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          {onRetry && (
            <button
              type="button"
              onClick={onRetry}
              disabled={retrying}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold border border-slate-700 bg-slate-900 text-slate-200 hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${retrying ? 'animate-spin' : ''}`} />
              Retry
            </button>
          )}
          <button
            type="button"
            onClick={() => navigate('/settings')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white transition-colors whitespace-nowrap"
          >
            <Settings className="w-3.5 h-3.5" />
            Open Settings
          </button>
        </div>
      </div>
    </div>
  );
}
