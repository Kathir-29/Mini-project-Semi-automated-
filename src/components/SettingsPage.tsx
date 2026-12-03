import React, { useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Loader2,
  Lock,
  Server,
  Terminal,
  XCircle,
} from 'lucide-react';
import { useAppContext } from '../context/AppContext';
import type { HealthResponse, ToolId } from '../types';
import { ApiError, getBackendHealth } from '../services/api';
import { normalizeBackendUrl } from '../utils/fastapiNormalize';
import { TOOL_LABELS } from '../utils/security';

export function SettingsPage() {
  const { backendUrl, updateBackendUrl, refreshHealth, demoMode, setDemoMode, notify } =
    useAppContext();

  const [urlInput, setUrlInput] = useState(backendUrl);
  const [testing, setTesting] = useState(false);
  const [testHealth, setTestHealth] = useState<HealthResponse | null>(null);
  const [testError, setTestError] = useState<string | null>(null);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = normalizeBackendUrl(urlInput);
    setUrlInput(cleaned);
    updateBackendUrl(cleaned);
    void refreshHealth(cleaned);
    notify('success', 'Backend URL saved', cleaned);
  };

  const handleTestConnection = async () => {
    const cleaned = normalizeBackendUrl(urlInput);
    setUrlInput(cleaned);
    updateBackendUrl(cleaned);
    setTesting(true);
    setTestError(null);
    setTestHealth(null);

    try {
      const health = await getBackendHealth(cleaned);
      setTestHealth(health);
      void refreshHealth(cleaned);
      notify('success', 'Backend connected', 'Tool health verified from /api/health.');
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : 'Backend is unreachable.';
      setTestError(detail);
      notify('error', 'Connection failed', detail);
    } finally {
      setTesting(false);
    }
  };

  const handleCopy = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedCmd(cmd);
      window.setTimeout(() => setCopiedCmd(null), 1800);
    } catch {
      // ignore clipboard restrictions
    }
  };

  const tunnelCommands = [
    { label: 'Cloudflare Tunnel (no account required)', cmd: 'cloudflared tunnel --url http://localhost:8000' },
    { label: 'ngrok Tunnel', cmd: 'ngrok http 8000' },
  ];

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">Settings</h1>
        <p className="mt-1 text-sm text-slate-400">
          Configure your FastAPI scanner backend endpoint and optional Demo mode.
        </p>
      </div>

      {/* HTTPS Guidance Note */}
      <div
        role="note"
        className="flex items-start gap-3 rounded-xl border border-cyan-500/35 bg-cyan-950/25 px-4 py-3.5 text-xs text-cyan-100"
      >
        <Lock className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
        <div className="space-y-1.5 leading-relaxed">
          <p>
            The site is HTTPS, so the backend must also be HTTPS (use cloudflared or ngrok).
          </p>
          <p className="text-cyan-200/80">
            Public HTTPS FastAPI URLs are automatically relayed through this dashboard&apos;s server so CORS restrictions and ngrok warning interstitials do not block REST calls or live SSE streams.
          </p>
        </div>
      </div>

      {/* Backend URL & Test Connection */}
      <section className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-6 space-y-5">
        <div className="flex items-start gap-3">
          <Server className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
          <div>
            <h2 className="text-base font-semibold text-white">FastAPI Backend Connection</h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Saved in localStorage. All real scans, reports, and live SSE events use this URL.
            </p>
          </div>
        </div>

        <form onSubmit={handleSave} className="space-y-3">
          <label htmlFor="settings-backend-url" className="block text-sm font-medium text-slate-200">
            Backend URL
          </label>
          <div className="flex flex-col sm:flex-row gap-2.5">
            <input
              id="settings-backend-url"
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://your-tunnel.trycloudflare.com or http://localhost:8000"
              className="flex-1 px-3.5 py-2.5 text-sm font-mono rounded-lg border border-slate-700 bg-slate-950/80 text-white focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25"
            />
            <button
              type="button"
              onClick={() => void handleTestConnection()}
              disabled={testing}
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold border border-cyan-500/50 text-cyan-300 hover:bg-cyan-950/40 disabled:opacity-60 transition-colors whitespace-nowrap"
            >
              {testing && <Loader2 className="w-4 h-4 animate-spin" />}
              Test connection
            </button>
            <button
              type="submit"
              className="px-4 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 transition-colors whitespace-nowrap"
            >
              Save
            </button>
          </div>
          <p className="text-[11px] text-slate-500">
            Enter only the base URL (e.g. <span className="font-mono text-slate-400">https://xxxx.trycloudflare.com</span>). Accidental trailing <span className="font-mono text-slate-400">/api</span> or <span className="font-mono text-slate-400">/api/health</span> suffixes are stripped automatically.
          </p>
        </form>

        {testError && (
          <div
            role="alert"
            className="rounded-lg border border-red-500/45 bg-red-950/35 p-3.5 text-xs text-red-200 flex items-start gap-2.5"
          >
            <XCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <span>{testError}</span>
          </div>
        )}

        {testHealth && (
          <div className="rounded-lg border border-emerald-500/35 bg-emerald-950/20 p-4 space-y-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
              <CheckCircle2 className="w-4 h-4" />
              <span>Connected to FastAPI backend (/api/health OK)</span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              {(['nmap', 'zap', 'sqlmap'] as ToolId[]).map((tool) => {
                const info = testHealth.tools[tool];
                return (
                  <div
                    key={tool}
                    className="rounded-md border border-slate-800 bg-slate-950/70 p-2.5 text-xs"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">{TOOL_LABELS[tool]}</span>
                      <span className={info?.ok ? 'text-emerald-400' : 'text-red-400'}>
                        {info?.ok ? 'OK' : 'Missing'}
                      </span>
                    </div>
                    <p className="mt-1 font-mono text-[11px] text-slate-400 break-words">
                      {info?.ok ? info.version || 'Installed' : info?.error || 'Unavailable'}
                    </p>
                  </div>
                );
              })}
            </div>
            <p className="text-xs text-slate-300">
              Allowed hosts:{' '}
              <span className="font-mono text-cyan-300">
                {testHealth.allowed_hosts?.length ? testHealth.allowed_hosts.join(', ') : 'None listed'}
              </span>{' '}
              · Backend AI fallback:{' '}
              <span className="font-mono text-slate-200">
                {testHealth.ai_backend ? 'Enabled' : 'Disabled'}
              </span>
            </p>
          </div>
        )}

        {/* Quick Tunnel Commands */}
        <div className="pt-4 border-t border-slate-800/80 space-y-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
            <Terminal className="w-3.5 h-3.5 text-cyan-400" />
            <span>Expose your local FastAPI backend over HTTPS</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {tunnelCommands.map((item) => (
              <div
                key={item.cmd}
                className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 flex flex-col justify-between gap-2"
              >
                <span className="text-[11px] text-slate-400">{item.label}</span>
                <div className="flex items-center justify-between gap-2 min-w-0">
                  <code className="text-[11px] font-mono text-cyan-300 whitespace-nowrap overflow-x-auto">{item.cmd}</code>
                  <button
                    type="button"
                    onClick={() => void handleCopy(item.cmd)}
                    aria-label={`Copy ${item.label} command`}
                    className="p-1.5 rounded border border-slate-700 text-slate-300 hover:bg-slate-800 shrink-0"
                  >
                    {copiedCmd === item.cmd ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5" />
                    )}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Demo Mode Toggle (OFF by default) */}
      <section className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-6 space-y-4">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-white">Demo mode</h2>
            <p className="text-xs text-slate-400 mt-1 leading-relaxed">
              Off by default. When enabled, SecAssess displays one fixed, clearly labelled sample dataset with a red &ldquo;DEMO DATA – NOT A REAL SCAN&rdquo; banner on every page and a &ldquo;DEMO DATA&rdquo; watermark on exported PDFs.
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={demoMode}
            aria-label="Toggle Demo mode"
            onClick={() => {
              const next = !demoMode;
              setDemoMode(next);
              notify(
                next ? 'warning' : 'info',
                next ? 'Demo mode enabled' : 'Demo mode disabled',
                next
                  ? 'Showing the fixed sample dataset — not real scan data.'
                  : 'Connected to real FastAPI backend results only.'
              );
            }}
            className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
              demoMode ? 'bg-red-600' : 'bg-slate-700'
            }`}
          >
            <span
              className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow-sm transition-transform ${
                demoMode ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
        </div>

        {demoMode && (
          <div className="rounded-lg border border-red-500/40 bg-red-950/30 px-3.5 py-2.5 text-xs text-red-200 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
            <span>Demo mode is currently ON. Turn it OFF before conducting real client assessments.</span>
          </div>
        )}
      </section>
    </div>
  );
}
