import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Database,
  Globe,
  Loader2,
  Play,
  Radar,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { useAppContext } from '../context/AppContext';
import type { ScanMode, ToolId } from '../types';
import { ApiError } from '../services/api';
import { isHostAllowed, validateTargetUrl } from '../utils/security';
import { BackendOfflineCard } from './BackendOfflineCard';

const TOOL_DEFINITIONS: Array<{
  id: ToolId;
  name: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: 'nmap',
    name: 'Nmap',
    description: 'Ports, services, versions',
    icon: Radar,
  },
  {
    id: 'zap',
    name: 'OWASP ZAP',
    description: 'Web vulnerabilities, headers, cookies, XSS',
    icon: ShieldAlert,
  },
  {
    id: 'sqlmap',
    name: 'sqlmap',
    description: 'Confirms SQL injection on URLs with parameters',
    icon: Database,
  },
];

export function NewScanPage() {
  const {
    demoMode,
    health,
    healthLoading,
    healthError,
    refreshHealth,
    startNewScan,
    notify,
  } = useAppContext();

  const [url, setUrl] = useState('');
  const [client, setClient] = useState('');
  const [tester, setTester] = useState('');
  const [selectedTools, setSelectedTools] = useState<ToolId[]>(['nmap', 'zap', 'sqlmap']);
  const [mode, setMode] = useState<ScanMode>('safe');
  const [authorised, setAuthorised] = useState(false);
  const [touchedUrl, setTouchedUrl] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  // Automatically deselect tools reported unavailable by /api/health
  useEffect(() => {
    if (!health) return;
    setSelectedTools((prev) => prev.filter((t) => health.tools[t]?.ok !== false));
  }, [health]);

  const urlEval = useMemo(() => validateTargetUrl(url), [url]);
  const showUrlError = touchedUrl && url.trim().length > 0 && !urlEval.valid;

  const hostDisallowed = useMemo(() => {
    if (!urlEval.valid || !urlEval.hostname || !health?.allowed_hosts?.length) return false;
    return !isHostAllowed(urlEval.hostname, health.allowed_hosts);
  }, [health?.allowed_hosts, urlEval.hostname, urlEval.valid]);

  const toggleTool = (toolId: ToolId) => {
    if (health && health.tools[toolId] && !health.tools[toolId].ok) return;
    setSelectedTools((prev) =>
      prev.includes(toolId) ? prev.filter((t) => t !== toolId) : [...prev, toolId]
    );
  };

  const backendReady = demoMode || Boolean(health?.ok);
  const canSubmit =
    authorised &&
    !submitting &&
    backendReady &&
    selectedTools.length > 0 &&
    urlEval.valid;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setTouchedUrl(true);
    setSubmitError(null);

    if (!urlEval.valid || !urlEval.normalized) {
      setSubmitError(urlEval.error || 'Enter a valid http:// or https:// target URL.');
      return;
    }
    if (!authorised) {
      setSubmitError('Written owner authorisation is required before starting a scan.');
      return;
    }
    if (selectedTools.length === 0) {
      setSubmitError('Select at least one available scanner tool.');
      return;
    }

    setSubmitting(true);
    try {
      await startNewScan({
        url: urlEval.normalized,
        client: client.trim() || urlEval.hostname || 'Client',
        tester: tester.trim() || 'Analyst',
        tools: selectedTools,
        mode,
        authorised: true,
      });
    } catch (err) {
      const detail = err instanceof ApiError ? err.detail : 'Failed to start scan.';
      setSubmitError(detail);
      notify('error', 'Could not start scan', detail);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-5xl mx-auto space-y-5">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-white">New Scan</h1>
        <p className="mt-1 text-sm text-slate-400">
          Launch an authorised Nmap, OWASP ZAP, and sqlmap assessment through your FastAPI backend.
        </p>
      </div>

      {/* Backend & Tools Status Card (from GET /api/health) */}
      {!demoMode && healthError ? (
        <BackendOfflineCard
          reason={healthError}
          onRetry={() => void refreshHealth()}
          retrying={healthLoading}
        />
      ) : (
        <section
          aria-label="Backend and tools status"
          className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-white">Backend &amp; tools status</h2>
              <p className="text-xs text-slate-400">
                Live tool verification from <span className="font-mono">GET /api/health</span>
              </p>
            </div>
            <button
              type="button"
              onClick={() => void refreshHealth()}
              disabled={healthLoading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-700 text-slate-300 hover:bg-slate-800 disabled:opacity-60 transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${healthLoading ? 'animate-spin' : ''}`} />
              Refresh status
            </button>
          </div>

          {healthLoading && !health ? (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 animate-pulse">
              {[0, 1, 2].map((idx) => (
                <div key={idx} className="h-16 rounded-lg bg-slate-800/70" />
              ))}
            </div>
          ) : health ? (
            <>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {TOOL_DEFINITIONS.map((tool) => {
                  const status = health.tools[tool.id];
                  const ok = Boolean(status?.ok);
                  return (
                    <div
                      key={tool.id}
                      className={`rounded-lg border p-3.5 ${
                        ok
                          ? 'border-emerald-500/30 bg-emerald-950/20'
                          : 'border-red-500/35 bg-red-950/25'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-white">{tool.name}</span>
                        {ok ? (
                          <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            Ready
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-xs font-medium text-red-400">
                            <XCircle className="w-3.5 h-3.5" />
                            Unavailable
                          </span>
                        )}
                      </div>
                      <p className="mt-1.5 text-[11px] font-mono text-slate-300 break-words">
                        {ok
                          ? status.version || 'Version verified'
                          : status?.error || 'Tool not detected on backend'}
                      </p>
                    </div>
                  );
                })}
              </div>

              <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
                <span className="font-medium text-slate-400">Allowed hosts:</span>
                {health.allowed_hosts && health.allowed_hosts.length > 0 ? (
                  <span className="font-mono text-cyan-300">
                    {health.allowed_hosts.join(' · ')}
                  </span>
                ) : (
                  <span className="text-slate-500">No host restrictions returned by backend</span>
                )}
              </div>
            </>
          ) : null}
        </section>
      )}

      {/* Scan Form */}
      <form
        onSubmit={handleSubmit}
        noValidate
        className="rounded-xl border border-slate-800 bg-[#0d1629]/90 p-5 sm:p-6 space-y-5"
      >
        {/* Target URL */}
        <div>
          <label htmlFor="scan-target-url" className="block text-sm font-semibold text-white mb-1.5">
            Target URL
          </label>
          <div className="relative">
            <Globe className="w-5 h-5 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              id="scan-target-url"
              type="url"
              required
              value={url}
              onChange={(e) => {
                setUrl(e.target.value);
                if (submitError) setSubmitError(null);
              }}
              onBlur={() => setTouchedUrl(true)}
              placeholder="https://authorised-target.example.com"
              className={`w-full pl-11 pr-4 py-3 text-base font-mono rounded-lg border bg-slate-950/80 text-white placeholder:text-slate-500 focus:outline-none focus:ring-2 transition-colors ${
                showUrlError
                  ? 'border-red-500 focus:ring-red-500/30'
                  : 'border-slate-700 focus:border-cyan-500 focus:ring-cyan-500/25'
              }`}
            />
          </div>
          {showUrlError && (
            <p className="mt-1.5 text-xs text-red-400">{urlEval.error}</p>
          )}
          {hostDisallowed && (
            <div
              role="alert"
              className="mt-2.5 flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-950/35 px-3 py-2 text-xs text-amber-200"
            >
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>
                Host <span className="font-mono font-semibold">{urlEval.hostname}</span> is not in the backend&apos;s{' '}
                <span className="font-mono">allowed_hosts</span> list. The backend may reject this scan unless the host is allowlisted.
              </span>
            </div>
          )}
        </div>

        {/* Client & Tester */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="scan-client" className="block text-sm font-medium text-slate-200 mb-1.5">
              Client name
            </label>
            <input
              id="scan-client"
              type="text"
              value={client}
              onChange={(e) => setClient(e.target.value)}
              placeholder="e.g. Meridian Systems Ltd"
              className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-700 bg-slate-950/80 text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25"
            />
          </div>
          <div>
            <label htmlFor="scan-tester" className="block text-sm font-medium text-slate-200 mb-1.5">
              Tester name
            </label>
            <input
              id="scan-tester"
              type="text"
              value={tester}
              onChange={(e) => setTester(e.target.value)}
              placeholder="e.g. Alex Mercer"
              className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-700 bg-slate-950/80 text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25"
            />
          </div>
        </div>

        {/* Tools */}
        <div>
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm font-semibold text-white">Scanners to run</span>
            <span className="text-xs text-slate-400 tabular-nums">
              {selectedTools.length} selected
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {TOOL_DEFINITIONS.map((tool) => {
              const Icon = tool.icon;
              const unavailable = Boolean(health && health.tools[tool.id] && !health.tools[tool.id].ok);
              const checked = !unavailable && selectedTools.includes(tool.id);

              return (
                <button
                  key={tool.id}
                  type="button"
                  role="checkbox"
                  aria-checked={checked}
                  disabled={unavailable}
                  onClick={() => toggleTool(tool.id)}
                  className={`text-left rounded-xl border p-4 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                    unavailable
                      ? 'border-slate-800 bg-slate-950/40 opacity-50 cursor-not-allowed'
                      : checked
                        ? 'border-cyan-500/75 bg-cyan-950/25'
                        : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Icon className={`w-4 h-4 ${checked ? 'text-cyan-400' : 'text-slate-400'}`} />
                      <span className="text-sm font-semibold text-white">{tool.name}</span>
                    </div>
                    <span
                      className={`w-5 h-5 rounded border flex items-center justify-center ${
                        checked
                          ? 'bg-cyan-600 border-cyan-600 text-white'
                          : 'border-slate-600 bg-transparent'
                      }`}
                    >
                      {checked && <Check className="w-3.5 h-3.5" />}
                    </span>
                  </div>
                  <p className="mt-2 text-xs text-slate-400 leading-relaxed">
                    {unavailable
                      ? health?.tools[tool.id]?.error || 'Unavailable on backend'
                      : tool.description}
                  </p>
                </button>
              );
            })}
          </div>
        </div>

        {/* Mode */}
        <div>
          <span className="block text-sm font-semibold text-white mb-2">Scan Mode</span>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <button
              type="button"
              role="radio"
              aria-checked={mode === 'safe'}
              onClick={() => setMode('safe')}
              className={`text-left rounded-xl border p-4 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                mode === 'safe'
                  ? 'border-cyan-500/75 bg-cyan-950/25'
                  : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-white">Safe (passive)</span>
                <span
                  className={`w-4 h-4 rounded-full border-2 flex items-center justify-center ${
                    mode === 'safe' ? 'border-cyan-400' : 'border-slate-600'
                  }`}
                >
                  {mode === 'safe' && <span className="w-2 h-2 rounded-full bg-cyan-400" />}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Non-intrusive passive checks, header analysis, and standard service discovery.
              </p>
            </button>

            <button
              type="button"
              role="radio"
              aria-checked={mode === 'full'}
              onClick={() => setMode('full')}
              className={`text-left rounded-xl border p-4 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                mode === 'full'
                  ? 'border-amber-500/75 bg-amber-950/25'
                  : 'border-slate-800 bg-slate-950/50 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-white">Full (active)</span>
                <span
                  className={`w-4 h-4 rounded-full border-2 flex items-center justify-center ${
                    mode === 'full' ? 'border-amber-400' : 'border-slate-600'
                  }`}
                >
                  {mode === 'full' && <span className="w-2 h-2 rounded-full bg-amber-400" />}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Active vulnerability probing and deeper parameter checks.
              </p>
            </button>
          </div>

          {mode === 'full' && (
            <div
              role="alert"
              className="mt-3 flex items-start gap-2.5 rounded-lg border border-amber-500/45 bg-amber-950/35 px-3.5 py-2.5 text-xs text-amber-200"
            >
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <span>
                Active scanning sends attack-style test requests. Only use with written client approval.
              </span>
            </div>
          )}
        </div>

        {/* Required Authorisation Checkbox */}
        <div className="pt-2 border-t border-slate-800">
          <label
            htmlFor="scan-authorised-checkbox"
            className="flex items-start gap-3 cursor-pointer select-none"
          >
            <input
              id="scan-authorised-checkbox"
              type="checkbox"
              checked={authorised}
              onChange={(e) => {
                setAuthorised(e.target.checked);
                if (submitError) setSubmitError(null);
              }}
              className="mt-0.5 w-4 h-4 rounded border-slate-600 bg-slate-900 text-cyan-500 focus:ring-cyan-500"
            />
            <span className="text-sm font-medium text-slate-200">
              I have written authorisation from the owner to test this target.
            </span>
          </label>
        </div>

        {submitError && (
          <div
            role="alert"
            className="rounded-lg border border-red-500/45 bg-red-950/40 px-3.5 py-2.5 text-xs text-red-200"
          >
            {submitError}
          </div>
        )}

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <p className="text-xs text-slate-400">
            {!backendReady
              ? 'Connect to a live FastAPI backend (or enable Demo mode in Settings) to start.'
              : authorised
                ? 'Authorisation confirmed. Ready to submit scan.'
                : 'Tick the written authorisation confirmation above to enable Start Scan.'}
          </p>

          <button
            type="submit"
            disabled={!canSubmit}
            className="inline-flex items-center justify-center gap-2 px-6 py-2.5 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-800 disabled:text-slate-500 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
          >
            {submitting ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Play className="w-4 h-4" />
            )}
            <span>{submitting ? 'Starting Scan...' : 'Start Scan'}</span>
          </button>
        </div>
      </form>
    </div>
  );
}
