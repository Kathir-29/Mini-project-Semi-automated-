import React, { useState } from 'react';
import {
  AlertTriangle,
  Check,
  Database,
  Globe,
  Play,
  Radar,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { ScanMode, ScanRequestPayload, ToolId } from '../types/scan';
import { validateTargetUrl } from '../utils/security';

interface NewScanPageProps {
  onStartScan: (payload: ScanRequestPayload) => void;
  demoMode: boolean;
  isScanning: boolean;
}

const TOOL_CARDS: Array<{
  id: ToolId;
  name: string;
  description: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: 'zap',
    name: 'OWASP ZAP',
    description: 'Inspects HTTP security headers, cookies, XSS, CORS, and OWASP Top 10 web flaws.',
    icon: ShieldAlert,
  },
  {
    id: 'nmap',
    name: 'Nmap',
    description: 'Discovers open TCP/UDP ports, running network services, versions, and risky exposures.',
    icon: Radar,
  },
  {
    id: 'sqlmap',
    name: 'sqlmap',
    description: 'Tests query and form parameters for SQL injection vulnerabilities and identifies DBMS.',
    icon: Database,
  },
];

export function NewScanPage({ onStartScan, demoMode, isScanning }: NewScanPageProps) {
  const [url, setUrl] = useState('');
  const [client, setClient] = useState('');
  const [tester, setTester] = useState('');
  const [authorized, setAuthorized] = useState(false);
  const [selectedTools, setSelectedTools] = useState<ToolId[]>(['zap', 'nmap', 'sqlmap']);
  const [mode, setMode] = useState<ScanMode>('safe');
  const [touchedUrl, setTouchedUrl] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const urlCheck = validateTargetUrl(url);
  const showUrlError = touchedUrl && url.trim().length > 0 && !urlCheck.valid;

  const toggleTool = (toolId: ToolId) => {
    setSelectedTools((prev) =>
      prev.includes(toolId) ? prev.filter((t) => t !== toolId) : [...prev, toolId]
    );
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setTouchedUrl(true);

    const check = validateTargetUrl(url);
    if (!check.valid || !check.normalized) {
      setFormError(check.error ?? 'Please enter a valid http:// or https:// URL.');
      return;
    }
    if (!authorized) {
      setFormError('Written client authorization is required before starting a scan.');
      return;
    }
    if (selectedTools.length === 0) {
      setFormError('Select at least one scanner tool to run.');
      return;
    }

    setFormError(null);
    onStartScan({
      url: check.normalized,
      client: client.trim() || new URL(check.normalized).hostname,
      tester: tester.trim() || 'Lead Security Analyst',
      tools: selectedTools,
      mode,
    });
  };

  const canStart = authorized && !isScanning && selectedTools.length > 0;

  return (
    <div className="max-w-4xl mx-auto space-y-4">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-2">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white text-balance">
            New Security Assessment
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Configure an authorized vulnerability scan across OWASP ZAP, Nmap, and sqlmap.
          </p>
        </div>
        {demoMode && (
          <div className="text-xs font-medium text-cyan-700 dark:text-cyan-400">
            Demo simulation enabled · Instant offline results
          </div>
        )}
      </div>

      {/* Authorization Policy Banner */}
      <div
        role="note"
        className="flex items-start gap-3 rounded-xl border border-amber-300/80 dark:border-amber-500/30 bg-amber-50/90 dark:bg-amber-950/30 px-4 py-3 text-amber-950 dark:text-amber-200"
      >
        <ShieldCheck className="w-5 h-5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
        <p className="text-sm font-medium leading-relaxed">
          Only scan systems you own or are authorized to test. Written client consent is mandatory for every assessment.
        </p>
      </div>

      {/* Scan Configuration Form */}
      <form
        onSubmit={handleSubmit}
        noValidate
        className="rounded-xl border border-slate-200 dark:border-slate-800/90 bg-white/90 dark:bg-slate-900/75 backdrop-blur-md p-5 sm:p-6 space-y-5"
      >
        {/* Target URL */}
        <div>
          <label
            htmlFor="target-url-input"
            className="block text-sm font-semibold text-slate-900 dark:text-slate-100 mb-1.5"
          >
            Enter client website URL
          </label>
          <div className="relative">
            <Globe className="w-5 h-5 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              id="target-url-input"
              type="url"
              value={url}
              onChange={(e) => {
                setUrl(e.target.value);
                if (formError) setFormError(null);
              }}
              onBlur={() => setTouchedUrl(true)}
              placeholder="https://client-application.com"
              autoComplete="url"
              required
              aria-invalid={showUrlError}
              className={`w-full pl-11 pr-4 py-3 text-base font-mono rounded-lg border bg-slate-50 dark:bg-slate-950/80 text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 transition-colors ${
                showUrlError
                  ? 'border-red-500 focus:ring-red-500/30'
                  : 'border-slate-300 dark:border-slate-700 focus:border-cyan-500 focus:ring-cyan-500/25'
              }`}
            />
          </div>
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
            {showUrlError ? (
              <p className="text-xs font-medium text-red-600 dark:text-red-400">
                {urlCheck.error}
              </p>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Must begin with <span className="font-mono">http://</span> or{' '}
                <span className="font-mono">https://</span>
              </p>
            )}
            <button
              type="button"
              onClick={() => {
                setUrl('https://portal.acme-retail.example');
                if (!client) setClient('Acme Retail Systems');
                if (!tester) setTester('Priya Nair');
                setTouchedUrl(true);
                setFormError(null);
              }}
              className="text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:underline"
            >
              Fill sample target
            </button>
          </div>
        </div>

        {/* Client & Tester Fields */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label
              htmlFor="client-name-input"
              className="block text-sm font-medium text-slate-800 dark:text-slate-200 mb-1.5"
            >
              Client name
            </label>
            <input
              id="client-name-input"
              type="text"
              value={client}
              onChange={(e) => setClient(e.target.value)}
              placeholder="e.g. Northstar Health Systems"
              className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/80 text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25 transition-colors"
            />
          </div>
          <div>
            <label
              htmlFor="tester-name-input"
              className="block text-sm font-medium text-slate-800 dark:text-slate-200 mb-1.5"
            >
              Tester name
            </label>
            <input
              id="tester-name-input"
              type="text"
              value={tester}
              onChange={(e) => setTester(e.target.value)}
              placeholder="e.g. Jordan Reyes, OSCP"
              className="w-full px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/80 text-slate-900 dark:text-white placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25 transition-colors"
            />
          </div>
        </div>

        {/* Tool Selection */}
        <div>
          <div className="flex items-center justify-between mb-2.5">
            <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Scanner Modules
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {selectedTools.length} of 3 selected
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
            {TOOL_CARDS.map((tool) => {
              const Icon = tool.icon;
              const active = selectedTools.includes(tool.id);
              return (
                <button
                  key={tool.id}
                  type="button"
                  role="checkbox"
                  aria-checked={active}
                  onClick={() => toggleTool(tool.id)}
                  className={`text-left rounded-xl border p-4 transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                    active
                      ? 'border-cyan-500/80 bg-cyan-50/60 dark:bg-cyan-950/25'
                      : 'border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/40 opacity-75 hover:opacity-100'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <Icon
                        className={`w-4 h-4 ${
                          active ? 'text-cyan-600 dark:text-cyan-400' : 'text-slate-400'
                        }`}
                      />
                      <span className="text-sm font-semibold text-slate-900 dark:text-white">
                        {tool.name}
                      </span>
                    </div>
                    <span
                      className={`w-5 h-5 rounded flex items-center justify-center border transition-colors ${
                        active
                          ? 'bg-cyan-600 border-cyan-600 text-white'
                          : 'border-slate-300 dark:border-slate-600 bg-transparent'
                      }`}
                    >
                      {active && <Check className="w-3.5 h-3.5" />}
                    </span>
                  </div>
                  <p className="mt-2.5 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {tool.description}
                  </p>
                </button>
              );
            })}
          </div>
        </div>

        {/* Scan Mode Selector */}
        <div>
          <span className="block text-sm font-semibold text-slate-900 dark:text-slate-100 mb-2.5">
            Scan Mode
          </span>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <button
              type="button"
              role="radio"
              aria-checked={mode === 'safe'}
              onClick={() => setMode('safe')}
              className={`text-left rounded-xl border p-4 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                mode === 'safe'
                  ? 'border-cyan-500/80 bg-cyan-50/60 dark:bg-cyan-950/25'
                  : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-slate-900 dark:text-white">
                  Safe (passive, non-intrusive)
                </span>
                <span
                  className={`w-4 h-4 rounded-full border-2 flex items-center justify-center ${
                    mode === 'safe' ? 'border-cyan-500' : 'border-slate-400 dark:border-slate-600'
                  }`}
                >
                  {mode === 'safe' && <span className="w-2 h-2 rounded-full bg-cyan-500" />}
                </span>
              </div>
              <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">
                Inspects headers, cookies, TLS, service banners, and non-destructive parameter checks without altering application state.
              </p>
            </button>

            <button
              type="button"
              role="radio"
              aria-checked={mode === 'full'}
              onClick={() => setMode('full')}
              className={`text-left rounded-xl border p-4 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
                mode === 'full'
                  ? 'border-orange-500/80 bg-orange-50/60 dark:bg-orange-950/25'
                  : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="text-sm font-semibold text-slate-900 dark:text-white">
                  Full (active scan)
                </span>
                <span
                  className={`w-4 h-4 rounded-full border-2 flex items-center justify-center ${
                    mode === 'full' ? 'border-orange-500' : 'border-slate-400 dark:border-slate-600'
                  }`}
                >
                  {mode === 'full' && <span className="w-2 h-2 rounded-full bg-orange-500" />}
                </span>
              </div>
              <p className="mt-1.5 text-xs text-slate-600 dark:text-slate-400">
                Runs active ZAP probing, expanded Nmap version checks, and deeper sqlmap verification. Use in approved windows.
              </p>
            </button>
          </div>

          {mode === 'full' && (
            <div
              role="alert"
              className="mt-3 flex items-start gap-2.5 rounded-lg border border-orange-300 dark:border-orange-500/40 bg-orange-50 dark:bg-orange-950/30 px-3.5 py-2.5 text-xs text-orange-900 dark:text-orange-200"
            >
              <AlertTriangle className="w-4 h-4 text-orange-600 dark:text-orange-400 shrink-0 mt-0.5" />
              <span>
                <strong>Active Scan Warning:</strong> Full mode sends active probes that may trigger WAF alerts, rate limits, or elevated server load. Ensure you have explicit approval for active testing on this environment.
              </span>
            </div>
          )}
        </div>

        {/* Mandatory Written Authorization Checkbox */}
        <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
          <label
            htmlFor="authorization-checkbox"
            className="flex items-start gap-3 cursor-pointer select-none"
          >
            <input
              id="authorization-checkbox"
              type="checkbox"
              checked={authorized}
              onChange={(e) => {
                setAuthorized(e.target.checked);
                if (formError) setFormError(null);
              }}
              className="mt-0.5 w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-cyan-600 focus:ring-cyan-500 cursor-pointer"
            />
            <span className="text-sm font-medium text-slate-800 dark:text-slate-200 leading-relaxed">
              I confirm I have written permission from the client to test this website.
            </span>
          </label>
        </div>

        {formError && (
          <div
            role="alert"
            className="rounded-lg border border-red-300 dark:border-red-500/40 bg-red-50 dark:bg-red-950/35 px-3.5 py-2.5 text-xs font-medium text-red-800 dark:text-red-300"
          >
            {formError}
          </div>
        )}

        {/* Submit Action */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {authorized
              ? 'Authorization confirmed. Ready to launch assessment.'
              : 'Check the authorization confirmation above to enable scanning.'}
          </p>
          <button
            type="submit"
            disabled={!canStart}
            className="inline-flex items-center justify-center gap-2 px-6 py-3 rounded-lg text-sm font-semibold text-white bg-cyan-600 hover:bg-cyan-500 disabled:bg-slate-300 dark:disabled:bg-slate-800 disabled:text-slate-500 dark:disabled:text-slate-500 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0"
          >
            <Play className="w-4 h-4" />
            <span>{isScanning ? 'Scan Running...' : 'Start Scan'}</span>
          </button>
        </div>
      </form>
    </div>
  );
}
