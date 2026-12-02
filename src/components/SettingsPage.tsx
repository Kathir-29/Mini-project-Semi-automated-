import React, { useRef, useState } from 'react';
import {
  CheckCircle2,
  Download,
  Loader2,
  Server,
  Trash2,
  Upload,
  XCircle,
} from 'lucide-react';
import type { AppSettings, ScanRecord } from '../types/scan';
import { testBackendConnection } from '../services/scanApi';
import { validateImportedScans } from '../utils/security';
import { ConfirmDialog } from './ConfirmDialog';

interface SettingsPageProps {
  settings: AppSettings;
  scans: ScanRecord[];
  onUpdateSettings: (patch: Partial<AppSettings>) => void;
  onImportScans: (scans: ScanRecord[]) => void;
  onClearAllData: () => void;
  onNotify: (type: 'success' | 'error' | 'info' | 'warning', title: string, description?: string) => void;
}

export function SettingsPage({
  settings,
  scans,
  onUpdateSettings,
  onImportScans,
  onClearAllData,
  onNotify,
}: SettingsPageProps) {
  const [backendInput, setBackendInput] = useState(settings.backendUrl);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{
    reachable: boolean;
    message: string;
  } | null>(null);
  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleSaveBackendUrl = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = backendInput.trim() || 'http://localhost:8000';
    setBackendInput(trimmed);
    onUpdateSettings({ backendUrl: trimmed });
    onNotify('success', 'Backend URL saved', trimmed);
  };

  const handleTestConnection = async () => {
    const trimmed = backendInput.trim() || 'http://localhost:8000';
    onUpdateSettings({ backendUrl: trimmed });
    setTesting(true);
    setTestResult(null);
    const res = await testBackendConnection(trimmed);
    setTestResult({ reachable: res.reachable, message: res.message });
    setTesting(false);
    if (res.reachable) {
      onNotify('success', 'Scanner backend connected', res.message);
    } else {
      onNotify('warning', 'Backend unreachable', 'Demo Mode remains available for testing.');
    }
  };

  const handleExportJson = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      application: 'SecAssess',
      version: 1,
      scans,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `secassess-scans-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    onNotify('success', 'Scan history exported', `${scans.length} scan records saved as JSON.`);
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      const result = validateImportedScans(parsed);
      if (!result.valid || !result.scans) {
        onNotify('error', 'Import failed', result.error || 'Invalid scan JSON file.');
        return;
      }
      onImportScans(result.scans);
      onNotify(
        'success',
        'Scans imported',
        `Loaded ${result.scans.length} scan record(s) into history.`
      );
    } catch {
      onNotify('error', 'Import failed', 'Could not parse JSON file.');
    } finally {
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  };

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 dark:text-white">
          Settings
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Configure your scanner backend connection, demo simulation mode, and local scan data portability.
        </p>
      </div>

      {/* Scanner Backend Connection */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 p-6 space-y-5">
        <div className="flex items-start gap-3">
          <Server className="w-5 h-5 text-cyan-600 dark:text-cyan-400 shrink-0 mt-0.5" />
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">
              Scanner Backend API
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Connect to your self-hosted SecAssess orchestrator serving OWASP ZAP, Nmap, and sqlmap over REST + Server-Sent Events.
            </p>
          </div>
        </div>

        <form onSubmit={handleSaveBackendUrl} className="space-y-3">
          <label
            htmlFor="backend-url-input"
            className="block text-sm font-medium text-slate-800 dark:text-slate-200"
          >
            Backend URL
          </label>
          <div className="flex flex-col sm:flex-row gap-2.5">
            <input
              id="backend-url-input"
              type="url"
              value={backendInput}
              onChange={(e) => setBackendInput(e.target.value)}
              placeholder="http://localhost:8000"
              className="flex-1 px-3.5 py-2.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/80 text-slate-900 dark:text-white focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25"
            />
            <button
              type="button"
              onClick={handleTestConnection}
              disabled={testing}
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg text-sm font-semibold border border-cyan-500/50 text-cyan-700 dark:text-cyan-300 hover:bg-cyan-50 dark:hover:bg-cyan-950/40 disabled:opacity-60 transition-colors whitespace-nowrap"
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
        </form>

        {testResult && (
          <div
            role="status"
            className={`flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs ${
              testResult.reachable
                ? 'border-emerald-300 dark:border-emerald-500/40 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-300'
                : 'border-amber-300 dark:border-amber-500/40 bg-amber-50 dark:bg-amber-950/30 text-amber-900 dark:text-amber-200'
            }`}
          >
            {testResult.reachable ? (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            ) : (
              <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
            )}
            <span>{testResult.message}</span>
          </div>
        )}

        {/* Demo Mode Toggle */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Demo Mode Simulation
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Simulate live progress, logs, and realistic findings for ZAP, Nmap, and sqlmap without a running backend. Automatically activates as a fallback if the backend is unreachable.
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={settings.demoMode}
            aria-label="Toggle Demo Mode"
            onClick={() => {
              const next = !settings.demoMode;
              onUpdateSettings({ demoMode: next });
              onNotify(
                'info',
                next ? 'Demo mode enabled' : 'Live backend mode enabled',
                next
                  ? 'Scans will run locally with realistic simulated findings.'
                  : `Scans will call ${settings.backendUrl} (with automatic demo fallback if unreachable).`
              );
            }}
            className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border-2 border-transparent transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500 ${
              settings.demoMode ? 'bg-cyan-600' : 'bg-slate-300 dark:bg-slate-700'
            }`}
          >
            <span
              className={`pointer-events-none inline-block h-5 w-5 transform rounded-full bg-white shadow-sm transition-transform ${
                settings.demoMode ? 'translate-x-5' : 'translate-x-0'
              }`}
            />
          </button>
        </div>
      </div>

      {/* Data Management */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/75 p-6 space-y-5">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">
            Scan Data &amp; Portability
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Export scan history to JSON for archiving, import previously saved assessments, or clear all browser storage.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={handleExportJson}
            disabled={scans.length === 0}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-medium border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors"
          >
            <Download className="w-4 h-4" />
            Export scan JSON ({scans.length})
          </button>

          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg text-sm font-medium border border-slate-300 dark:border-slate-700 text-slate-800 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <Upload className="w-4 h-4" />
            Import scan JSON
          </button>
          <input
            ref={fileInputRef}
            type="file"
            accept="application/json,.json"
            onChange={handleImportFile}
            className="hidden"
          />
        </div>

        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-red-700 dark:text-red-400">
              Clear All Local Data
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Permanently deletes all saved scan history and active session results from localStorage.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setConfirmClearOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-semibold text-white bg-red-600 hover:bg-red-700 transition-colors whitespace-nowrap shrink-0 self-start sm:self-auto"
          >
            <Trash2 className="w-4 h-4" />
            Clear all data
          </button>
        </div>
      </div>

      <ConfirmDialog
        open={confirmClearOpen}
        title="Clear all saved scan data?"
        description="This will remove all stored assessments and findings from this browser. Export a JSON backup first if you want to keep a copy."
        confirmLabel="Clear All Data"
        onCancel={() => setConfirmClearOpen(false)}
        onConfirm={() => {
          setConfirmClearOpen(false);
          onClearAllData();
        }}
      />
    </div>
  );
}
