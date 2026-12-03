import React, { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Loader2,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
} from 'lucide-react';
import { useAppContext } from '../context/AppContext';
import { TOOL_LABELS } from '../utils/security';
import { MarkdownRenderer } from './MarkdownRenderer';
import { SeverityBadge } from './SeverityBadge';

const QUICK_ACTIONS = [
  'Explain simply',
  'Show fix code',
  'How to verify the fix',
  'Priority order to fix',
];

export function AiAdvisorPage() {
  const {
    currentScan,
    aiMessages,
    aiFindingContext,
    aiLoading,
    aiError,
    setAiFindingContext,
    askAiAboutFinding,
    sendAiMessage,
    retryLastAiMessage,
    clearAiChat,
  } = useAppContext();

  const [input, setInput] = useState('');
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [aiMessages.length, aiMessages[aiMessages.length - 1]?.text.length, aiLoading]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || aiLoading) return;
    setInput('');
    void sendAiMessage(trimmed);
  };

  const handleQuickAction = (action: string) => {
    if (aiLoading) return;
    if (
      action === 'Priority order to fix' &&
      !aiFindingContext &&
      currentScan &&
      currentScan.findings.length > 0
    ) {
      const active = currentScan.findings.filter((f) => f.status !== 'false_positive').slice(0, 10);
      const summaryLines = active
        .map((f) => `- [${f.severity}] ${f.title} (${TOOL_LABELS[f.tool]} at ${f.location})`)
        .join('\n');
      void sendAiMessage(
        `Give me the recommended priority order to fix these active findings, with business rationale and how to verify each fix:\n${summaryLines}`
      );
      return;
    }
    void sendAiMessage(action);
  };

  const selectableFindings = currentScan
    ? currentScan.findings.filter((f) => f.status !== 'false_positive')
    : [];

  return (
    <div className="max-w-5xl mx-auto flex flex-col h-[calc(100vh-11rem)] min-h-[540px] rounded-xl border border-slate-800 bg-[#0d1629]/95 overflow-hidden">
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="p-2 rounded-lg bg-cyan-500/15 text-cyan-400 shrink-0">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <h1 className="text-base font-semibold text-white truncate">AI Advisor</h1>
            <p className="text-xs text-slate-400 truncate">
              Defensive remediation guidance with streaming responses · No exploit payloads
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          {selectableFindings.length > 0 && (
            <select
              aria-label="Load a finding as AI context"
              value={aiFindingContext?.id || ''}
              onChange={(e) => {
                const chosen = selectableFindings.find((f) => f.id === e.target.value);
                if (chosen) {
                  askAiAboutFinding(chosen);
                } else {
                  setAiFindingContext(null);
                }
              }}
              className="text-xs rounded-lg border border-slate-700 bg-slate-950 text-slate-200 px-2.5 py-1.5 max-w-[260px] focus:outline-none focus:border-cyan-500"
            >
              <option value="">Load finding into AI Advisor...</option>
              {selectableFindings.map((f) => (
                <option key={f.id} value={f.id}>
                  [{f.severity}] {f.title} ({TOOL_LABELS[f.tool]})
                </option>
              ))}
            </select>
          )}

          {aiMessages.length > 0 && (
            <button
              type="button"
              onClick={clearAiChat}
              aria-label="Clear AI Advisor conversation"
              className="p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
            >
              <Trash2 className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {/* Active Finding Context Banner */}
      {aiFindingContext && (
        <div className="px-5 py-3 border-b border-slate-800 bg-cyan-950/30 flex items-center justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={aiFindingContext.severity} size="xs" />
              <span className="text-xs text-slate-300">{TOOL_LABELS[aiFindingContext.tool]}</span>
              <span aria-hidden="true" className="text-slate-600">
                ·
              </span>
              <span className="text-xs font-mono text-slate-400 truncate max-w-md">
                {aiFindingContext.location}
              </span>
            </div>
            <p className="mt-1 text-xs font-semibold text-white truncate">
              {aiFindingContext.title}
            </p>
          </div>
          <button
            type="button"
            onClick={() => setAiFindingContext(null)}
            className="text-xs text-slate-400 hover:text-white px-2.5 py-1 rounded-md hover:bg-slate-800 shrink-0"
          >
            Clear context
          </button>
        </div>
      )}

      {/* Messages */}
      <div className="flex-1 overflow-y-auto px-5 py-5 space-y-4">
        {aiMessages.length === 0 ? (
          <div className="py-12 text-center max-w-md mx-auto space-y-3">
            <div className="w-11 h-11 rounded-xl bg-cyan-500/15 text-cyan-400 flex items-center justify-center mx-auto">
              <Sparkles className="w-5 h-5" />
            </div>
            <h2 className="text-base font-semibold text-white">
              Defensive Web Security Remediation Advisor
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Select a finding from any report (&ldquo;Ask AI how to fix&rdquo;) or pick one above to receive plain-language explanations, business risk summaries, secure PHP / Node.js / Python / Java fix code, and verification steps.
            </p>
          </div>
        ) : (
          aiMessages.map((msg) => (
            <div
              key={msg.id}
              className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
            >
              <div
                className={`max-w-[92%] sm:max-w-[85%] rounded-xl px-4 py-3 ${
                  msg.role === 'user'
                    ? 'bg-cyan-600 text-white text-sm leading-relaxed whitespace-pre-wrap'
                    : 'border border-slate-800 bg-slate-900/90 text-slate-200'
                }`}
              >
                {msg.role === 'user' ? (
                  msg.text
                ) : msg.text ? (
                  <MarkdownRenderer content={msg.text} />
                ) : (
                  <span className="inline-flex items-center gap-2 text-xs text-slate-400">
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-400" />
                    Streaming remediation guidance...
                  </span>
                )}
              </div>
            </div>
          ))
        )}

        {aiError && (
          <div
            role="alert"
            className="rounded-xl border border-red-500/45 bg-red-950/35 px-4 py-3.5 text-xs text-red-200 space-y-2.5"
          >
            <div className="flex items-start gap-2.5">
              <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
              <div className="min-w-0">
                <p className="font-semibold text-red-100">
                  AI request failed ({aiError.cause.replace('_', ' ')})
                </p>
                <p className="mt-1 leading-relaxed">{aiError.message}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void retryLastAiMessage()}
              disabled={aiLoading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-red-500/20 hover:bg-red-500/30 border border-red-500/40 text-red-100 font-semibold disabled:opacity-50"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Retry
            </button>
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Quick Actions & Input */}
      <div className="px-4 py-3.5 border-t border-slate-800 bg-[#081020] space-y-3 shrink-0">
        <div className="flex flex-wrap gap-1.5">
          {QUICK_ACTIONS.map((chip) => (
            <button
              key={chip}
              type="button"
              disabled={aiLoading}
              onClick={() => handleQuickAction(chip)}
              className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 text-xs font-medium text-slate-200 hover:border-cyan-500 hover:text-cyan-300 disabled:opacity-50 transition-colors whitespace-nowrap"
            >
              {chip}
            </button>
          ))}
        </div>

        <form onSubmit={handleSubmit} className="flex items-center gap-2">
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            aria-label="Ask a defensive remediation question"
            placeholder="Ask a follow-up question (e.g. Show secure Python FastAPI fix)..."
            className="flex-1 px-3.5 py-2.5 text-sm rounded-lg border border-slate-700 bg-slate-950 text-white placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25"
          />
          <button
            type="submit"
            disabled={aiLoading || !input.trim()}
            aria-label="Send message"
            className="inline-flex items-center justify-center p-2.5 rounded-lg bg-cyan-600 text-white hover:bg-cyan-500 disabled:bg-slate-800 disabled:text-slate-500 transition-colors shrink-0"
          >
            {aiLoading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Send className="w-4 h-4" />}
          </button>
        </form>
      </div>
    </div>
  );
}
