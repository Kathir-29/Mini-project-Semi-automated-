import React, { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  Loader2,
  Maximize2,
  Send,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import type { ChatMessage, Finding, ScanRecord } from '../types/scan';
import { TOOL_LABELS } from '../utils/security';
import { MarkdownRenderer } from './MarkdownRenderer';
import { SeverityBadge } from './SeverityBadge';

interface AiChatPanelProps {
  mode: 'drawer' | 'page';
  messages: ChatMessage[];
  activeFinding: Finding | null;
  activeScan: ScanRecord | null;
  isLoading: boolean;
  error: string | null;
  onSendMessage: (text: string) => void;
  onClearContext: () => void;
  onClearChat: () => void;
  onCloseDrawer?: () => void;
  onExpandToPage?: () => void;
  onSelectFinding?: (finding: Finding) => void;
}

const QUICK_CHIPS = [
  'Explain simply',
  'Show fix code',
  'How to verify the fix',
  'Priority order to fix',
];

export function AiChatPanel({
  mode,
  messages,
  activeFinding,
  activeScan,
  isLoading,
  error,
  onSendMessage,
  onClearContext,
  onClearChat,
  onCloseDrawer,
  onExpandToPage,
  onSelectFinding,
}: AiChatPanelProps) {
  const [input, setInput] = useState('');
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length, isLoading]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = input.trim();
    if (!trimmed || isLoading) return;
    setInput('');
    onSendMessage(trimmed);
  };

  const handleChipClick = (chip: string) => {
    if (isLoading) return;
    if (chip === 'Priority order to fix' && !activeFinding && activeScan && activeScan.findings.length > 0) {
      const summaryLines = activeScan.findings
        .slice(0, 8)
        .map((f) => `- [${f.severity}] ${f.title} (${TOOL_LABELS[f.tool]} at ${f.location})`)
        .join('\n');
      onSendMessage(
        `Please give me the recommended priority order to fix these findings from ${activeScan.client} (${activeScan.url}), with rationale and verification steps:\n${summaryLines}`
      );
      return;
    }
    onSendMessage(chip);
  };

  const isDrawer = mode === 'drawer';

  return (
    <div
      className={
        isDrawer
          ? 'flex flex-col h-full bg-white dark:bg-[#0c1322] text-slate-900 dark:text-slate-100'
          : 'flex flex-col h-[calc(100vh-11.5rem)] min-h-[540px] max-w-5xl mx-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/80 backdrop-blur-md overflow-hidden'
      }
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="p-2 rounded-lg bg-cyan-100 dark:bg-cyan-500/15 text-cyan-700 dark:text-cyan-400 shrink-0">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white truncate">
              AI Remediation Advisor
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
              Defensive security fixes · Powered by Gemini
            </p>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {messages.length > 0 && (
            <button
              type="button"
              onClick={onClearChat}
              aria-label="Clear chat conversation"
              title="Clear conversation"
              className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <Trash2 className="w-4 h-4" />
            </button>
          )}
          {isDrawer && onExpandToPage && (
            <button
              type="button"
              onClick={onExpandToPage}
              aria-label="Open AI chat as full page"
              title="Open full page"
              className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <Maximize2 className="w-4 h-4" />
            </button>
          )}
          {isDrawer && onCloseDrawer && (
            <button
              type="button"
              onClick={onCloseDrawer}
              aria-label="Close AI remediation panel"
              className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {/* Active Finding Context Bar */}
      {activeFinding && (
        <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 bg-cyan-50/70 dark:bg-cyan-950/25 flex items-start justify-between gap-3 shrink-0">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={activeFinding.severity} size="xs" />
              <span className="text-xs font-medium text-slate-600 dark:text-slate-300">
                {TOOL_LABELS[activeFinding.tool]}
              </span>
              <span aria-hidden="true" className="text-slate-400">
                ·
              </span>
              <span className="text-xs font-mono text-slate-600 dark:text-slate-400 truncate max-w-xs">
                {activeFinding.location}
              </span>
            </div>
            <p className="mt-1 text-xs font-semibold text-slate-900 dark:text-white truncate">
              {activeFinding.title}
            </p>
          </div>
          <button
            type="button"
            onClick={onClearContext}
            aria-label="Clear selected vulnerability context"
            className="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-white px-2 py-1 rounded hover:bg-slate-200/70 dark:hover:bg-slate-800 shrink-0"
          >
            Clear
          </button>
        </div>
      )}

      {/* Optional Finding Selector in Full Page when no finding selected */}
      {!isDrawer && !activeFinding && activeScan && activeScan.findings.length > 0 && onSelectFinding && (
        <div className="px-5 py-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex flex-wrap items-center gap-2 shrink-0">
          <label
            htmlFor="chat-finding-select"
            className="text-xs font-medium text-slate-600 dark:text-slate-400"
          >
            Load finding context:
          </label>
          <select
            id="chat-finding-select"
            defaultValue=""
            onChange={(e) => {
              const found = activeScan.findings.find((f) => f.id === e.target.value);
              if (found) onSelectFinding(found);
            }}
            className="text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 px-2.5 py-1.5 max-w-md focus:outline-none focus:border-cyan-500"
          >
            <option value="">Choose a finding from {activeScan.client}...</option>
            {activeScan.findings.map((f) => (
              <option key={f.id} value={f.id}>
                [{f.severity}] {f.title} ({TOOL_LABELS[f.tool]})
              </option>
            ))}
          </select>
        </div>
      )}

      {/* Message List */}
      <div className="flex-1 overflow-y-auto px-5 py-5 space-y-4">
        {messages.length === 0 ? (
          <div className="py-10 text-center max-w-md mx-auto space-y-3">
            <div className="w-11 h-11 rounded-xl bg-cyan-100 dark:bg-cyan-500/15 text-cyan-700 dark:text-cyan-400 flex items-center justify-center mx-auto">
              <Sparkles className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-slate-900 dark:text-white">
              Ask how to remediate any finding
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Get plain-language explanations, business risk summaries, secure code examples in PHP, Node.js, Python, and Java, plus verification steps. Defensive guidance only.
            </p>
          </div>
        ) : (
          messages.map((msg) => (
            <div
              key={msg.id}
              className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
            >
              <div
                className={`max-w-[92%] sm:max-w-[85%] rounded-xl px-4 py-3 ${
                  msg.role === 'user'
                    ? 'bg-cyan-600 text-white text-sm leading-relaxed whitespace-pre-wrap'
                    : 'border border-slate-200 dark:border-slate-800 bg-slate-50/90 dark:bg-slate-900/90'
                }`}
              >
                {msg.role === 'user' ? (
                  msg.content
                ) : (
                  <MarkdownRenderer content={msg.content} />
                )}
              </div>
            </div>
          ))
        )}

        {isLoading && (
          <div className="flex justify-start">
            <div className="inline-flex items-center gap-2.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900 px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
              <Loader2 className="w-4 h-4 animate-spin text-cyan-500" />
              <span>Preparing defensive remediation steps...</span>
            </div>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="rounded-xl border border-red-300 dark:border-red-500/40 bg-red-50 dark:bg-red-950/35 px-4 py-3 text-xs text-red-800 dark:text-red-300 flex items-start gap-2.5"
          >
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}

        <div ref={bottomRef} />
      </div>

      {/* Quick Action Chips & Input Composer */}
      <div className="px-4 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/50 space-y-3 shrink-0">
        <div className="flex flex-wrap gap-1.5">
          {QUICK_CHIPS.map((chip) => (
            <button
              key={chip}
              type="button"
              disabled={isLoading}
              onClick={() => handleChipClick(chip)}
              className="px-2.5 py-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium text-slate-700 dark:text-slate-300 hover:border-cyan-500 hover:text-cyan-700 dark:hover:text-cyan-300 disabled:opacity-50 transition-colors whitespace-nowrap"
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
            aria-label="Ask a defensive security question"
            placeholder="Ask a follow-up question (e.g. Show a Node.js Express fix)..."
            className="flex-1 px-3.5 py-2.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:border-cyan-500 focus:ring-2 focus:ring-cyan-500/25"
          />
          <button
            type="submit"
            disabled={isLoading || !input.trim()}
            aria-label="Send message"
            className="inline-flex items-center justify-center p-2.5 rounded-lg bg-cyan-600 text-white hover:bg-cyan-500 disabled:bg-slate-300 dark:disabled:bg-slate-800 disabled:text-slate-500 transition-colors shrink-0"
          >
            <Send className="w-4 h-4" />
          </button>
        </form>
      </div>
    </div>
  );
}
