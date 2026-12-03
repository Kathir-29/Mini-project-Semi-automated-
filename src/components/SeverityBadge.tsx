import type { Severity } from '../types';

export const SEVERITY_HEX: Record<Severity, string> = {
  Critical: '#ef4444',
  High: '#f97316',
  Medium: '#eab308',
  Low: '#3b82f6',
  Info: '#64748b',
};

const BADGE_CLASSES: Record<Severity, string> = {
  Critical: 'bg-red-500/20 text-red-200 border-red-500/50',
  High: 'bg-orange-500/20 text-orange-200 border-orange-500/50',
  Medium: 'bg-yellow-500/20 text-yellow-200 border-yellow-500/50',
  Low: 'bg-blue-500/20 text-blue-200 border-blue-500/50',
  Info: 'bg-slate-500/20 text-slate-300 border-slate-500/45',
};

export function SeverityBadge({
  severity,
  size = 'sm',
}: {
  severity: Severity;
  size?: 'xs' | 'sm';
}) {
  const padding = size === 'xs' ? 'px-1.5 py-0.5 text-[11px]' : 'px-2 py-0.5 text-xs';
  return (
    <span
      className={`inline-flex items-center font-semibold tracking-tight rounded border whitespace-nowrap shrink-0 ${padding} ${BADGE_CLASSES[severity]}`}
    >
      {severity}
    </span>
  );
}
