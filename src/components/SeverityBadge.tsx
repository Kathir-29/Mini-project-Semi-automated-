import type { Severity } from '../types/scan';

export const SEVERITY_HEX: Record<Severity, string> = {
  Critical: '#991b1b',
  High: '#dc2626',
  Medium: '#ea580c',
  Low: '#ca8a04',
  Info: '#3b82f6',
};

const BADGE_CLASSES: Record<Severity, string> = {
  Critical:
    'bg-red-950/90 text-red-100 border-red-800/80 dark:bg-red-950 dark:text-red-200 dark:border-red-700/80',
  High:
    'bg-red-100 text-red-800 border-red-300 dark:bg-red-500/15 dark:text-red-300 dark:border-red-500/35',
  Medium:
    'bg-orange-100 text-orange-800 border-orange-300 dark:bg-orange-500/15 dark:text-orange-300 dark:border-orange-500/35',
  Low:
    'bg-amber-100 text-amber-900 border-amber-300 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/35',
  Info:
    'bg-sky-100 text-sky-800 border-sky-300 dark:bg-sky-500/15 dark:text-sky-300 dark:border-sky-500/35',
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
