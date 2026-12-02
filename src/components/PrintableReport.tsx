import type { Finding, ScanRecord, ToolId } from '../types/scan';
import {
  calculateSecurityScore,
  countBySeverity,
  formatDateShort,
  SEVERITY_RANK,
  TOOL_LABELS,
} from '../utils/security';

interface PrintableReportProps {
  scan: ScanRecord;
  tool: ToolId;
  findings: Finding[];
}

export function PrintableReport({ scan, tool, findings }: PrintableReportProps) {
  const counts = countBySeverity(findings);
  const { score, grade, label } = calculateSecurityScore(findings);
  const sorted = [...findings].sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
  );

  return (
    <div className="print-only text-slate-900 bg-white">
      {/* Cover Page */}
      <section className="print-break-after py-12 flex flex-col justify-between min-h-[240mm] border-b border-slate-200">
        <div>
          <p className="text-xs font-semibold tracking-wider uppercase text-cyan-700">
            SecAssess – Authorized Web Vulnerability Assessment
          </p>
          <h1 className="mt-4 text-4xl font-bold tracking-tight text-slate-950">
            {TOOL_LABELS[tool]} Security Report
          </h1>
          <p className="mt-3 text-base text-slate-600 max-w-xl">
            Confidential technical findings and remediation guidance prepared exclusively for{' '}
            <strong className="text-slate-900">{scan.client}</strong>.
          </p>

          <div className="mt-10 grid grid-cols-2 gap-6 border-y border-slate-300 py-6 text-sm">
            <div>
              <p className="text-xs text-slate-500">Client Organization</p>
              <p className="mt-1 font-semibold text-slate-900">{scan.client}</p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Target Website URL</p>
              <p className="mt-1 font-mono font-semibold text-slate-900 break-all">{scan.url}</p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Security Tester</p>
              <p className="mt-1 font-semibold text-slate-900">{scan.tester}</p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Assessment Date</p>
              <p className="mt-1 font-semibold text-slate-900">{formatDateShort(scan.startedAt)}</p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Scanner Module</p>
              <p className="mt-1 font-semibold text-slate-900">{TOOL_LABELS[tool]}</p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Scan Mode</p>
              <p className="mt-1 font-semibold text-slate-900">
                {scan.mode === 'full' ? 'Full (Active Scan)' : 'Safe (Passive / Non-Intrusive)'}
              </p>
            </div>
          </div>

          <div className="mt-8 grid grid-cols-5 gap-3 text-center">
            <div className="border border-slate-300 rounded p-3">
              <p className="text-xs text-slate-500">Module Score</p>
              <p className="mt-1 text-xl font-bold font-mono">{score}/100 ({grade})</p>
            </div>
            <div className="border border-slate-300 rounded p-3">
              <p className="text-xs text-slate-500">Total Issues</p>
              <p className="mt-1 text-xl font-bold font-mono">{counts.total}</p>
            </div>
            <div className="border border-slate-300 rounded p-3">
              <p className="text-xs text-red-700">Critical / High</p>
              <p className="mt-1 text-xl font-bold font-mono text-red-700">
                {counts.Critical + counts.High}
              </p>
            </div>
            <div className="border border-slate-300 rounded p-3">
              <p className="text-xs text-orange-700">Medium</p>
              <p className="mt-1 text-xl font-bold font-mono text-orange-700">{counts.Medium}</p>
            </div>
            <div className="border border-slate-300 rounded p-3">
              <p className="text-xs text-slate-600">Low / Info</p>
              <p className="mt-1 text-xl font-bold font-mono">{counts.Low + counts.Info}</p>
            </div>
          </div>
        </div>

        <div className="pt-8 border-t border-slate-200 text-xs text-slate-500 flex justify-between">
          <span>SecAssess – Authorized security testing only.</span>
          <span>Posture Rating: {label}</span>
        </div>
      </section>

      {/* Summary & Findings */}
      <section className="py-4">
        <h2 className="text-xl font-bold text-slate-950 border-b border-slate-300 pb-2">
          1. Assessment Summary ({TOOL_LABELS[tool]})
        </h2>
        <p className="mt-3 text-sm text-slate-700 leading-relaxed">
          This report documents {counts.total} security observations identified by {TOOL_LABELS[tool]} against{' '}
          <span className="font-mono">{scan.url}</span> ({counts.Critical} Critical, {counts.High} High,{' '}
          {counts.Medium} Medium, {counts.Low} Low, and {counts.Info} Informational). Address Critical and High findings immediately before moving to Medium hardening items.
        </p>

        <h2 className="mt-8 text-xl font-bold text-slate-950 border-b border-slate-300 pb-2">
          2. Detailed Technical Findings
        </h2>
        <div className="mt-4 space-y-5">
          {sorted.map((finding, idx) => (
            <div
              key={finding.id}
              className="print-avoid-break border border-slate-300 rounded-lg p-4 space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-base font-bold text-slate-950">
                  {idx + 1}. {finding.title}
                </h3>
                <span className="text-xs font-bold uppercase px-2 py-0.5 rounded border border-slate-400">
                  {finding.severity}
                </span>
              </div>
              <p className="text-xs font-mono text-slate-600">
                Location: {finding.location} · Category: {finding.owasp}
              </p>
              <div className="text-xs space-y-1.5 pt-1 text-slate-800">
                <p>
                  <strong>What it is:</strong> {finding.description}
                </p>
                {finding.businessRisk && (
                  <p>
                    <strong>Business Risk:</strong> {finding.businessRisk}
                  </p>
                )}
                <p>
                  <strong>Evidence:</strong>{' '}
                  <span className="font-mono text-[11px]">{finding.evidence}</span>
                </p>
                <p>
                  <strong>Recommended Fix:</strong> {finding.remediation}
                </p>
              </div>
            </div>
          ))}
        </div>

        <h2 className="mt-8 text-xl font-bold text-slate-950 border-b border-slate-300 pb-2">
          3. Remediation Action Checklist
        </h2>
        <ol className="mt-3 list-decimal pl-5 space-y-2 text-xs text-slate-800">
          {sorted.map((f) => (
            <li key={`rem-${f.id}`}>
              <strong>[{f.severity}] {f.title}:</strong> {f.remediation}
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
