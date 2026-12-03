import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import type { Finding, ScanDetail, ToolId } from '../types';
import {
  calculateSummaryFromFindings,
  formatDateTime,
  getRiskLabelForGrade,
  SEVERITY_RANK,
  TOOL_LABELS,
} from './security';

function applyWatermarksAndPageNumbers(doc: jsPDF, isDemo: boolean): void {
  const totalPages = doc.getNumberOfPages();
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();

  for (let i = 1; i <= totalPages; i++) {
    doc.setPage(i);

    if (isDemo) {
      doc.saveGraphicsState();
      doc.setTextColor(220, 38, 38);
      doc.setFontSize(46);
      doc.setFont('helvetica', 'bold');
      doc.text('DEMO DATA', pageWidth / 2, pageHeight / 2, {
        align: 'center',
        angle: 35,
      });
      doc.restoreGraphicsState();
    }

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(100, 116, 139);
    doc.text('SecAssess – For authorised security testing only.', 14, pageHeight - 9);
    doc.text(`Page ${i} of ${totalPages}`, pageWidth - 14, pageHeight - 9, { align: 'right' });
  }
}

function getToolVersionAndCommand(scan: ScanDetail, tool: ToolId): { version: string; command: string } {
  if (tool === 'nmap') {
    return {
      version: scan.meta.nmap?.nmap_version || 'Unavailable',
      command: scan.meta.nmap?.command || 'No command recorded',
    };
  }
  if (tool === 'zap') {
    return {
      version: scan.meta.zap?.zap_version || 'Unavailable',
      command:
        scan.meta.zap?.api_calls && scan.meta.zap.api_calls.length > 0
          ? scan.meta.zap.api_calls.join(' ; ')
          : 'No ZAP API calls recorded',
    };
  }
  return {
    version: scan.meta.sqlmap?.sqlmap_version || 'sqlmap',
    command: scan.meta.sqlmap?.command_template || 'No command template recorded',
  };
}

function appendFindingsDetailBlocks(doc: jsPDF, findings: Finding[], startY: number): number {
  let y = startY;
  const pageHeight = doc.internal.pageSize.getHeight();
  const maxWidth = doc.internal.pageSize.getWidth() - 28;

  for (let idx = 0; idx < findings.length; idx++) {
    const f = findings[idx];
    if (y > pageHeight - 52) {
      doc.addPage();
      y = 18;
    }

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.setTextColor(15, 23, 42);
    const titleLines = doc.splitTextToSize(`${idx + 1}. [${f.severity}] ${f.title}`, maxWidth) as string[];
    doc.text(titleLines, 14, y);
    y += titleLines.length * 5 + 2;

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    const metaLine = `Tool: ${TOOL_LABELS[f.tool]} | Location: ${f.location} | OWASP: ${f.owasp || 'N/A'} | Status: ${f.status}`;
    const metaLines = doc.splitTextToSize(metaLine, maxWidth) as string[];
    doc.text(metaLines, 14, y);
    y += metaLines.length * 4.5 + 2;

    const sections: Array<[string, string]> = [
      ['Description', f.description || '—'],
      ['Evidence', (f.evidence || '—').slice(0, 700)],
      ['Remediation', f.remediation || '—'],
    ];

    for (const [label, value] of sections) {
      if (y > pageHeight - 28) {
        doc.addPage();
        y = 18;
      }
      doc.setFont('helvetica', 'bold');
      doc.setTextColor(30, 41, 59);
      doc.text(`${label}:`, 14, y);
      y += 4.5;

      doc.setFont('helvetica', 'normal');
      doc.setTextColor(51, 65, 85);
      const valLines = doc.splitTextToSize(value, maxWidth) as string[];
      doc.text(valLines, 14, y);
      y += valLines.length * 4.2 + 2.5;
    }

    y += 3;
  }

  return y;
}

export function exportToolPdfReport(scan: ScanDetail, tool: ToolId, isDemo: boolean): void {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const toolFindings = scan.findings.filter((f) => f.tool === tool);
  const activeFindings = toolFindings
    .filter((f) => f.status !== 'false_positive')
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  const falsePositives = toolFindings.filter((f) => f.status === 'false_positive');

  const toolSummary = calculateSummaryFromFindings(toolFindings);
  const { version, command } = getToolVersionAndCommand(scan, tool);

  // Cover Page
  doc.setFillColor(11, 18, 33);
  doc.rect(0, 0, 210, 62, 'F');
  doc.setTextColor(34, 211, 238);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('SECASSESS – WEB VULNERABILITY SCANNER', 14, 22);

  doc.setTextColor(255, 255, 255);
  doc.setFontSize(22);
  doc.text(`${TOOL_LABELS[tool]} Assessment Report`, 14, 36);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10.5);
  doc.setTextColor(203, 213, 225);
  doc.text(`Target: ${scan.request.url}`, 14, 48);

  if (isDemo) {
    doc.setFillColor(185, 28, 28);
    doc.rect(14, 68, 182, 9, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.text('DEMO DATA – NOT A REAL SCAN', 105, 74, { align: 'center' });
  }

  autoTable(doc, {
    startY: isDemo ? 82 : 72,
    head: [['Assessment Metadata', 'Value']],
    body: [
      ['Client', scan.request.client || '—'],
      ['Target URL', scan.request.url],
      ['Tester', scan.request.tester || '—'],
      ['Date', formatDateTime(scan.created)],
      ['Scan Mode', scan.request.mode === 'full' ? 'Full (Active)' : 'Safe (Passive)'],
      ['Tool & Version', `${TOOL_LABELS[tool]} (${version})`],
      ['Command / API Steps', command],
      ['Module Score (excl. FP)', `${toolSummary.score}/100 (Grade ${toolSummary.grade} – ${getRiskLabelForGrade(toolSummary.grade)})`],
    ],
    headStyles: { fillColor: [15, 23, 42], textColor: [255, 255, 255] },
    styles: { fontSize: 9, cellPadding: 3 },
    columnStyles: { 0: { fontStyle: 'bold', cellWidth: 46 } },
  });

  // Summary Table
  const afterMetaY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 150;
  autoTable(doc, {
    startY: afterMetaY + 8,
    head: [['Critical', 'High', 'Medium', 'Low', 'Info', 'Active Total', 'False Positives']],
    body: [[
      String(toolSummary.Critical),
      String(toolSummary.High),
      String(toolSummary.Medium),
      String(toolSummary.Low),
      String(toolSummary.Info),
      String(toolSummary.total),
      String(falsePositives.length),
    ]],
    headStyles: { fillColor: [8, 145, 178], textColor: [255, 255, 255] },
    styles: { fontSize: 9.5, halign: 'center' },
  });

  // Active Findings Table
  doc.addPage();
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(14);
  doc.setTextColor(15, 23, 42);
  doc.text(`Active Findings (${activeFindings.length})`, 14, 18);

  if (activeFindings.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(10);
    doc.setTextColor(71, 85, 105);
    doc.text('No active findings recorded for this module.', 14, 28);
  } else {
    autoTable(doc, {
      startY: 24,
      head: [['Severity', 'Finding', 'Location', 'OWASP / CWE', 'Status']],
      body: activeFindings.map((f) => [
        f.severity,
        f.title,
        f.location,
        [f.owasp, f.cwe].filter(Boolean).join(' / ') || '—',
        f.status,
      ]),
      headStyles: { fillColor: [15, 23, 42], textColor: [255, 255, 255] },
      styles: { fontSize: 8.5, cellPadding: 2.5 },
      columnStyles: { 0: { fontStyle: 'bold', cellWidth: 20 } },
    });

    const detailsStartY =
      ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 80) + 10;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13);
    doc.setTextColor(15, 23, 42);
    doc.text('Technical Details & Remediation', 14, detailsStartY);
    appendFindingsDetailBlocks(doc, activeFindings, detailsStartY + 8);
  }

  // False Positives Section (excluded from score)
  if (falsePositives.length > 0) {
    doc.addPage();
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(14);
    doc.setTextColor(15, 23, 42);
    doc.text(`Marked as False Positive (${falsePositives.length})`, 14, 18);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.setTextColor(100, 116, 139);
    doc.text('The items below were reviewed as false positives and are excluded from the security score.', 14, 25);

    autoTable(doc, {
      startY: 30,
      head: [['Severity', 'Finding', 'Location', 'Notes / Evidence']],
      body: falsePositives.map((f) => [
        f.severity,
        f.title,
        f.location,
        (f.evidence || '—').slice(0, 140),
      ]),
      headStyles: { fillColor: [100, 116, 139], textColor: [255, 255, 255] },
      styles: { fontSize: 8.5 },
    });
  }

  applyWatermarksAndPageNumbers(doc, isDemo);
  const safeHost = scan.request.url.replace(/^https?:\/\//, '').replace(/[^a-zA-Z0-9.-]/g, '_');
  doc.save(`secassess-${tool}-report-${safeHost}.pdf`);
}

export function exportFullPdfReport(
  scan: ScanDetail,
  executiveSummary: string | undefined,
  isDemo: boolean
): void {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' });
  const activeFindings = scan.findings
    .filter((f) => f.status !== 'false_positive')
    .sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  const falsePositives = scan.findings.filter((f) => f.status === 'false_positive');

  // Cover
  doc.setFillColor(11, 18, 33);
  doc.rect(0, 0, 210, 62, 'F');
  doc.setTextColor(34, 211, 238);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('SECASSESS – WEB VULNERABILITY SCANNER', 14, 22);

  doc.setTextColor(255, 255, 255);
  doc.setFontSize(22);
  doc.text('Full Security Assessment Report', 14, 36);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10.5);
  doc.setTextColor(203, 213, 225);
  doc.text(`Target: ${scan.request.url}`, 14, 48);

  if (isDemo) {
    doc.setFillColor(185, 28, 28);
    doc.rect(14, 68, 182, 9, 'F');
    doc.setTextColor(255, 255, 255);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.text('DEMO DATA – NOT A REAL SCAN', 105, 74, { align: 'center' });
  }

  autoTable(doc, {
    startY: isDemo ? 82 : 72,
    head: [['Assessment Overview', 'Value']],
    body: [
      ['Client', scan.request.client || '—'],
      ['Target URL', scan.request.url],
      ['Tester', scan.request.tester || '—'],
      ['Date', formatDateTime(scan.created)],
      ['Scan Mode', scan.request.mode === 'full' ? 'Full (Active)' : 'Safe (Passive)'],
      ['Scanners Run', scan.request.tools.map((t) => TOOL_LABELS[t]).join(', ')],
      [
        'Overall Security Score',
        `${scan.summary.score}/100 (Grade ${scan.summary.grade} – ${getRiskLabelForGrade(scan.summary.grade)})`,
      ],
    ],
    headStyles: { fillColor: [15, 23, 42], textColor: [255, 255, 255] },
    styles: { fontSize: 9, cellPadding: 3 },
    columnStyles: { 0: { fontStyle: 'bold', cellWidth: 48 } },
  });

  const afterCoverY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 145;
  autoTable(doc, {
    startY: afterCoverY + 8,
    head: [['Critical', 'High', 'Medium', 'Low', 'Info', 'Active Total', 'False Positives']],
    body: [[
      String(scan.summary.Critical),
      String(scan.summary.High),
      String(scan.summary.Medium),
      String(scan.summary.Low),
      String(scan.summary.Info),
      String(scan.summary.total),
      String(falsePositives.length),
    ]],
    headStyles: { fillColor: [8, 145, 178], textColor: [255, 255, 255] },
    styles: { fontSize: 9.5, halign: 'center' },
  });

  if (executiveSummary && executiveSummary.trim()) {
    const afterSumY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 180;
    let y = afterSumY + 10;
    if (y > 240) {
      doc.addPage();
      y = 18;
    }
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text('AI Executive Summary', 14, y);
    y += 6;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(51, 65, 85);
    const plain = executiveSummary.replace(/[#*`]/g, '');
    const lines = doc.splitTextToSize(plain, 182) as string[];
    doc.text(lines, 14, y);
  }

  // Findings table + details
  doc.addPage();
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(14);
  doc.setTextColor(15, 23, 42);
  doc.text(`Combined Active Findings (${activeFindings.length})`, 14, 18);

  if (activeFindings.length > 0) {
    autoTable(doc, {
      startY: 24,
      head: [['Tool', 'Severity', 'Finding', 'Location', 'Status']],
      body: activeFindings.map((f) => [
        TOOL_LABELS[f.tool],
        f.severity,
        f.title,
        f.location,
        f.status,
      ]),
      headStyles: { fillColor: [15, 23, 42], textColor: [255, 255, 255] },
      styles: { fontSize: 8.5 },
    });

    const detailsY =
      ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 90) + 10;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13);
    doc.setTextColor(15, 23, 42);
    doc.text('Detailed Technical Findings', 14, detailsY);
    appendFindingsDetailBlocks(doc, activeFindings, detailsY + 8);
  }

  if (falsePositives.length > 0) {
    doc.addPage();
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(14);
    doc.setTextColor(15, 23, 42);
    doc.text(`False Positives Excluded from Score (${falsePositives.length})`, 14, 18);

    autoTable(doc, {
      startY: 26,
      head: [['Tool', 'Severity', 'Finding', 'Location']],
      body: falsePositives.map((f) => [TOOL_LABELS[f.tool], f.severity, f.title, f.location]),
      headStyles: { fillColor: [100, 116, 139], textColor: [255, 255, 255] },
      styles: { fontSize: 8.5 },
    });
  }

  applyWatermarksAndPageNumbers(doc, isDemo);
  const safeHost = scan.request.url.replace(/^https?:\/\//, '').replace(/[^a-zA-Z0-9.-]/g, '_');
  doc.save(`secassess-full-report-${safeHost}.pdf`);
}
