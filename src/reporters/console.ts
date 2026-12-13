import type { ScanReport, Severity } from "../types.js";

const COLORS: Record<Severity | "reset" | "dim" | "bold", string> = {
  critical: "\x1b[31;1m",
  high: "\x1b[31m",
  medium: "\x1b[33m",
  low: "\x1b[36m",
  info: "\x1b[34m",
  reset: "\x1b[0m",
  dim: "\x1b[2m",
  bold: "\x1b[1m",
};

export function formatConsoleReport(report: ScanReport): string {
  const lines: string[] = [];

  lines.push(
    `${COLORS.bold}authdiff v${report.tool.version}${COLORS.reset} — Behavioral BOLA/IDOR & Auth-Boundary Scanner`
  );
  lines.push(
    `${COLORS.dim}Scanned ${report.endpointsScanned} endpoint(s) (skipped ${report.endpointsSkipped}) in ${report.durationMs}ms${COLORS.reset}`
  );
  if (report.baselineFailures > 0) {
    lines.push(
      `${COLORS.medium}WARNING:${COLORS.reset} ${report.baselineFailures}/${report.endpointsScanned} baseline request(s) failed or returned non-2xx and were not evaluated.`
    );
  }
  lines.push("");

  if (report.findings.length === 0) {
    lines.push("PASS: No authorization boundary violations or sensitive field leaks detected.");
    return lines.join("\n");
  }

  for (const finding of report.findings) {
    const color = COLORS[finding.severity];
    lines.push(
      `${color}[${finding.severity.toUpperCase()}]${COLORS.reset} ${COLORS.bold}${finding.ruleId}${COLORS.reset} — ${finding.title}`
    );
    lines.push(`  Target: ${finding.method} ${finding.url}`);
    lines.push(`  Detail: ${finding.summary}`);
    lines.push(`  Fix:    ${finding.remediation}`);
    lines.push("");
  }

  lines.push(
    `${COLORS.bold}Summary:${COLORS.reset} ` +
      `CRITICAL=${report.summary.critical} ` +
      `HIGH=${report.summary.high} ` +
      `MEDIUM=${report.summary.medium} ` +
      `LOW=${report.summary.low}`
  );

  return lines.join("\n");
}
