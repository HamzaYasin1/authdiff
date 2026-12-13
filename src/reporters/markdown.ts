import type { ScanReport } from "../types.js";

function escapeMarkdownText(value: string): string {
  return value.replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
}

function escapeMarkdownCode(value: string): string {
  const singleLine = value.replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
  if (!singleLine.includes("`")) {
    return `\`${singleLine}\``;
  }
  return `\`\` ${singleLine.replace(/`/g, "\\`")} \`\``;
}

export function formatMarkdownReport(report: ScanReport): string {
  const lines: string[] = [];

  lines.push(`# AuthDiff Security Report`);
  lines.push("");
  lines.push(
    `- **Endpoints Scanned:** ${report.endpointsScanned} (Skipped: ${report.endpointsSkipped})`
  );
  if (report.baselineFailures > 0) {
    lines.push(`- **Baseline Failures:** ${report.baselineFailures}`);
  }
  lines.push(`- **Duration:** ${report.durationMs}ms`);
  lines.push(
    `- **Findings:** ${report.summary.critical} Critical, ${report.summary.high} High, ${report.summary.medium} Medium, ${report.summary.low} Low`
  );
  lines.push("");

  if (report.findings.length === 0) {
    lines.push("No authorization boundary issues detected.");
    return lines.join("\n");
  }

  lines.push("| Severity | Rule | Endpoint | Summary |");
  lines.push("| :--- | :--- | :--- | :--- |");

  for (const f of report.findings) {
    const endpoint = escapeMarkdownCode(`${f.method} ${f.url}`);
    const safeSummary = escapeMarkdownText(f.summary);
    lines.push(
      `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | ${endpoint} | ${safeSummary} |`
    );
  }

  lines.push("");
  lines.push("## Remediation Notes");
  lines.push("");

  for (const f of report.findings) {
    const endpoint = escapeMarkdownText(`${f.method} ${f.url}`);
    lines.push(`- **\`${f.ruleId}\` (${endpoint}):** ${escapeMarkdownText(f.remediation)}`);
  }

  return lines.join("\n");
}
