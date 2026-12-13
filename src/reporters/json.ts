import type { ScanReport } from "../types.js";

export function formatJsonReport(report: ScanReport): string {
  return JSON.stringify(
    {
      tool: report.tool,
      startedAt: report.startedAt,
      finishedAt: report.finishedAt,
      durationMs: report.durationMs,
      endpointsScanned: report.endpointsScanned,
      endpointsSkipped: report.endpointsSkipped,
      baselineFailures: report.baselineFailures,
      summary: report.summary,
      findings: report.findings,
    },
    null,
    2
  );
}
