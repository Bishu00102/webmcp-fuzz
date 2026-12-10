import type { ScanResult } from '../types';
import { formatHtml } from './html-reporter';
import { formatJson } from './json';
import { formatSarif } from './sarif';
import { formatTable } from './table';

export type ReportFormat = 'table' | 'json' | 'sarif' | 'html';
export const REPORT_FORMATS: ReportFormat[] = ['table', 'json', 'sarif', 'html'];

export function formatReport(result: ScanResult, format: ReportFormat, opts: { color?: boolean; width?: number } = {}): string {
  switch (format) {
    case 'json':
      return formatJson(result);
    case 'sarif':
      return formatSarif(result);
    case 'html':
      return formatHtml(result);
    case 'table':
      return formatTable(result, opts);
  }
}

export { formatJson, formatSarif, formatTable, formatHtml };
export { toSarif } from './sarif';
