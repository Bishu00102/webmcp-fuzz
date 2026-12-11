import type { ScanResult } from '../types';
import { formatHtml } from './html-reporter';
import { formatJson } from './json';
import { formatMarkdown } from './markdown';
import { formatSarif } from './sarif';
import { formatTable } from './table';

export type ReportFormat = 'table' | 'json' | 'sarif' | 'html' | 'markdown';
export const REPORT_FORMATS: ReportFormat[] = ['table', 'json', 'sarif', 'html', 'markdown'];

export function formatReport(result: ScanResult, format: ReportFormat, opts: { color?: boolean; width?: number } = {}): string {
  switch (format) {
    case 'json':
      return formatJson(result);
    case 'sarif':
      return formatSarif(result);
    case 'html':
      return formatHtml(result);
    case 'markdown':
      return formatMarkdown(result);
    case 'table':
      return formatTable(result, opts);
  }
}

export { formatJson, formatSarif, formatTable, formatHtml, formatMarkdown };
export { toSarif } from './sarif';
