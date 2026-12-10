/* eslint-disable @typescript-eslint/no-explicit-any */
import {
  CSRF_FIELD_PATTERN,
  DECLARATIVE_API_LABEL,
  DECLARATIVE_ATTRIBUTES,
  DECLARATIVE_CONFIRMATION_ATTRIBUTES,
} from '../config/spec-constants';
import type { DiscoveredTool } from '../types';

export interface DeclarativeScanConfig {
  attrs: typeof DECLARATIVE_ATTRIBUTES;
  confirmationAttrs: readonly string[];
  csrfPattern: string;
  apiLabel: string;
}

export const DECLARATIVE_SCAN_CONFIG: DeclarativeScanConfig = {
  attrs: DECLARATIVE_ATTRIBUTES,
  confirmationAttrs: DECLARATIVE_CONFIRMATION_ATTRIBUTES,
  csrfPattern: CSRF_FIELD_PATTERN.source,
  apiLabel: DECLARATIVE_API_LABEL,
};

/**
 * Runs inside the page (via page.evaluate) after load. Finds
 * `<form toolname="…">` elements and infers a JSON Schema from their controls.
 * Must be self-contained: it is serialised by Playwright.
 */
export function scanDeclarativeForms(cfg: DeclarativeScanConfig): DiscoveredTool[] {
  const A = cfg.attrs;
  const csrf = new RegExp(cfg.csrfPattern, 'i');
  const out: any[] = [];
  const forms = Array.from(document.querySelectorAll(`form[${A.toolName}]`)) as HTMLFormElement[];

  const selectorFor = (f: HTMLFormElement, i: number): string => {
    if (f.id) return `form#${CSS.escape(f.id)}`;
    const n = f.getAttribute(A.toolName) || '';
    return `form[${A.toolName}="${n.replace(/"/g, '\\"')}"]` + (i ? `:nth-of-type(${i + 1})` : '');
  };

  forms.forEach((form, i) => {
    const name = (form.getAttribute(A.toolName) || '').trim();
    if (!name) return;
    const properties: Record<string, any> = {};
    const required: string[] = [];
    const hidden: string[] = [];
    let hasCsrf = false;

    const controls = Array.from(form.querySelectorAll('input, select, textarea')) as Array<
      HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement
    >;
    for (const el of controls) {
      const pname = el.getAttribute('name');
      if (!pname) continue;
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute('type') || (tag === 'input' ? 'text' : tag)).toLowerCase();
      if (type === 'hidden') {
        hidden.push(pname);
        if (csrf.test(pname)) hasCsrf = true;
        continue;
      }
      if (['submit', 'button', 'reset', 'image', 'file'].includes(type)) continue;

      let s: any;
      if (type === 'number' || type === 'range') {
        s = { type: 'number' };
        if (el.getAttribute('min') !== null) s.minimum = Number(el.getAttribute('min'));
        if (el.getAttribute('max') !== null) s.maximum = Number(el.getAttribute('max'));
      } else if (type === 'checkbox') {
        s = { type: 'boolean' };
      } else if (tag === 'select') {
        s = { type: 'string', enum: Array.from((el as HTMLSelectElement).options).map((o) => o.value) };
      } else if (type === 'radio') {
        const existing = properties[pname];
        if (existing && Array.isArray(existing.enum)) {
          existing.enum.push((el as HTMLInputElement).value);
          continue;
        }
        s = { type: 'string', enum: [(el as HTMLInputElement).value] };
      } else {
        s = { type: 'string' };
        const ml = el.getAttribute('maxlength');
        if (ml !== null) s.maxLength = Number(ml);
        const mn = el.getAttribute('minlength');
        if (mn !== null) s.minLength = Number(mn);
        const pat = el.getAttribute('pattern');
        if (pat) s.pattern = pat;
        if (type === 'email') s.format = 'email';
        else if (type === 'url') s.format = 'uri';
        else if (type === 'date') s.format = 'date';
        else if (type === 'datetime-local') s.format = 'date-time';
        else if (type === 'tel' && !pat) s.format = 'tel';
      }
      const desc = el.getAttribute(A.paramDescription);
      const title = el.getAttribute(A.paramTitle);
      if (desc) s.description = desc;
      if (title) s.title = title;
      properties[pname] = s;
      if (el.hasAttribute('required') && !required.includes(pname)) required.push(pname);
    }

    const confirmAttr = cfg.confirmationAttrs.find((a) => form.hasAttribute(a)) || null;
    const onsubmit = form.getAttribute('onsubmit') || '';
    out.push({
      name,
      description: form.getAttribute(A.toolDescription) || form.getAttribute('aria-label') || form.title || '',
      inputSchema: { type: 'object', properties, required, additionalProperties: false },
      annotations: {},
      api: cfg.apiLabel,
      source: 'declarative',
      registration: null,
      declarative: {
        method: (form.getAttribute('method') || 'GET').toUpperCase(),
        action: form.action || location.href,
        autoSubmit: form.hasAttribute(A.autoSubmit),
        hasCsrfToken: hasCsrf,
        confirmationAttribute: confirmAttr || (/\bconfirm\s*\(/.test(onsubmit) ? 'onsubmit=confirm()' : null),
        selector: selectorFor(form, i),
        hiddenFields: hidden,
      },
      usesUserInteraction: false,
      executeSource: '',
      unregistered: false,
      registeredAt: Date.now(),
    });
  });
  return out;
}
