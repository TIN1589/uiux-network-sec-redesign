/**
 * Pure formatting, KPI normalization, RFC 3339 UTC window helpers, and XSS-safe DOM builders.
 */

export const SEVERITY_KEYS = ['critical', 'high', 'medium', 'low'];
export const CATEGORY_KEYS = ['interface', 'routing', 'authentication', 'firewall', 'configuration', 'security'];
export const EVENT_TYPE_KEYS = [
  'link_up',
  'link_down',
  'port_flap',
  'routing_neighbor_down',
  'routing_neighbor_up',
  'routing_neighbor_state_change',
  'configuration_change',
  'login_failure',
  'acl_deny',
  'port_security',
];
export const EVENT_VENDOR_KEYS = ['cisco', 'mikrotik', 'pfsense'];
export const DEVICE_TYPE_KEYS = ['router', 'switch', 'firewall', 'server', 'segment', 'other'];
export const ALERT_STATUS_KEYS = ['new', 'acknowledged', 'resolved'];
export const RULE_GROUP_BY_KEYS = ['device_name', 'interface_name', 'source_ip', 'vendor'];
export const OSPF_STATES = ['up', 'down', 'transitioning', 'unknown'];
export const DEVICE_STATUS_KEYS = ['active', 'stale', 'unknown', 'disabled'];

const MAX_RANGE_MS = 90 * 24 * 60 * 60 * 1000;

function getI18n() {
  return typeof window !== 'undefined' && window.NEMI18n ? window.NEMI18n : null;
}

/**
 * Return active console UI language ('en' or 'vi'), defaulting to 'en' outside the browser.
 * @returns {'en'|'vi'}
 */
export function getConsoleLang() {
  const i18n = getI18n();
  if (i18n && typeof i18n.getLang === 'function') {
    return i18n.getLang() === 'vi' ? 'vi' : 'en';
  }
  return 'en';
}

/**
 * Return BCP-47 locale tag for the active console language.
 * @returns {'vi-VN'|'en-US'}
 */
export function getConsoleLocale() {
  return getConsoleLang() === 'vi' ? 'vi-VN' : 'en-US';
}

/**
 * Translate a console catalog key via NEMI18n with safe parameter interpolation and English fallback.
 * @param {string} key
 * @param {Record<string, any>|null} [params]
 * @param {string} [fallback]
 * @returns {string}
 */
export function translateConsole(key, params = null, fallback = '') {
  const i18n = getI18n();
  if (i18n && typeof i18n.t === 'function') {
    const translated = i18n.t(key, params || undefined);
    if (translated !== key) return translated;
  }
  const template = fallback || key;
  if (!params || typeof params !== 'object') return String(template);
  return String(template).replace(/\{(\w+)\}/g, (match, name) => (
    Object.prototype.hasOwnProperty.call(params, name) && params[name] !== undefined && params[name] !== null
      ? String(params[name])
      : match
  ));
}

/**
 * Format a numeric value using the active console locale.
 * @param {number|string|null|undefined} value
 * @returns {string}
 */
export function formatNumber(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) {
    return '—';
  }
  const num = Number(value);
  const i18n = getI18n();
  if (i18n && typeof i18n.formatNumber === 'function') {
    return i18n.formatNumber(num);
  }
  if (typeof Intl !== 'undefined' && typeof Intl.NumberFormat === 'function') {
    return new Intl.NumberFormat(getConsoleLocale()).format(num);
  }
  return String(num);
}

/**
 * Translate API errors by status/network condition without mutating server validation payloads.
 * @param {any} err
 * @param {{ isLogin?: boolean }} [options]
 * @returns {string}
 */
export function formatApiErrorMessage(err, options = {}) {
  const fallback = translateConsole('console.common.request_failed', null, 'Request failed.');
  if (!err) {
    return fallback;
  }
  if (
    err.degraded
    && err.status === 503
    && !err.requestId
    && err.message === 'Network connection failed. Check API server availability.'
  ) {
    return translateConsole('console.error.network', null, err.message);
  }
  if (options && options.isLogin && err.status === 401) {
    if (getConsoleLang() === 'vi') {
      return translateConsole('auth.err_invalid_credentials', null, 'Tên đăng nhập hoặc mật khẩu không đúng');
    }
    return (typeof err.rawDetail === 'string' && err.rawDetail)
      || translateConsole('auth.err_invalid_credentials', null, 'Invalid username or password');
  }
  if (err.status === 401) {
    return translateConsole('console.error.401', null, err.message || 'Session expired or revoked. Please sign in again.');
  }
  // In English mode, preserve server-provided detail strings across 403 and mapped status codes.
  if (getConsoleLang() === 'en' && err.rawDetail) {
    return err.message || fallback;
  }
  if (err.status === 403) {
    return translateConsole('console.error.403', null, err.message || 'Your account does not have permission for this operation.');
  }
  const mappedStatuses = [400, 404, 409, 413, 422, 429, 502, 503];
  if (mappedStatuses.includes(err.status)) {
    const key = err.status === 502 ? '503' : String(err.status);
    return translateConsole(`console.error.${key}`, null, err.message || fallback);
  }
  return err.message || fallback;
}

/**
 * Format an API error together with X-Request-ID when available.
 * @param {any} err
 * @returns {string}
 */
export function formatErrorWithRequestId(err) {
  const base = formatApiErrorMessage(err);
  return err && err.requestId ? `${base} (X-Request-ID: ${err.requestId})` : base;
}

/**
 * Create a DOM element safely using textContent only for text nodes.
 * @param {string} tag
 * @param {Record<string, any>} [props]
 * @param {...(Node|string|number|null|undefined)} children
 * @returns {HTMLElement}
 */
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  if (props && typeof props === 'object') {
    for (const [key, val] of Object.entries(props)) {
      if (val === undefined || val === null) continue;
      if (key === 'className') {
        node.className = String(val);
      } else if (key === 'text') {
        node.textContent = String(val);
      } else if (key === 'dataset' && typeof val === 'object') {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv !== undefined && dv !== null) node.dataset[dk] = String(dv);
        }
      } else if (key.startsWith('on') && typeof val === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else if (key === 'disabled' || key === 'checked' || key === 'required' || key === 'selected') {
        node[key] = Boolean(val);
      } else if (key === 'value') {
        node.value = String(val);
      } else {
        node.setAttribute(key, String(val));
      }
    }
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === 'string' || typeof child === 'number') {
      node.appendChild(document.createTextNode(String(child)));
    } else if (child instanceof Node) {
      node.appendChild(child);
    }
  }
  return node;
}

/**
 * Remove all child nodes from an element.
 * @param {Element|null} container
 */
export function clearEl(container) {
  if (!container) return;
  while (container.firstChild) {
    container.removeChild(container.firstChild);
  }
}

/**
 * Format mean resolution seconds; null/undefined strictly renders '—'.
 * @param {number|null|undefined} seconds
 * @returns {string}
 */
export function formatMeanResolution(seconds) {
  if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) {
    return '—';
  }
  const total = Math.max(0, Math.round(Number(seconds)));
  const isVi = getConsoleLang() === 'vi';
  if (total < 60) return `${total}${isVi ? ' giây' : 's'}`;
  const mins = Math.floor(total / 60);
  const remSec = total % 60;
  if (mins < 60) return isVi ? `${mins} phút ${remSec} giây` : `${mins}m ${remSec}s`;
  const hours = Math.floor(mins / 60);
  const remMin = mins % 60;
  return isVi ? `${hours} giờ ${remMin} phút` : `${hours}h ${remMin}m`;
}

/**
 * Format link availability percentage; null/undefined strictly renders 'N/A' (never '0%').
 * @param {number|null|undefined} value
 * @returns {string}
 */
export function formatLinkAvailability(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) {
    return 'N/A';
  }
  const num = Number(value);
  if (typeof Intl !== 'undefined' && typeof Intl.NumberFormat === 'function') {
    const formatted = new Intl.NumberFormat(getConsoleLocale(), {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    }).format(num);
    return `${formatted}%`;
  }
  return `${num.toFixed(2)}%`;
}

/**
 * Ensure every expected key exists with numeric default 0.
 * @param {Record<string, number>|null|undefined} rawMap
 * @param {string[]} expectedKeys
 * @returns {Record<string, number>}
 */
export function normalizeCounts(rawMap, expectedKeys) {
  const source = rawMap && typeof rawMap === 'object' ? rawMap : {};
  const result = {};
  for (const key of expectedKeys) {
    const val = source[key];
    result[key] = typeof val === 'number' && Number.isFinite(val) ? val : 0;
  }
  for (const [key, val] of Object.entries(source)) {
    if (!(key in result) && typeof val === 'number' && Number.isFinite(val)) {
      result[key] = val;
    }
  }
  return result;
}

/**
 * Format an ISO timestamp in Asia/Ho_Chi_Minh (GMT+7) using active UI locale.
 * @param {string|null|undefined} isoStr
 * @returns {string}
 */
export function formatTimestamp(isoStr) {
  if (!isoStr) return '—';
  const dt = new Date(isoStr);
  if (Number.isNaN(dt.getTime())) return String(isoStr);
  const lang = getConsoleLang();
  const locale = lang === 'vi' ? 'vi-VN' : 'en-US';
  if (typeof Intl !== 'undefined' && typeof Intl.DateTimeFormat === 'function') {
    const opts = {
      timeZone: 'Asia/Ho_Chi_Minh',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    };
    if (lang === 'vi') {
      return `${new Intl.DateTimeFormat(locale, opts).format(dt)} GMT+7`;
    }
    const parts = new Intl.DateTimeFormat(locale, opts).formatToParts(dt);
    const map = Object.fromEntries(parts.map((p) => [p.type, p.value]));
    return `${map.year}-${map.month}-${map.day} ${map.hour}:${map.minute}:${map.second} GMT+7`;
  }
  return dt.toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC');
}

/**
 * Convert datetime-local input or ISO string to canonical RFC 3339 UTC string.
 * @param {string|null|undefined} raw
 * @returns {string|null}
 */
export function toUtcRfc3339(raw) {
  if (!raw || !String(raw).trim()) return null;
  const trimmed = String(raw).trim();
  const dt = new Date(trimmed);
  if (Number.isNaN(dt.getTime())) return null;
  return dt.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/**
 * Build and validate a query range (period or custom UTC range <= 90 days).
 * @param {{period?: string, start?: string|null, end?: string|null}} opts
 * @returns {{period: string, start?: string, end?: string, error?: string}}
 */
export function buildTimeRangeParams({ period = 'daily', start = null, end = null } = {}) {
  const cleanPeriod = ['daily', 'weekly', 'monthly', 'custom'].includes(period) ? period : 'daily';
  if (cleanPeriod !== 'custom' && !start && !end) {
    return { period: cleanPeriod };
  }
  const startUtc = toUtcRfc3339(start);
  const endUtc = toUtcRfc3339(end);
  if (!startUtc || !endUtc) {
    return {
      period: cleanPeriod,
      error: translateConsole(
        'console.time.range_required',
        null,
        'Custom time window requires valid start and end timestamps (RFC 3339 UTC).',
      ),
    };
  }
  const diff = new Date(endUtc).getTime() - new Date(startUtc).getTime();
  if (diff <= 0) {
    return {
      period: cleanPeriod,
      error: translateConsole('console.time.end_after_start', null, 'End timestamp must be after start timestamp.'),
    };
  }
  if (diff > MAX_RANGE_MS) {
    return {
      period: cleanPeriod,
      error: translateConsole('console.time.max_90d', null, 'Time range cannot exceed 90 days.'),
    };
  }
  return { period: 'custom', start: startUtc, end: endUtc };
}

/**
 * Extract download filename safely from Content-Disposition header.
 * @param {string|null|undefined} header
 * @param {string} [fallback]
 * @returns {string}
 */
export function parseContentDispositionFilename(header, fallback = 'report.csv') {
  if (!header) return fallback;
  const utfMatch = /filename\*=UTF-8''([^;]+)/i.exec(header);
  if (utfMatch && utfMatch[1]) {
    try {
      return decodeURIComponent(utfMatch[1].trim()).replace(/[/\\]/g, '_');
    } catch {
      return fallback;
    }
  }
  const plainMatch = /filename="?([^";]+)"?/i.exec(header);
  if (plainMatch && plainMatch[1]) {
    return plainMatch[1].trim().replace(/[/\\]/g, '_');
  }
  return fallback;
}

/**
 * Normalize either a paginated {items, total, page, page_size} envelope or a plain array.
 * @param {any} data
 * @param {number} [defaultPage]
 * @param {number} [defaultPageSize]
 */
export function normalizePageEnvelope(data, defaultPage = 1, defaultPageSize = 50) {
  if (Array.isArray(data)) {
    return {
      items: data,
      total: data.length,
      page: defaultPage,
      page_size: defaultPageSize,
    };
  }
  const obj = data && typeof data === 'object' ? data : {};
  const items = Array.isArray(obj.items) ? obj.items : [];
  return {
    items,
    total: typeof obj.total === 'number' ? obj.total : items.length,
    page: typeof obj.page === 'number' ? obj.page : defaultPage,
    page_size: typeof obj.page_size === 'number' ? obj.page_size : defaultPageSize,
  };
}
