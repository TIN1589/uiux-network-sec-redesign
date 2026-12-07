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
  if (total < 60) return `${total}s`;
  const mins = Math.floor(total / 60);
  const remSec = total % 60;
  if (mins < 60) return `${mins}m ${remSec}s`;
  const hours = Math.floor(mins / 60);
  const remMin = mins % 60;
  return `${hours}h ${remMin}m`;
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
 * Format an ISO timestamp in UTC + Asia/Ho_Chi_Minh display helper.
 * @param {string|null|undefined} isoStr
 * @returns {string}
 */
export function formatTimestamp(isoStr) {
  if (!isoStr) return '—';
  const dt = new Date(isoStr);
  if (Number.isNaN(dt.getTime())) return String(isoStr);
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
      error: 'Custom time window requires valid start and end timestamps (RFC 3339 UTC).',
    };
  }
  const diff = new Date(endUtc).getTime() - new Date(startUtc).getTime();
  if (diff <= 0) {
    return { period: cleanPeriod, error: 'End timestamp must be after start timestamp.' };
  }
  if (diff > MAX_RANGE_MS) {
    return { period: cleanPeriod, error: 'Time range cannot exceed 90 days.' };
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
