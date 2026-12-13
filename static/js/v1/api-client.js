/**
 * Standardized HTTP client for Network Event Management /api/v1 endpoints.
 *
 * Security invariants:
 * - Always uses `credentials: "omit"` (never sends cross-origin cookies).
 * - Stores Bearer `access_token` strictly in closure memory (never localStorage/sessionStorage).
 * - Never logs passwords, tokens, or raw message payloads to console.
 */

import { parseContentDispositionFilename } from './formatters.js';

export const DEFAULT_API_BASE_URL = 'http://localhost:8000/api/v1';

/**
 * Strip trailing slashes from an API base URL.
 * @param {string|null|undefined} raw
 * @returns {string}
 */
export function normalizeBaseUrl(raw) {
  const value = String(raw || DEFAULT_API_BASE_URL).trim().replace(/\/+$/, '');
  return value || DEFAULT_API_BASE_URL;
}

/**
 * Parse FastAPI/Pydantic error payloads supporting string and array `detail` formats.
 * @param {any} payload
 * @returns {{message: string, fieldErrors: Record<string, string>}}
 */
export function parseApiErrorDetail(payload) {
  const fieldErrors = {};
  if (!payload || typeof payload !== 'object') {
    return { message: '', fieldErrors };
  }
  const detail = payload.detail;
  if (typeof detail === 'string') {
    return { message: detail, fieldErrors };
  }
  if (Array.isArray(detail)) {
    const parts = [];
    for (const item of detail) {
      if (!item || typeof item !== 'object') continue;
      const loc = Array.isArray(item.loc)
        ? item.loc.filter((seg) => seg !== 'body' && seg !== 'query' && seg !== 'path').join('.')
        : '';
      const msg = item.msg ? String(item.msg) : 'Invalid value';
      if (loc) {
        fieldErrors[loc] = msg;
        parts.push(`${loc}: ${msg}`);
      } else {
        parts.push(msg);
      }
    }
    return { message: parts.join('; ') || 'Validation failed.', fieldErrors };
  }
  if (typeof payload.message === 'string') {
    return { message: payload.message, fieldErrors };
  }
  return { message: '', fieldErrors };
}

/**
 * Structured HTTP error carrying status, parsed fields, and X-Request-ID.
 */
export class ApiError extends Error {
  /**
   * @param {object} info
   */
  constructor(info) {
    super(info.message || `HTTP ${info.status}`);
    this.name = 'ApiError';
    this.status = info.status;
    this.requestId = info.requestId || null;
    this.fieldErrors = info.fieldErrors || {};
    this.retryAfterSeconds = info.retryAfterSeconds ?? null;
    this.cursorReset = Boolean(info.cursorReset);
    this.degraded = Boolean(info.degraded);
    this.rawDetail = info.rawDetail ?? null;
  }
}

/**
 * In-memory authentication store (lost on page reload unless re-verified or re-signed in).
 */
export function createMemoryAuthStore() {
  let state = {
    accessToken: null,
    tokenType: 'bearer',
    expiresAt: null,
    user: null,
  };

  return {
    getState() {
      return state.user
        ? { ...state, user: { ...state.user } }
        : { ...state };
    },
    getToken() {
      return state.accessToken;
    },
    getUser() {
      return state.user ? { ...state.user } : null;
    },
    isAuthenticated() {
      return Boolean(state.accessToken);
    },
    setSession({ accessToken, tokenType = 'bearer', expiresAt = null, user = null }) {
      state = {
        accessToken: accessToken || null,
        tokenType,
        expiresAt,
        user: user ? { ...user } : null,
      };
    },
    setUser(user) {
      state = {
        ...state,
        user: user ? { ...user } : null,
      };
    },
    clear() {
      state = {
        accessToken: null,
        tokenType: 'bearer',
        expiresAt: null,
        user: null,
      };
    },
  };
}

/**
 * Build URL query string skipping null, undefined, and empty-string values.
 * @param {Record<string, any>} [params]
 * @returns {string}
 */
export function buildQueryString(params = {}) {
  const sp = new URLSearchParams();
  for (const [key, val] of Object.entries(params || {})) {
    if (val === null || val === undefined || val === '') continue;
    sp.set(key, String(val));
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

/**
 * Create a full /api/v1 client instance.
 * @param {object} [config]
 */
export function createApiClient(config = {}) {
  const baseUrl = normalizeBaseUrl(config.baseUrl);
  const fetchImpl = config.fetchImpl || globalThis.fetch.bind(globalThis);
  const authStore = config.authStore || createMemoryAuthStore();
  const callbacks = {
    onUnauthorized: config.onUnauthorized || null,
    onForbidden: config.onForbidden || null,
    onCursorReset: config.onCursorReset || null,
    onDegraded: config.onDegraded || null,
    onRateLimit: config.onRateLimit || null,
  };

  function defaultErrorMessage(status, parsedMessage) {
    switch (status) {
      case 400:
        return parsedMessage || 'Invalid cursor or request parameters; resetting to the first page.';
      case 401:
        return parsedMessage || 'Session expired or revoked. Please sign in again.';
      case 403:
        return parsedMessage || 'Your account does not have permission for this operation.';
      case 404:
        return parsedMessage || 'Resource not found in the selected time window.';
      case 409:
        return parsedMessage || 'Resource conflicts with an existing or built-in record.';
      case 413:
        return parsedMessage || 'Request body exceeds the 4 MiB maximum size.';
      case 422:
        return parsedMessage || 'Validation error. Check the highlighted fields.';
      case 429:
        return parsedMessage || 'Too many requests. Please wait before trying again.';
      case 502:
      case 503:
        return parsedMessage || 'Dependent backend service (Loki, PostgreSQL, or Grafana) is temporarily unavailable.';
      default:
        return parsedMessage || `Unexpected server response (HTTP ${status}).`;
    }
  }

  async function readResponsePayload(response) {
    if (response.status === 204) return null;
    const contentType = (response.headers.get('content-type') || '').toLowerCase();
    if (contentType.includes('application/json')) {
      try {
        return await response.json();
      } catch {
        return null;
      }
    }
    try {
      const text = await response.text();
      return text ? { detail: text } : null;
    } catch {
      return null;
    }
  }

  /**
   * Perform an authenticated /api/v1 HTTP request with standardized error handling.
   * @param {string} path
   * @param {object} [options]
   */
  async function authorizedFetch(path, options = {}) {
    const {
      method = 'GET',
      query = null,
      body = undefined,
      headers = {},
      skipAuth = false,
      responseType = 'json',
      suppressAuthRedirect = false,
    } = options;

    const url = `${baseUrl}${path}${buildQueryString(query)}`;
    const reqHeaders = new Headers(headers);
    const token = authStore.getToken();

    if (!skipAuth && token) {
      reqHeaders.set('Authorization', `Bearer ${token}`);
    }

    let payloadBody = body;
    if (body !== undefined && body !== null && typeof body === 'object' && !(body instanceof FormData) && !(body instanceof Blob)) {
      if (!reqHeaders.has('Content-Type')) {
        reqHeaders.set('Content-Type', 'application/json');
      }
      payloadBody = JSON.stringify(body);
    }

    let response;
    try {
      response = await fetchImpl(url, {
        method,
        headers: reqHeaders,
        body: payloadBody,
        credentials: 'omit',
      });
    } catch (networkErr) {
      const err = new ApiError({
        status: 503,
        message: 'Network connection failed. Check API server availability.',
        degraded: true,
        rawDetail: String(networkErr && networkErr.message ? networkErr.message : networkErr),
      });
      if (callbacks.onDegraded) callbacks.onDegraded(err);
      throw err;
    }

    const requestId = response.headers.get('X-Request-ID') || response.headers.get('x-request-id') || null;

    if (!response.ok) {
      const errorPayload = await readResponsePayload(response);
      const parsed = parseApiErrorDetail(errorPayload);
      const status = response.status;
      let retryAfterSeconds = null;
      if (status === 429) {
        const rawRetry = response.headers.get('Retry-After') || response.headers.get('retry-after');
        const parsedRetry = Number.parseInt(String(rawRetry || '30'), 10);
        retryAfterSeconds = Number.isFinite(parsedRetry) && parsedRetry > 0 ? parsedRetry : 30;
      }

      const apiErr = new ApiError({
        status,
        message: defaultErrorMessage(status, parsed.message),
        fieldErrors: parsed.fieldErrors,
        requestId,
        retryAfterSeconds,
        cursorReset: status === 400,
        degraded: status === 502 || status === 503,
        rawDetail: errorPayload ? errorPayload.detail : null,
      });

      if (status === 400 && callbacks.onCursorReset) {
        callbacks.onCursorReset(apiErr);
      } else if (status === 401) {
        authStore.clear();
        if (!suppressAuthRedirect && callbacks.onUnauthorized) {
          callbacks.onUnauthorized(apiErr);
        }
      } else if (status === 403 && callbacks.onForbidden) {
        callbacks.onForbidden(apiErr);
      } else if (status === 429 && callbacks.onRateLimit) {
        callbacks.onRateLimit(retryAfterSeconds, apiErr);
      } else if ((status === 502 || status === 503) && callbacks.onDegraded) {
        callbacks.onDegraded(apiErr);
      }

      throw apiErr;
    }

    if (response.status === 204) {
      return { data: null, status: 204, requestId, headers: response.headers };
    }

    if (responseType === 'blob') {
      const blob = await response.blob();
      return { data: blob, status: response.status, requestId, headers: response.headers };
    }

    const data = await readResponsePayload(response);
    return { data, status: response.status, requestId, headers: response.headers };
  }

  return {
    baseUrl,
    authStore,
    authorizedFetch,

    // --- Auth ---
    async login(username, password) {
      const res = await authorizedFetch('/auth/login', {
        method: 'POST',
        body: { username, password },
        skipAuth: true,
        suppressAuthRedirect: true,
      });
      const data = res.data || {};
      authStore.setSession({
        accessToken: data.access_token,
        tokenType: data.token_type || 'bearer',
        expiresAt: data.expires_at || null,
        user: data.user || null,
      });
      return data;
    },

    async logout() {
      try {
        await authorizedFetch('/auth/logout', { method: 'POST', suppressAuthRedirect: true });
      } finally {
        authStore.clear();
      }
    },

    async me() {
      const res = await authorizedFetch('/auth/me', { method: 'GET' });
      if (res.data) authStore.setUser(res.data);
      return res.data;
    },

    // --- Storage Health & Dashboard ---
    async getStorageHealth() {
      return (await authorizedFetch('/storage/health')).data;
    },

    async getDashboardSummary(params = {}) {
      return (await authorizedFetch('/dashboard/summary', { query: params })).data;
    },

    async getGrafanaLink(params = {}) {
      return (await authorizedFetch('/grafana/link', { query: params })).data;
    },

    // --- Events (Catalog, Detail, Related, Legacy Cursor) ---
    async getEventsCatalog(params = {}) {
      return (await authorizedFetch('/events/catalog', { query: params })).data;
    },

    async getEventDetail(eventId, params = {}) {
      return (await authorizedFetch(`/events/${encodeURIComponent(eventId)}`, { query: params })).data;
    },

    async getRelatedEvents(eventId, params = {}) {
      return (await authorizedFetch(`/events/${encodeURIComponent(eventId)}/related`, { query: params })).data;
    },

    async getLegacyEvents(params = {}) {
      return (await authorizedFetch('/events', { query: { view: 'legacy', include_ospf: true, ...params } })).data;
    },

    // --- Alerts & Incidents ---
    async getAlerts(params = {}) {
      return (await authorizedFetch('/alerts', { query: params })).data;
    },

    async getAlertDetail(alertId) {
      return (await authorizedFetch(`/alerts/${encodeURIComponent(alertId)}`)).data;
    },

    async getAlertEvidence(alertId) {
      return (await authorizedFetch(`/alerts/${encodeURIComponent(alertId)}/evidence`)).data;
    },

    async acknowledgeAlert(alertId, payload = {}) {
      return (await authorizedFetch(`/alerts/${encodeURIComponent(alertId)}/acknowledge`, {
        method: 'POST',
        body: payload,
      })).data;
    },

    async updateAlertStatus(alertId, payload) {
      return (await authorizedFetch(`/alerts/${encodeURIComponent(alertId)}/status`, {
        method: 'PATCH',
        body: payload,
      })).data;
    },

    // --- Topology ---
    async getTopology() {
      return (await authorizedFetch('/topology')).data;
    },

    async getTopologyNode(deviceId) {
      return (await authorizedFetch(`/topology/nodes/${encodeURIComponent(deviceId)}`)).data;
    },

    // --- Reports & CSV Export ---
    async getReportSummary(params = {}) {
      return (await authorizedFetch('/reports/summary', { query: params })).data;
    },

    async getReportEvents(params = {}) {
      return (await authorizedFetch('/reports/events', { query: params })).data;
    },

    async getReportIncidents(params = {}) {
      return (await authorizedFetch('/reports/incidents', { query: params })).data;
    },

    async getReportDevices(params = {}) {
      return (await authorizedFetch('/reports/devices', { query: params })).data;
    },

    async exportReportCsv(params = {}) {
      const reportName = params.report || 'summary';
      const query = { format: 'csv', limit: 500, ...params, report: reportName };
      const res = await authorizedFetch('/reports/export', {
        query,
        responseType: 'blob',
      });
      const disposition = res.headers.get('Content-Disposition') || res.headers.get('content-disposition');
      const truncatedHeader = res.headers.get('X-Report-Truncated') || res.headers.get('x-report-truncated');
      const filename = parseContentDispositionFilename(disposition, `network-${reportName}-report.csv`);
      return {
        blob: res.data,
        filename,
        truncated: String(truncatedHeader || '').toLowerCase() === 'true',
        requestId: res.requestId,
      };
    },

    // --- Devices (P1) ---
    async getDevices(params = {}) {
      return (await authorizedFetch('/devices', { query: params })).data;
    },

    async getDevice(deviceId) {
      return (await authorizedFetch(`/devices/${encodeURIComponent(deviceId)}`)).data;
    },

    async getDeviceEvents(deviceId, params = {}) {
      return (await authorizedFetch(`/devices/${encodeURIComponent(deviceId)}/events`, { query: params })).data;
    },

    async getDeviceIncidents(deviceId, params = {}) {
      return (await authorizedFetch(`/devices/${encodeURIComponent(deviceId)}/incidents`, { query: params })).data;
    },

    async createDevice(payload) {
      return (await authorizedFetch('/devices', { method: 'POST', body: payload })).data;
    },

    async updateDevice(deviceId, payload) {
      return (await authorizedFetch(`/devices/${encodeURIComponent(deviceId)}`, {
        method: 'PATCH',
        body: payload,
      })).data;
    },

    async deleteDevice(deviceId) {
      await authorizedFetch(`/devices/${encodeURIComponent(deviceId)}`, { method: 'DELETE' });
    },

    // --- Admin (P2): Users, Rules, Audit Logs ---
    async getUsers(params = {}) {
      return (await authorizedFetch('/users', { query: params })).data;
    },

    async createUser(payload) {
      return (await authorizedFetch('/users', { method: 'POST', body: payload })).data;
    },

    async updateUser(username, payload) {
      return (await authorizedFetch(`/users/${encodeURIComponent(username)}`, {
        method: 'PATCH',
        body: payload,
      })).data;
    },

    async getRules() {
      return (await authorizedFetch('/rules')).data;
    },

    async getRule(ruleId) {
      return (await authorizedFetch(`/rules/${encodeURIComponent(ruleId)}`)).data;
    },

    async createRule(payload) {
      return (await authorizedFetch('/rules', { method: 'POST', body: payload })).data;
    },

    async updateRule(ruleId, payload) {
      return (await authorizedFetch(`/rules/${encodeURIComponent(ruleId)}`, {
        method: 'PATCH',
        body: payload,
      })).data;
    },

    async deleteRule(ruleId) {
      await authorizedFetch(`/rules/${encodeURIComponent(ruleId)}`, { method: 'DELETE' });
    },

    async validateRule(ruleId) {
      return (await authorizedFetch(`/rules/${encodeURIComponent(ruleId)}/validate`, {
        method: 'POST',
      })).data;
    },

    async testRule(ruleId, payload) {
      return (await authorizedFetch(`/rules/${encodeURIComponent(ruleId)}/test`, {
        method: 'POST',
        body: payload,
      })).data;
    },

    async getAuditLogs(params = {}) {
      return (await authorizedFetch('/audit-logs', { query: params })).data;
    },

    // --- Telegram ChatOps ---
    async getTelegramStatus() {
      return (await authorizedFetch('/telegram/status')).data;
    },

    async updateTelegramSettings(payload) {
      return (await authorizedFetch('/telegram/settings', {
        method: 'PATCH',
        body: payload,
      })).data;
    },

    async sendTelegramTest(payload = {}) {
      return (await authorizedFetch('/telegram/test', {
        method: 'POST',
        body: payload,
      })).data;
    },

    async notifyAlertTelegram(alertId) {
      return (await authorizedFetch(`/telegram/alerts/${encodeURIComponent(alertId)}/notify`, {
        method: 'POST',
      })).data;
    },

    async listTelegramMutes(activeOnly = true) {
      return (await authorizedFetch('/telegram/mutes', {
        query: { active_only: activeOnly ? 'true' : 'false' },
      })).data;
    },

    async createTelegramMute(payload) {
      return (await authorizedFetch('/telegram/mutes', {
        method: 'POST',
        body: payload,
      })).data;
    },

    async deleteTelegramMute(muteId) {
      return (await authorizedFetch(`/telegram/mutes/${encodeURIComponent(muteId)}`, {
        method: 'DELETE',
      })).data;
    },

    async listTelegramDeliveries(params = {}) {
      return (await authorizedFetch('/telegram/deliveries', { query: params })).data;
    },
  };
}
