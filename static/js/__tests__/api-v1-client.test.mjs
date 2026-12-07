import test from 'node:test';
import assert from 'node:assert/strict';

import { ApiError, createApiClient, createMemoryAuthStore, normalizeBaseUrl, parseApiErrorDetail } from '../v1/api-client.js';
import { buildTimeRangeParams, formatLinkAvailability, formatMeanResolution, normalizeCounts } from '../v1/formatters.js';
import { canAccessView, getCapabilities, getVisibleNavItems, normalizeRole } from '../v1/rbac.js';

function makeJsonResponse(status, body, headers = {}) {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
  });
}

test('normalizeBaseUrl strips trailing slashes and defaults cleanly', () => {
  assert.equal(normalizeBaseUrl(undefined), 'http://localhost:8000/api/v1');
  assert.equal(normalizeBaseUrl('http://127.0.0.1:9000/api/v1///'), 'http://127.0.0.1:9000/api/v1');
});

test('authorizedFetch always sets credentials=omit and Authorization Bearer token without touching storage', async () => {
  const calls = [];
  const store = createMemoryAuthStore();
  const mockFetch = async (url, init) => {
    calls.push({ url, init });
    if (url.endsWith('/auth/login')) {
      return makeJsonResponse(200, {
        access_token: 'tok-secret-123',
        token_type: 'bearer',
        expires_at: '2026-12-08T00:00:00Z',
        user: { username: 'alice', role: 'analyst' },
      });
    }
    return makeJsonResponse(200, { status: 'ok', loki: 'ok', postgres: 'ok' });
  };

  const client = createApiClient({ baseUrl: 'http://api.local/api/v1/', fetchImpl: mockFetch, authStore: store });
  await client.login('alice', 'correct-horse-battery');
  await client.getStorageHealth();

  assert.equal(calls.length, 2);
  assert.equal(calls[0].init.credentials, 'omit');
  assert.equal(calls[0].init.headers.get('Authorization'), null);
  assert.equal(calls[1].init.credentials, 'omit');
  assert.equal(calls[1].init.headers.get('Authorization'), 'Bearer tok-secret-123');
  assert.equal(store.getToken(), 'tok-secret-123');
});

test('401 clears memory token and invokes onUnauthorized with X-Request-ID; 403 preserves token', async () => {
  const store = createMemoryAuthStore();
  store.setSession({ accessToken: 'tok-1', user: { username: 'bob', role: 'viewer' } });
  let unauthErr = null;
  let forbiddenErr = null;

  const client = createApiClient({
    fetchImpl: async (url) => {
      if (url.includes('/forbidden')) {
        return makeJsonResponse(403, { detail: 'Forbidden' }, { 'X-Request-ID': 'req-403' });
      }
      return makeJsonResponse(401, { detail: 'Revoked' }, { 'X-Request-ID': 'req-401' });
    },
    authStore: store,
    onUnauthorized: (err) => { unauthErr = err; },
    onForbidden: (err) => { forbiddenErr = err; },
  });

  await assert.rejects(() => client.authorizedFetch('/forbidden'), (err) => err instanceof ApiError && err.status === 403);
  assert.equal(forbiddenErr.requestId, 'req-403');
  assert.equal(store.getToken(), 'tok-1');

  await assert.rejects(() => client.authorizedFetch('/dashboard/summary'), (err) => err instanceof ApiError && err.status === 401);
  assert.equal(unauthErr.requestId, 'req-401');
  assert.equal(store.getToken(), null);
});

test('422 parses both string and array detail payloads; 400/404/409/413/429/503 map accurately', async () => {
  assert.deepEqual(parseApiErrorDetail({ detail: 'Plain failure' }), { message: 'Plain failure', fieldErrors: {} });
  const arrParsed = parseApiErrorDetail({
    detail: [
      { loc: ['body', 'username'], type: 'value_error', msg: 'Invalid username' },
      { loc: ['body', 'password'], type: 'string_too_short', msg: 'Too short' },
    ],
  });
  assert.equal(arrParsed.fieldErrors.username, 'Invalid username');
  assert.equal(arrParsed.fieldErrors.password, 'Too short');

  let cursorResetTriggered = false;
  let rateLimitSecs = null;
  let degradedTriggered = false;

  const client = createApiClient({
    fetchImpl: async (url) => {
      if (url.includes('/400')) return makeJsonResponse(400, { detail: 'Bad cursor' }, { 'X-Request-ID': 'r-400' });
      if (url.includes('/404')) return makeJsonResponse(404, { detail: 'Not found' }, { 'X-Request-ID': 'r-404' });
      if (url.includes('/409')) return makeJsonResponse(409, { detail: 'Conflict' }, { 'X-Request-ID': 'r-409' });
      if (url.includes('/413')) return makeJsonResponse(413, { detail: 'Payload too large' }, { 'X-Request-ID': 'r-413' });
      if (url.includes('/429')) return makeJsonResponse(429, { detail: 'Slow down' }, { 'Retry-After': '42', 'X-Request-ID': 'r-429' });
      return makeJsonResponse(503, { detail: 'Loki down' }, { 'X-Request-ID': 'r-503' });
    },
    onCursorReset: () => { cursorResetTriggered = true; },
    onRateLimit: (secs) => { rateLimitSecs = secs; },
    onDegraded: () => { degradedTriggered = true; },
  });

  await assert.rejects(() => client.authorizedFetch('/400'), (e) => e.cursorReset && e.requestId === 'r-400');
  assert.equal(cursorResetTriggered, true);
  await assert.rejects(() => client.authorizedFetch('/404'), (e) => e.status === 404 && e.requestId === 'r-404');
  await assert.rejects(() => client.authorizedFetch('/409'), (e) => e.status === 409 && e.requestId === 'r-409');
  await assert.rejects(() => client.authorizedFetch('/413'), (e) => e.status === 413 && e.requestId === 'r-413');
  await assert.rejects(() => client.authorizedFetch('/429'), (e) => e.status === 429 && e.retryAfterSeconds === 42);
  assert.equal(rateLimitSecs, 42);
  await assert.rejects(() => client.authorizedFetch('/503'), (e) => e.status === 503 && e.degraded === true);
  assert.equal(degradedTriggered, true);
});

test('exportReportCsv reads Content-Disposition filename and X-Report-Truncated header', async () => {
  const client = createApiClient({
    fetchImpl: async () => new Response('col1,col2\n1,2\n', {
      status: 200,
      headers: {
        'Content-Type': 'text/csv',
        'Content-Disposition': 'attachment; filename="events_2026.csv"',
        'X-Report-Truncated': 'true',
        'X-Request-ID': 'req-csv',
      },
    }),
  });
  const res = await client.exportReportCsv({ report: 'events', limit: 1000 });
  assert.equal(res.filename, 'events_2026.csv');
  assert.equal(res.truncated, true);
  assert.equal(res.requestId, 'req-csv');
  assert.equal(await res.blob.text(), 'col1,col2\n1,2\n');
});

test('KPI formatters and 90-day range validation follow contract strictly', () => {
  assert.equal(formatMeanResolution(null), '—');
  assert.equal(formatMeanResolution(75), '1m 15s');
  assert.equal(formatLinkAvailability(null), 'N/A');
  assert.equal(formatLinkAvailability(99.5), '99.50%');

  const sev = normalizeCounts({ critical: 3 }, ['critical', 'high', 'medium', 'low', 'info']);
  assert.deepEqual(sev, { critical: 3, high: 0, medium: 0, low: 0, info: 0 });

  const tooLong = buildTimeRangeParams({
    period: 'custom',
    start: '2026-01-01T00:00:00Z',
    end: '2026-06-01T00:00:00Z',
  });
  assert.ok(tooLong.error && tooLong.error.includes('90 days'));
});

test('RBAC 3-role matrix enforces admin, analyst, and viewer boundaries', () => {
  assert.equal(normalizeRole('tier2'), 'analyst');
  assert.equal(normalizeRole('tier1'), 'viewer');

  assert.equal(getVisibleNavItems('admin').length, 9);
  assert.equal(canAccessView('admin', 'users'), true);
  assert.equal(getCapabilities('admin').includeRaw, true);
  assert.equal(getCapabilities('admin').reopenAlertNew, true);

  assert.deepEqual(getVisibleNavItems('analyst').map((i) => i.id), ['dashboard', 'topology', 'events', 'alerts', 'devices', 'reports']);
  assert.equal(getCapabilities('analyst').includeRaw, false);
  assert.equal(getCapabilities('analyst').reopenAlertNew, false);
  assert.equal(getCapabilities('analyst').deviceWrite, false);

  assert.deepEqual(getVisibleNavItems('viewer').map((i) => i.id), ['dashboard', 'topology', 'reports']);
  assert.deepEqual(getCapabilities('viewer').allowedReports, ['summary']);
  assert.equal(getCapabilities('viewer').showManagementIp, false);
  assert.equal(getCapabilities('viewer').showSignificantEvents, false);
});
