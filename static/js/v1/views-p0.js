/**
 * P0 Operational Views for /api/v1:
 * - Dashboard Summary + Grafana Deep-link + Storage Health
 * - Events Catalog (frozen UTC range pagination) + Event Detail + Related + Legacy Cursor
 * - Alerts & Incidents + Evidence + Acknowledge/Status mutations + Grafana link
 * - Topology Graph (UUID & synthetic node inspection, truncated warning, unmapped target=null, 4 OSPF states)
 * - Reports & Authenticated CSV Export (Content-Disposition filename + X-Report-Truncated warning)
 */

import {
  CATEGORY_KEYS,
  DEVICE_STATUS_KEYS,
  OSPF_STATES,
  SEVERITY_KEYS,
  buildTimeRangeParams,
  clearEl,
  el,
  formatLinkAvailability,
  formatMeanResolution,
  formatTimestamp,
  normalizeCounts,
  normalizePageEnvelope,
} from './formatters.js';

function formatErrorWithRequestId(err) {
  const base = err && err.message ? err.message : 'Request failed.';
  return err && err.requestId ? `${base} (X-Request-ID: ${err.requestId})` : base;
}

function makeSelect(id, options, selectedValue) {
  const select = el('select', { id, className: 'nem-select' });
  for (const opt of options) {
    const o = el('option', { value: opt.value, text: opt.label });
    if (String(opt.value) === String(selectedValue ?? '')) o.selected = true;
    select.appendChild(o);
  }
  return select;
}

function triggerBlobDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename || 'report.csv';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function buildRangeFilterFields(state) {
  const periodSel = makeSelect(
    'v1-filter-period',
    [
      { value: 'daily', label: 'Daily' },
      { value: 'weekly', label: 'Weekly' },
      { value: 'monthly', label: 'Monthly' },
      { value: 'custom', label: 'Custom UTC (<=90d)' },
    ],
    state.period || 'daily',
  );
  const startInput = el('input', {
    id: 'v1-filter-start',
    type: 'text',
    className: 'nem-input',
    placeholder: '2026-12-01T00:00:00Z',
    value: state.start || '',
  });
  const endInput = el('input', {
    id: 'v1-filter-end',
    type: 'text',
    className: 'nem-input',
    placeholder: '2026-12-07T00:00:00Z',
    value: state.end || '',
  });
  return { periodSel, startInput, endInput };
}

/**
 * 1. Dashboard Summary View + Storage Health + Grafana Link
 */
export function createDashboardController(ctx) {
  let state = {
    period: 'daily',
    start: '',
    end: '',
    severity: '',
    category: '',
    device_name: '',
    search: '',
  };
  let lastSummary = null;

  async function openGrafana() {
    const range = buildTimeRangeParams(state);
    if (range.error) {
      ctx.showBanner('warn', range.error);
      return;
    }
    try {
      const res = await ctx.api.getGrafanaLink({
        ...range,
        severity: state.severity || undefined,
        category: state.category || undefined,
        device_name: state.device_name || undefined,
        search: state.search || undefined,
      });
      if (res && res.url) {
        window.open(res.url, '_blank', 'noopener,noreferrer');
      } else {
        ctx.showBanner('warn', 'Grafana link response did not contain a URL.');
      }
    } catch (err) {
      ctx.showBanner('error', formatErrorWithRequestId(err));
    }
  }

  function renderSummaryData(container, summary, health, errorNote = null) {
    clearEl(container);

    if (errorNote) {
      container.appendChild(
        el('div', { className: 'v1-banner v1-banner--error', id: 'v1-dashboard-error' },
          el('span', { text: errorNote }),
          el('button', { type: 'button', className: 'nem-btn nem-btn-outline nem-btn-sm', text: 'Retry', onClick: () => loadAndRender(container) }),
        ),
      );
    }

    if (health) {
      const healthStatus = String(health.status || 'unknown').toLowerCase();
      if (healthStatus === 'degraded') {
        container.appendChild(
          el('div', { className: 'v1-banner v1-banner--warn', id: 'v1-health-degraded-banner' },
            el('span', {
              text: `Storage Health DEGRADED — Loki: ${health.loki || 'unknown'}, PostgreSQL: ${health.postgres || 'unknown'}`,
            }),
          ),
        );
      }
    }

    if (!summary) {
      container.appendChild(
        el('div', { className: 'v1-empty', id: 'v1-dashboard-nodata', text: 'No dashboard summary available yet.' }),
      );
      return;
    }

    // Coverage Start notice
    container.appendChild(
      el('div', { className: 'v1-banner v1-banner--info', id: 'v1-coverage-start' },
        el('span', {
          text: `PostgreSQL coverage_start: ${formatTimestamp(summary.coverage_start)} · Window: ${formatTimestamp(summary.window_start || summary.start)} → ${formatTimestamp(summary.window_end || summary.end)}`,
        }),
      ),
    );

    const totalEvents = Number(summary.total_events ?? 0);
    const totalAlerts = Number(summary.total_alerts ?? summary.open_incidents ?? 0);

    // Primary KPI strip
    const kpiGrid = el('div', { className: 'v1-kpi-grid' },
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: 'Total Events' }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-total-events', text: String(totalEvents) }),
      ),
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: 'Alerts / Incidents' }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-total-alerts', text: String(totalAlerts) }),
      ),
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: 'Registered Devices' }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-registered-devices', text: String(summary.registered_devices ?? 0) }),
      ),
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: 'Mean Resolution Time' }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-mean-resolution', text: formatMeanResolution(summary.mean_resolution_seconds) }),
      ),
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: 'Link Availability' }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-link-availability', text: formatLinkAvailability(summary.link_availability) }),
      ),
    );
    container.appendChild(kpiGrid);

    // Distinct Empty State when 0 events
    if (totalEvents === 0) {
      container.appendChild(
        el('div', { className: 'v1-empty', id: 'v1-dashboard-empty', style: 'margin-bottom: 16px;' },
          el('strong', { text: '0 events recorded in the selected window.' }),
          el('div', { style: 'margin-top: 6px; font-size: 13px;', text: 'Query succeeded with empty dataset (not a backend error).' }),
        ),
      );
    }

    // Separate Device Status + Severity + Category breakdowns
    const deviceStatus = normalizeCounts(summary.device_status, DEVICE_STATUS_KEYS);
    const bySeverity = normalizeCounts(summary.by_severity, SEVERITY_KEYS);
    const byCategory = normalizeCounts(summary.by_category, CATEGORY_KEYS);

    const splitGrid = el('div', { className: 'v1-split-grid' },
      el('div', { className: 'v1-card', id: 'v1-device-status-card' },
        el('h3', { style: 'margin: 0 0 10px; font-size: 14px;', text: 'Device Status Breakdown' }),
        el('div', { className: 'v1-chip-row' },
          ...DEVICE_STATUS_KEYS.map((k) => el('span', { className: 'v1-chip', text: `${k}: ${deviceStatus[k]}` })),
        ),
      ),
      el('div', { className: 'v1-card', id: 'v1-by-severity-card' },
        el('h3', { style: 'margin: 0 0 10px; font-size: 14px;', text: 'Events by Severity' }),
        el('div', { className: 'v1-chip-row' },
          ...Object.entries(bySeverity).map(([k, v]) => el('span', { className: 'v1-chip', text: `${k}: ${v}` })),
        ),
      ),
      el('div', { className: 'v1-card', id: 'v1-by-category-card' },
        el('h3', { style: 'margin: 0 0 10px; font-size: 14px;', text: 'Events by Category' }),
        el('div', { className: 'v1-chip-row' },
          ...Object.entries(byCategory).map(([k, v]) => el('span', { className: 'v1-chip', text: `${k}: ${v}` })),
        ),
      ),
    );
    container.appendChild(splitGrid);

    // Optional significant_events (omitted by backend for viewer role)
    if (ctx.caps.showSignificantEvents && Array.isArray(summary.significant_events)) {
      const sigCard = el('div', { className: 'v1-card', id: 'v1-significant-events-card' },
        el('h3', { style: 'margin: 0 0 10px; font-size: 14px;', text: 'Significant Events' }),
      );
      if (summary.significant_events.length === 0) {
        sigCard.appendChild(el('div', { className: 'v1-page-sub', text: 'No significant events in this window.' }));
      } else {
        const table = el('table', { className: 'v1-table' },
          el('thead', {}, el('tr', {},
            el('th', { text: 'Timestamp' }),
            el('th', { text: 'Device' }),
            el('th', { text: 'Severity' }),
            el('th', { text: 'Message' }),
          )),
          el('tbody', {}, ...summary.significant_events.map((ev) =>
            el('tr', {},
              el('td', { text: formatTimestamp(ev.timestamp) }),
              el('td', { text: ev.device_name || '—' }),
              el('td', { text: ev.severity || '—' }),
              el('td', { text: ev.message || '—' }),
            ),
          )),
        );
        sigCard.appendChild(el('div', { className: 'v1-table-wrap' }, table));
      }
      container.appendChild(sigCard);
    }
  }

  async function loadAndRender(resultsContainer) {
    const range = buildTimeRangeParams(state);
    if (range.error) {
      ctx.showBanner('warn', range.error);
      return;
    }
    ctx.hideBanner();
    const params = {
      ...range,
      severity: state.severity || undefined,
      category: state.category || undefined,
      device_name: state.device_name || undefined,
      search: state.search || undefined,
    };

    let summary = lastSummary;
    let health = null;
    let errorNote = null;

    try {
      const [sumRes, healthRes] = await Promise.allSettled([
        ctx.api.getDashboardSummary(params),
        ctx.refreshStorageHealth(),
      ]);
      if (sumRes.status === 'fulfilled') {
        summary = sumRes.value;
        lastSummary = summary;
      } else {
        errorNote = formatErrorWithRequestId(sumRes.reason);
      }
      if (healthRes.status === 'fulfilled') {
        health = healthRes.value;
      }
    } catch (err) {
      errorNote = formatErrorWithRequestId(err);
    }

    renderSummaryData(resultsContainer, summary, health, errorNote);
  }

  return async function renderDashboardView(root) {
    clearEl(root);
    const header = el('div', { className: 'v1-page-header' },
      el('div', {},
        el('h1', { className: 'v1-page-title', text: 'Network Monitoring Dashboard' }),
        el('p', { className: 'v1-page-sub', text: 'Operational telemetry summary, device health, and Grafana drill-down.' }),
      ),
      el('div', { style: 'display: flex; gap: 8px; flex-wrap: wrap;' },
        el('button', { type: 'button', id: 'v1-open-grafana-btn', className: 'nem-btn nem-btn-outline nem-btn-sm', text: 'Mở trên Grafana', onClick: openGrafana }),
      ),
    );
    root.appendChild(header);

    const { periodSel, startInput, endInput } = buildRangeFilterFields(state);
    const sevSel = makeSelect('v1-dash-severity', [
      { value: '', label: 'All severities' },
      ...SEVERITY_KEYS.map((s) => ({ value: s, label: s })),
    ], state.severity);
    const catSel = makeSelect('v1-dash-category', [
      { value: '', label: 'All categories' },
      ...CATEGORY_KEYS.map((c) => ({ value: c, label: c })),
    ], state.category);
    const devInput = el('input', { id: 'v1-dash-device', type: 'text', className: 'nem-input', placeholder: 'Device name', value: state.device_name });
    const searchInput = el('input', { id: 'v1-dash-search', type: 'text', className: 'nem-input', placeholder: 'Search…', value: state.search });

    const resultsContainer = el('div', { id: 'v1-dashboard-results' });

    const toolbar = el('form', {
      className: 'v1-toolbar',
      onSubmit: (e) => {
        e.preventDefault();
        state = {
          period: periodSel.value,
          start: startInput.value.trim(),
          end: endInput.value.trim(),
          severity: sevSel.value,
          category: catSel.value,
          device_name: devInput.value.trim(),
          search: searchInput.value.trim(),
        };
        loadAndRender(resultsContainer);
      },
    },
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-period', text: 'Period' }), periodSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-start', text: 'Start (UTC)' }), startInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-end', text: 'End (UTC)' }), endInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-dash-severity', text: 'Severity' }), sevSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-dash-category', text: 'Category' }), catSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-dash-device', text: 'Device' }), devInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-dash-search', text: 'Search' }), searchInput),
      el('button', { type: 'submit', id: 'v1-dash-apply-btn', className: 'nem-btn nem-btn-primary nem-btn-sm', text: 'Apply' }),
    );

    root.appendChild(toolbar);
    root.appendChild(resultsContainer);
    await loadAndRender(resultsContainer);
  };
}

/**
 * 2. Events Catalog (numbered pagination w/ frozen range), Detail, Related & Legacy Cursor
 */
export function createEventsController(ctx) {
  let mode = 'catalog'; // 'catalog' | 'cursor'
  let catalogState = {
    page: 1,
    page_size: 50,
    sort: 'desc',
    period: 'daily',
    start: '',
    end: '',
    device_id: '',
    device_name: '',
    severity: '',
    category: '',
    event_type: '',
    vendor: '',
    search: '',
  };
  let frozenCatalogQuery = null;
  let cursorState = {
    cursor: null,
    history: [],
    page_size: 50,
    device_name: '',
    severity: '',
  };

  async function openEventDrawer(eventId) {
    ctx.openDrawer(`Event ${eventId.slice(0, 12)}…`, el('div', { text: 'Loading event detail…' }));
    const body = ctx.getDrawerBody();
    const rangeParams = frozenCatalogQuery
      ? { period: frozenCatalogQuery.period, start: frozenCatalogQuery.start, end: frozenCatalogQuery.end }
      : { period: 'daily' };

    async function renderDetail(includeRaw = false) {
      clearEl(body);
      try {
        const [detail, related] = await Promise.all([
          ctx.api.getEventDetail(eventId, { ...rangeParams, include_raw: includeRaw ? 'true' : 'false' }),
          ctx.api.getRelatedEvents(eventId, { ...rangeParams, limit: 20 }).catch(() => ({ items: [] })),
        ]);

        if (detail.payload_status === 'unavailable') {
          body.appendChild(
            el('div', { className: 'v1-banner v1-banner--warn', id: 'v1-payload-unavailable-notice' },
              el('span', { text: 'Loki raw payload is currently unavailable (payload_status="unavailable"). PostgreSQL metadata remains accessible.' }),
            ),
          );
        }

        const metaCard = el('div', { className: 'v1-card' },
          el('div', { style: 'font-size: 12px; color: var(--color-text-muted); margin-bottom: 6px;', text: `Event ID: ${detail.event_id || eventId}` }),
          el('div', { text: `Timestamp: ${formatTimestamp(detail.timestamp)}` }),
          el('div', { text: `Device: ${detail.device_name || '—'} (${detail.device_id || 'unmapped'})` }),
          el('div', { text: `Severity / Category: ${detail.severity || '—'} / ${detail.category || '—'}` }),
          el('div', { text: `Event Type / Vendor: ${detail.event_type || '—'} / ${detail.vendor || '—'}` }),
          el('div', { text: `Payload Status: ${detail.payload_status || 'available'}` }),
        );
        body.appendChild(metaCard);

        // XSS-safe plain text message
        body.appendChild(el('h4', { style: 'margin: 4px 0;', text: 'Normalized Message' }));
        body.appendChild(el('pre', { className: 'v1-mono-pre', id: 'v1-event-message-pre', text: detail.message || '—' }));

        if (ctx.caps.includeRaw) {
          const rawHeader = el('div', { style: 'display:flex; justify-content:space-between; align-items:center; gap:8px;' },
            el('h4', { style: 'margin: 4px 0;', text: 'Raw Message (Redacted)' }),
            el('button', {
              type: 'button',
              id: 'v1-event-include-raw-btn',
              className: 'nem-btn nem-btn-outline nem-btn-sm',
              text: includeRaw ? 'Reload Raw' : 'Load Raw (?include_raw=true)',
              onClick: () => renderDetail(true),
            }),
          );
          body.appendChild(rawHeader);
          body.appendChild(el('pre', {
            className: 'v1-mono-pre',
            id: 'v1-event-raw-pre',
            text: detail.raw_message || (includeRaw ? '(not returned)' : '(click button to request redacted raw message)'),
          }));
        }

        const relItems = Array.isArray(related?.items) ? related.items : (Array.isArray(related) ? related : []);
        body.appendChild(el('h4', { style: 'margin: 8px 0 4px;', text: `Related Events (${relItems.length})` }));
        if (relItems.length === 0) {
          body.appendChild(el('div', { className: 'v1-page-sub', text: 'No related events found.' }));
        } else {
          const list = el('div', { style: 'display:flex; flex-direction:column; gap:6px;' },
            ...relItems.map((rel) =>
              el('div', { className: 'v1-card', style: 'padding: 10px;' },
                el('div', { style: 'font-size: 12px; font-weight: 600;', text: `${rel.event_type || 'event'} · ${rel.severity || '—'} · ${formatTimestamp(rel.timestamp)}` }),
                el('div', { style: 'font-size: 12px;', text: rel.message || rel.event_id || '' }),
              ),
            ),
          );
          body.appendChild(list);
        }
      } catch (err) {
        body.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    await renderDetail(false);
  }

  return async function renderEventsView(root) {
    clearEl(root);
    root.appendChild(
      el('div', { className: 'v1-page-header' },
        el('div', {},
          el('h1', { className: 'v1-page-title', text: 'Network Events' }),
          el('p', { className: 'v1-page-sub', text: 'Numbered catalog query (/events/catalog) and independent legacy cursor history (/events).' }),
        ),
      ),
    );

    const tabs = el('div', { className: 'v1-tabs' },
      el('button', {
        type: 'button',
        id: 'v1-events-tab-catalog',
        className: `nem-btn nem-btn-outline nem-btn-sm v1-tab-btn ${mode === 'catalog' ? 'active' : ''}`,
        text: 'Catalog (Paged)',
        onClick: () => { mode = 'catalog'; renderEventsView(root); },
      }),
      el('button', {
        type: 'button',
        id: 'v1-events-tab-cursor',
        className: `nem-btn nem-btn-outline nem-btn-sm v1-tab-btn ${mode === 'cursor' ? 'active' : ''}`,
        text: 'Legacy Cursor History',
        onClick: () => { mode = 'cursor'; renderEventsView(root); },
      }),
    );
    root.appendChild(tabs);

    const resultsArea = el('div', { id: 'v1-events-results' });

    if (mode === 'catalog') {
      const { periodSel, startInput, endInput } = buildRangeFilterFields(catalogState);
      const devIdInput = el('input', { id: 'v1-ev-device-id', className: 'nem-input', placeholder: 'Device UUID', value: catalogState.device_id });
      const devNameInput = el('input', { id: 'v1-ev-device-name', className: 'nem-input', placeholder: 'Device name', value: catalogState.device_name });
      const sevSel = makeSelect('v1-ev-severity', [{ value: '', label: 'All' }, ...SEVERITY_KEYS.map((s) => ({ value: s, label: s }))], catalogState.severity);
      const catSel = makeSelect('v1-ev-category', [{ value: '', label: 'All' }, ...CATEGORY_KEYS.map((c) => ({ value: c, label: c }))], catalogState.category);
      const typeInput = el('input', { id: 'v1-ev-type', className: 'nem-input', placeholder: 'event_type', value: catalogState.event_type });
      const vendorInput = el('input', { id: 'v1-ev-vendor', className: 'nem-input', placeholder: 'vendor', value: catalogState.vendor });
      const searchInput = el('input', { id: 'v1-ev-search', className: 'nem-input', placeholder: 'Search message…', value: catalogState.search });
      const sortSel = makeSelect('v1-ev-sort', [{ value: 'desc', label: 'Newest first (desc)' }, { value: 'asc', label: 'Oldest first (asc)' }], catalogState.sort);
      const sizeInput = el('input', { id: 'v1-ev-page-size', type: 'number', min: 1, max: 200, className: 'nem-input', value: catalogState.page_size });

      function snapshotQuery() {
        const range = buildTimeRangeParams({
          period: periodSel.value,
          start: startInput.value.trim(),
          end: endInput.value.trim(),
        });
        if (range.error) return { error: range.error };
        const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
        // Freeze explicit start/end if custom wasn't set so pagination never drifts
        const frozenStart = range.start || catalogState.start || '';
        const frozenEnd = range.end || catalogState.end || (frozenStart ? nowIso : '');
        frozenCatalogQuery = {
          ...range,
          ...(frozenStart ? { start: frozenStart } : {}),
          ...(frozenEnd ? { end: frozenEnd } : {}),
          sort: sortSel.value,
          page_size: Math.min(200, Math.max(1, Number(sizeInput.value) || 50)),
          device_id: devIdInput.value.trim() || undefined,
          device_name: devNameInput.value.trim() || undefined,
          severity: sevSel.value || undefined,
          category: catSel.value || undefined,
          event_type: typeInput.value.trim() || undefined,
          vendor: vendorInput.value.trim() || undefined,
          search: searchInput.value.trim() || undefined,
        };
        return frozenCatalogQuery;
      }

      async function loadCatalogPage(targetPage) {
        if (!frozenCatalogQuery) {
          const snap = snapshotQuery();
          if (snap.error) {
            ctx.showBanner('warn', snap.error);
            return;
          }
        }
        catalogState.page = Math.min(1000, Math.max(1, targetPage));
        clearEl(resultsArea);
        resultsArea.appendChild(el('div', { className: 'v1-card', text: 'Loading events catalog…' }));
        try {
          const raw = await ctx.api.getEventsCatalog({
            ...frozenCatalogQuery,
            page: catalogState.page,
          });
          const pageData = normalizePageEnvelope(raw, catalogState.page, frozenCatalogQuery.page_size);
          clearEl(resultsArea);
          if (pageData.items.length === 0) {
            resultsArea.appendChild(el('div', { className: 'v1-empty', id: 'v1-events-empty', text: 'No events matched the selected filters (0 rows).' }));
            return;
          }
          const table = el('table', { className: 'v1-table' },
            el('thead', {}, el('tr', {},
              el('th', { text: 'Time' }),
              el('th', { text: 'Device' }),
              el('th', { text: 'Severity' }),
              el('th', { text: 'Category' }),
              el('th', { text: 'Message' }),
              el('th', { text: 'Action' }),
            )),
            el('tbody', {}, ...pageData.items.map((ev) =>
              el('tr', {},
                el('td', { text: formatTimestamp(ev.timestamp) }),
                el('td', { text: ev.device_name || '—' }),
                el('td', { text: ev.severity || '—' }),
                el('td', { text: ev.category || '—' }),
                el('td', { text: ev.message || '—' }),
                el('td', {},
                  el('button', {
                    type: 'button',
                    className: 'nem-btn nem-btn-outline nem-btn-sm v1-event-detail-btn',
                    text: 'Inspect',
                    onClick: () => openEventDrawer(ev.event_id),
                  }),
                ),
              ),
            )),
          );
          const totalPages = Math.max(1, Math.ceil(pageData.total / pageData.page_size));
          const pager = el('div', { className: 'v1-pagination' },
            el('span', { className: 'v1-page-sub', text: `Page ${pageData.page} of ${totalPages} · Total: ${pageData.total}` }),
            el('div', { style: 'display:flex; gap:8px;' },
              el('button', {
                type: 'button',
                id: 'v1-events-prev',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: 'Previous',
                disabled: pageData.page <= 1,
                onClick: () => loadCatalogPage(pageData.page - 1),
              }),
              el('button', {
                type: 'button',
                id: 'v1-events-next',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: 'Next',
                disabled: pageData.page >= totalPages,
                onClick: () => loadCatalogPage(pageData.page + 1),
              }),
            ),
          );
          resultsArea.appendChild(el('div', { className: 'v1-card' }, el('div', { className: 'v1-table-wrap' }, table), pager));
        } catch (err) {
          clearEl(resultsArea);
          resultsArea.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
        }
      }

      const form = el('form', {
        className: 'v1-toolbar',
        onSubmit: (e) => {
          e.preventDefault();
          catalogState = {
            ...catalogState,
            period: periodSel.value,
            start: startInput.value.trim(),
            end: endInput.value.trim(),
            device_id: devIdInput.value.trim(),
            device_name: devNameInput.value.trim(),
            severity: sevSel.value,
            category: catSel.value,
            event_type: typeInput.value.trim(),
            vendor: vendorInput.value.trim(),
            search: searchInput.value.trim(),
            sort: sortSel.value,
            page_size: Number(sizeInput.value) || 50,
            page: 1,
          };
          const snap = snapshotQuery();
          if (snap.error) {
            ctx.showBanner('warn', snap.error);
            return;
          }
          loadCatalogPage(1);
        },
      },
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-period', text: 'Period' }), periodSel),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-start', text: 'Start (UTC)' }), startInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-end', text: 'End (UTC)' }), endInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-device-name', text: 'Device Name' }), devNameInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-device-id', text: 'Device ID' }), devIdInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-severity', text: 'Severity' }), sevSel),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-category', text: 'Category' }), catSel),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-type', text: 'Event Type' }), typeInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-vendor', text: 'Vendor' }), vendorInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-search', text: 'Search' }), searchInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-sort', text: 'Sort' }), sortSel),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-page-size', text: 'Page Size' }), sizeInput),
        el('button', { type: 'submit', id: 'v1-ev-apply-btn', className: 'nem-btn nem-btn-primary nem-btn-sm', text: 'Query Catalog' }),
      );

      root.appendChild(form);
      root.appendChild(resultsArea);
      await loadCatalogPage(catalogState.page);
    } else {
      // Legacy Cursor Mode
      const devInput = el('input', { id: 'v1-cur-device', className: 'nem-input', placeholder: 'Device name', value: cursorState.device_name });
      const sevSel = makeSelect('v1-cur-severity', [{ value: '', label: 'All' }, ...SEVERITY_KEYS.map((s) => ({ value: s, label: s }))], cursorState.severity);

      async function loadCursorPage(resetNotice = null) {
        clearEl(resultsArea);
        if (resetNotice) {
          resultsArea.appendChild(el('div', { className: 'v1-banner v1-banner--warn', id: 'v1-cursor-reset-banner', text: resetNotice }));
        }
        try {
          const data = await ctx.api.getLegacyEvents({
            cursor: cursorState.cursor || undefined,
            page_size: cursorState.page_size,
            device_name: cursorState.device_name || undefined,
            severity: cursorState.severity || undefined,
            include_ospf: true,
          });
          const items = Array.isArray(data?.items) ? data.items : (Array.isArray(data?.events) ? data.events : []);
          const nextCursor = data?.next_cursor || null;

          if (items.length === 0) {
            resultsArea.appendChild(el('div', { className: 'v1-empty', text: 'No legacy cursor events found.' }));
            return;
          }
          const table = el('table', { className: 'v1-table' },
            el('thead', {}, el('tr', {},
              el('th', { text: 'Timestamp' }),
              el('th', { text: 'Device' }),
              el('th', { text: 'Severity' }),
              el('th', { text: 'Message' }),
              el('th', { text: 'Raw Access' }),
            )),
            el('tbody', {}, ...items.map((ev) =>
              el('tr', {},
                el('td', { text: formatTimestamp(ev.timestamp) }),
                el('td', { text: ev.device_name || '—' }),
                el('td', { text: ev.severity || '—' }),
                el('td', { text: ev.message || '—' }),
                el('td', { text: ev.raw_message === '[restricted]' ? '[restricted] (policy restricted)' : (ev.raw_message || '—') }),
              ),
            )),
          );
          const pager = el('div', { className: 'v1-pagination' },
            el('span', { className: 'v1-page-sub', text: `OSPF included · Cursor active: ${cursorState.cursor ? 'yes' : 'initial page'}` }),
            el('div', { style: 'display:flex; gap:8px;' },
              el('button', {
                type: 'button',
                id: 'v1-cursor-next-btn',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: 'Next Cursor Page',
                disabled: !nextCursor,
                onClick: () => {
                  cursorState.history.push(cursorState.cursor);
                  cursorState.cursor = nextCursor;
                  loadCursorPage();
                },
              }),
            ),
          );
          resultsArea.appendChild(el('div', { className: 'v1-card' }, el('div', { className: 'v1-table-wrap' }, table), pager));
        } catch (err) {
          if (err && err.status === 400) {
            cursorState.cursor = null;
            cursorState.history = [];
            return loadCursorPage(`Cursor expired or invalid (${formatErrorWithRequestId(err)}); reset to first page.`);
          }
          resultsArea.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
        }
      }

      const form = el('form', {
        className: 'v1-toolbar',
        onSubmit: (e) => {
          e.preventDefault();
          cursorState.device_name = devInput.value.trim();
          cursorState.severity = sevSel.value;
          cursorState.cursor = null;
          cursorState.history = [];
          loadCursorPage();
        },
      },
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-cur-device', text: 'Device Name' }), devInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-cur-severity', text: 'Severity' }), sevSel),
        el('button', { type: 'submit', className: 'nem-btn nem-btn-primary nem-btn-sm', text: 'Query Legacy Cursor' }),
      );
      root.appendChild(form);
      root.appendChild(resultsArea);
      await loadCursorPage();
    }
  };
}

/**
 * 3. Alerts & Incidents View + Evidence + Acknowledge / Status + Grafana Link
 */
export function createAlertsController(ctx) {
  let state = {
    page: 1,
    page_size: 50,
    severity: '',
    status: '',
    device_name: '',
    rule_id: '',
    source_ip: '',
    search: '',
  };

  async function openGrafanaIncident(alertId) {
    try {
      const res = await ctx.api.getGrafanaLink({ incident_id: alertId });
      if (res && res.url) window.open(res.url, '_blank', 'noopener,noreferrer');
    } catch (err) {
      ctx.showBanner('error', formatErrorWithRequestId(err));
    }
  }

  async function openAlertDrawer(alertId, onUpdated) {
    ctx.openDrawer(`Incident ${alertId.slice(0, 12)}…`, el('div', { text: 'Loading alert & evidence…' }));
    const body = ctx.getDrawerBody();

    async function loadDrawer() {
      clearEl(body);
      try {
        const [alert, evidence] = await Promise.all([
          ctx.api.getAlertDetail(alertId),
          ctx.api.getAlertEvidence(alertId).catch(() => null),
        ]);

        const summaryCard = el('div', { className: 'v1-card' },
          el('div', { style: 'font-weight:700; margin-bottom:6px;', text: `${alert.rule_id || 'Alert'} · ${alert.severity || '—'}` }),
          el('div', { text: `Status: ${alert.status || '—'}` }),
          el('div', { text: `Device: ${alert.device_name || '—'} · Interface: ${alert.interface_name || '—'}` }),
          el('div', { text: `First / Last Seen: ${formatTimestamp(alert.first_seen)} → ${formatTimestamp(alert.last_seen)}` }),
          el('div', { style: 'margin-top: 10px;' },
            el('button', {
              type: 'button',
              id: 'v1-alert-grafana-btn',
              className: 'nem-btn nem-btn-outline nem-btn-sm',
              text: 'Mở trên Grafana',
              onClick: () => openGrafanaIncident(alert.alert_id || alertId),
            }),
          ),
        );
        body.appendChild(summaryCard);

        if (ctx.caps.alertMutate) {
          const noteInput = el('input', { id: 'v1-alert-note-input', className: 'nem-input', placeholder: 'Operator note (optional)' });
          const statusOpts = [
            { value: 'acknowledged', label: 'acknowledged' },
            { value: 'investigating', label: 'investigating' },
            { value: 'resolved', label: 'resolved' },
          ];
          if (ctx.caps.reopenAlertNew) {
            statusOpts.unshift({ value: 'new', label: 'new (reopen)' });
          }
          const statusSel = makeSelect('v1-alert-status-select', statusOpts, alert.status || 'acknowledged');
          const actionMsg = el('div', { id: 'v1-alert-action-msg', className: 'v1-page-sub' });

          const actionCard = el('div', { className: 'v1-card', style: 'display:flex; flex-direction:column; gap:8px;' },
            el('h4', { style: 'margin:0;', text: 'Incident Actions' }),
            noteInput,
            el('div', { style: 'display:flex; gap:8px; flex-wrap:wrap; align-items:center;' },
              el('button', {
                type: 'button',
                id: 'v1-alert-ack-btn',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: 'Acknowledge',
                onClick: async () => {
                  try {
                    const note = noteInput.value.trim();
                    await ctx.api.acknowledgeAlert(alertId, note ? { note } : {});
                    actionMsg.textContent = 'Alert acknowledged.';
                    await loadDrawer();
                    if (onUpdated) onUpdated();
                  } catch (err) {
                    actionMsg.textContent = formatErrorWithRequestId(err);
                  }
                },
              }),
              statusSel,
              el('button', {
                type: 'button',
                id: 'v1-alert-status-btn',
                className: 'nem-btn nem-btn-primary nem-btn-sm',
                text: 'Update Status',
                onClick: async () => {
                  try {
                    const note = noteInput.value.trim();
                    await ctx.api.updateAlertStatus(alertId, { status: statusSel.value, ...(note ? { note } : {}) });
                    actionMsg.textContent = `Status updated to ${statusSel.value}.`;
                    await loadDrawer();
                    if (onUpdated) onUpdated();
                  } catch (err) {
                    actionMsg.textContent = formatErrorWithRequestId(err);
                  }
                },
              }),
            ),
            actionMsg,
          );
          body.appendChild(actionCard);
        }

        if (evidence) {
          const refs = Array.isArray(evidence.event_refs) ? evidence.event_refs : [];
          const history = Array.isArray(evidence.history) ? evidence.history : [];
          const ospf = evidence.ospf || null;

          body.appendChild(el('h4', { style: 'margin: 4px 0;', text: `Evidence Event Refs (${refs.length})` }));
          body.appendChild(el('pre', { className: 'v1-mono-pre', id: 'v1-alert-evidence-refs', text: JSON.stringify(refs, null, 2) }));

          body.appendChild(el('h4', { style: 'margin: 4px 0;', text: `Lifecycle History (${history.length})` }));
          body.appendChild(el('pre', { className: 'v1-mono-pre', id: 'v1-alert-evidence-history', text: JSON.stringify(history, null, 2) }));

          if (ospf) {
            body.appendChild(el('h4', { style: 'margin: 4px 0;', text: 'OSPF Evidence' }));
            body.appendChild(el('pre', { className: 'v1-mono-pre', id: 'v1-alert-evidence-ospf', text: JSON.stringify(ospf, null, 2) }));
          }
        }
      } catch (err) {
        body.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    await loadDrawer();
  }

  return async function renderAlertsView(root) {
    clearEl(root);
    root.appendChild(
      el('div', { className: 'v1-page-header' },
        el('div', {},
          el('h1', { className: 'v1-page-title', text: 'Alerts & Incidents' }),
          el('p', { className: 'v1-page-sub', text: 'Correlated incidents, OSPF evidence inspection, and status transitions.' }),
        ),
      ),
    );

    const sevSel = makeSelect('v1-al-severity', [{ value: '', label: 'All' }, ...SEVERITY_KEYS.map((s) => ({ value: s, label: s }))], state.severity);
    const statusSel = makeSelect('v1-al-status', [
      { value: '', label: 'All' },
      { value: 'new', label: 'new' },
      { value: 'acknowledged', label: 'acknowledged' },
      { value: 'investigating', label: 'investigating' },
      { value: 'resolved', label: 'resolved' },
    ], state.status);
    const devInput = el('input', { id: 'v1-al-device', className: 'nem-input', placeholder: 'Device name', value: state.device_name });
    const ruleInput = el('input', { id: 'v1-al-rule', className: 'nem-input', placeholder: 'Rule ID', value: state.rule_id });
    const searchInput = el('input', { id: 'v1-al-search', className: 'nem-input', placeholder: 'Search…', value: state.search });

    const resultsArea = el('div', { id: 'v1-alerts-results' });

    async function loadAlerts(page = state.page) {
      state.page = page;
      clearEl(resultsArea);
      resultsArea.appendChild(el('div', { className: 'v1-card', text: 'Loading alerts…' }));
      try {
        const raw = await ctx.api.getAlerts({
          page: state.page,
          page_size: state.page_size,
          severity: state.severity || undefined,
          status: state.status || undefined,
          device_name: state.device_name || undefined,
          rule_id: state.rule_id || undefined,
          search: state.search || undefined,
        });
        const pageData = normalizePageEnvelope(raw, state.page, state.page_size);
        clearEl(resultsArea);
        if (pageData.items.length === 0) {
          resultsArea.appendChild(el('div', { className: 'v1-empty', id: 'v1-alerts-empty', text: 'No alerts found (0 rows).' }));
          return;
        }
        const table = el('table', { className: 'v1-table' },
          el('thead', {}, el('tr', {},
            el('th', { text: 'Alert ID' }),
            el('th', { text: 'Rule' }),
            el('th', { text: 'Severity' }),
            el('th', { text: 'Status' }),
            el('th', { text: 'Device' }),
            el('th', { text: 'Last Seen' }),
            el('th', { text: 'Actions' }),
          )),
          el('tbody', {}, ...pageData.items.map((a) => {
            const aid = a.alert_id || a.aggregate_id || '';
            return el('tr', {},
              el('td', { style: 'font-family:monospace;', text: aid.slice(0, 12) }),
              el('td', { text: a.rule_id || '—' }),
              el('td', { text: a.severity || '—' }),
              el('td', { text: a.status || '—' }),
              el('td', { text: a.device_name || '—' }),
              el('td', { text: formatTimestamp(a.last_seen) }),
              el('td', { style: 'display:flex; gap:6px; flex-wrap:wrap;' },
                el('button', {
                  type: 'button',
                  className: 'nem-btn nem-btn-outline nem-btn-sm v1-alert-inspect-btn',
                  text: 'Inspect',
                  onClick: () => openAlertDrawer(aid, () => loadAlerts(state.page)),
                }),
                el('button', {
                  type: 'button',
                  className: 'nem-btn nem-btn-outline nem-btn-sm',
                  text: 'Grafana',
                  onClick: () => openGrafanaIncident(aid),
                }),
              ),
            );
          })),
        );
        resultsArea.appendChild(el('div', { className: 'v1-card' }, el('div', { className: 'v1-table-wrap' }, table)));
      } catch (err) {
        clearEl(resultsArea);
        resultsArea.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    const toolbar = el('form', {
      className: 'v1-toolbar',
      onSubmit: (e) => {
        e.preventDefault();
        state = {
          ...state,
          page: 1,
          severity: sevSel.value,
          status: statusSel.value,
          device_name: devInput.value.trim(),
          rule_id: ruleInput.value.trim(),
          search: searchInput.value.trim(),
        };
        loadAlerts(1);
      },
    },
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-severity', text: 'Severity' }), sevSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-status', text: 'Status' }), statusSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-device', text: 'Device' }), devInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-rule', text: 'Rule ID' }), ruleInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-search', text: 'Search' }), searchInput),
      el('button', { type: 'submit', className: 'nem-btn nem-btn-primary nem-btn-sm', text: 'Filter Alerts' }),
    );
    root.appendChild(toolbar);
    root.appendChild(resultsArea);
    await loadAlerts(state.page);
  };
}

/**
 * 4. Topology View (truncated banner, unmapped target=null node, 4 OSPF states, node detail)
 */
export function createTopologyController(ctx) {
  return async function renderTopologyView(root) {
    clearEl(root);
    root.appendChild(
      el('div', { className: 'v1-page-header' },
        el('div', {},
          el('h1', { className: 'v1-page-title', text: 'Network Topology & OSPF' }),
          el('p', { className: 'v1-page-sub', text: 'Live link graph across routers, synthetic nodes, and unmapped neighbors.' }),
        ),
      ),
    );

    const contentArea = el('div', { id: 'v1-topology-content' });
    const inspectorCard = el('div', { className: 'v1-card', id: 'v1-topology-inspector', style: 'margin-top: 14px;' },
      el('div', { className: 'v1-page-sub', text: 'Click any topology node to inspect /api/v1/topology/nodes/{device_id}.' }),
    );
    root.appendChild(contentArea);
    root.appendChild(inspectorCard);

    async function inspectNode(node) {
      clearEl(inspectorCard);
      if (node.kind === 'unmapped') {
        inspectorCard.appendChild(el('h3', { style: 'margin:0 0 6px;', text: 'Unmapped / Unknown' }));
        inspectorCard.appendChild(el('div', { text: 'Synthetic placeholder for links where target is null (kind="unmapped").' }));
        return;
      }
      inspectorCard.appendChild(el('div', { text: `Loading node ${node.device_id || node.id}…` }));
      try {
        const detail = await ctx.api.getTopologyNode(node.device_id || node.id);
        clearEl(inspectorCard);
        inspectorCard.appendChild(el('h3', { style: 'margin:0 0 8px;', text: detail.label || detail.device_name || detail.device_id || node.id }));
        inspectorCard.appendChild(el('div', { text: `Device ID: ${detail.device_id || detail.id || node.id}` }));
        inspectorCard.appendChild(el('div', { text: `Management IP: ${detail.management_ip ? detail.management_ip : '—'}` }));
        inspectorCard.appendChild(el('div', { text: `OSPF State: ${detail.ospf_state || detail.status || 'unknown'}` }));
        inspectorCard.appendChild(el('div', { text: `Vendor / Role: ${detail.vendor || '—'} / ${detail.role || detail.kind || '—'}` }));
      } catch (err) {
        clearEl(inspectorCard);
        inspectorCard.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    try {
      const graph = await ctx.api.getTopology();
      const rawNodes = Array.isArray(graph?.nodes) ? graph.nodes : [];
      const rawLinks = Array.isArray(graph?.links) ? graph.links : [];

      if (graph?.truncated === true) {
        contentArea.appendChild(
          el('div', { className: 'v1-banner v1-banner--warn', id: 'v1-topology-truncated-banner' },
            el('span', { text: 'Topology response is truncated (truncated=true). Narrow scope or inspect individual nodes.' }),
          ),
        );
      }

      // Legend for all 4 OSPF states
      contentArea.appendChild(
        el('div', { className: 'v1-chip-row', style: 'margin-bottom: 12px;' },
          ...OSPF_STATES.map((st) => el('span', { className: `v1-chip v1-ospf-${st}`, text: `OSPF: ${st}` })),
        ),
      );

      // Build node list safely adding "Unmapped / Unknown" when any link has target === null / kind === "unmapped"
      const nodes = rawNodes.map((n, idx) => ({
        ...n,
        _nid: n.device_id || n.id || `node-${idx}`,
        _label: n.label || n.device_name || n.device_id || n.id || `node-${idx}`,
      }));
      const nodeMap = new Map(nodes.map((n) => [n._nid, n]));
      const needsUnmapped = rawLinks.some((l) => l.kind === 'unmapped' || l.target === null || l.target === undefined);
      if (needsUnmapped && !nodeMap.has('__unmapped__')) {
        const unmappedNode = { _nid: '__unmapped__', _label: 'Unmapped / Unknown', kind: 'unmapped', ospf_state: 'unknown' };
        nodes.push(unmappedNode);
        nodeMap.set('__unmapped__', unmappedNode);
      }

      if (nodes.length === 0) {
        contentArea.appendChild(el('div', { className: 'v1-empty', id: 'v1-topology-empty', text: 'No topology nodes available.' }));
        return;
      }

      // Deterministic SVG circle layout
      const width = 800;
      const height = 400;
      const cx = width / 2;
      const cy = height / 2;
      const radius = Math.min(width, height) * 0.34;
      nodes.forEach((n, idx) => {
        const angle = (2 * Math.PI * idx) / Math.max(1, nodes.length) - Math.PI / 2;
        n._x = Math.round(cx + radius * Math.cos(angle));
        n._y = Math.round(cy + radius * Math.sin(angle));
      });

      const svgNS = 'http://www.w3.org/2000/svg';
      const svg = document.createElementNS(svgNS, 'svg');
      svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
      svg.setAttribute('class', 'v1-topo-svg');
      svg.setAttribute('id', 'v1-topology-svg');

      for (const link of rawLinks) {
        const src = nodeMap.get(link.source);
        const targetId = (link.kind === 'unmapped' || link.target === null || link.target === undefined) ? '__unmapped__' : link.target;
        const dst = nodeMap.get(targetId);
        if (!src || !dst) continue;
        const state = OSPF_STATES.includes(String(link.ospf_state || link.status || '').toLowerCase())
          ? String(link.ospf_state || link.status).toLowerCase()
          : 'unknown';
        const line = document.createElementNS(svgNS, 'line');
        line.setAttribute('x1', String(src._x));
        line.setAttribute('y1', String(src._y));
        line.setAttribute('x2', String(dst._x));
        line.setAttribute('y2', String(dst._y));
        line.setAttribute('stroke-width', '2.5');
        line.setAttribute('class', `v1-ospf-${state}`);
        if (state === 'transitioning' || link.kind === 'unmapped') {
          line.setAttribute('stroke-dasharray', '6 4');
        }
        svg.appendChild(line);
      }

      for (const node of nodes) {
        const g = document.createElementNS(svgNS, 'g');
        g.setAttribute('style', 'cursor: pointer;');
        g.setAttribute('data-node-id', node._nid);
        g.addEventListener('click', () => inspectNode(node));

        const circle = document.createElementNS(svgNS, 'circle');
        circle.setAttribute('cx', String(node._x));
        circle.setAttribute('cy', String(node._y));
        circle.setAttribute('r', '20');
        circle.setAttribute('fill', node.kind === 'unmapped' ? '#4b5563' : '#121212');
        circle.setAttribute('stroke', '#C6F135');
        circle.setAttribute('stroke-width', '2');

        const label = document.createElementNS(svgNS, 'text');
        label.setAttribute('x', String(node._x));
        label.setAttribute('y', String(node._y + 34));
        label.setAttribute('text-anchor', 'middle');
        label.setAttribute('fill', 'currentColor');
        label.setAttribute('font-size', '12');
        label.textContent = node._label;

        g.appendChild(circle);
        g.appendChild(label);
        svg.appendChild(g);
      }

      contentArea.appendChild(el('div', { className: 'v1-card' }, svg));
    } catch (err) {
      contentArea.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
    }
  };
}

/**
 * 5. Reports & Authenticated CSV Export View
 */
export function createReportsController(ctx) {
  let activeReport = 'summary';
  let state = {
    period: 'daily',
    start: '',
    end: '',
    enabled: '',
    ospf_only: false,
    limit: 500,
    page: 1,
    page_size: 50,
  };

  return async function renderReportsView(root) {
    clearEl(root);
    const allowed = ctx.caps.allowedReports;
    if (!allowed.includes(activeReport)) activeReport = allowed[0] || 'summary';

    root.appendChild(
      el('div', { className: 'v1-page-header' },
        el('div', {},
          el('h1', { className: 'v1-page-title', text: 'Operational Reports & Export' }),
          el('p', { className: 'v1-page-sub', text: 'Inspect report datasets and export CSV via Bearer-authenticated blob download.' }),
        ),
      ),
    );

    const tabs = el('div', { className: 'v1-tabs' },
      ...allowed.map((rep) =>
        el('button', {
          type: 'button',
          id: `v1-report-tab-${rep}`,
          className: `nem-btn nem-btn-outline nem-btn-sm v1-tab-btn ${activeReport === rep ? 'active' : ''}`,
          text: rep.toUpperCase(),
          onClick: () => { activeReport = rep; state.page = 1; renderReportsView(root); },
        }),
      ),
    );
    root.appendChild(tabs);

    const { periodSel, startInput, endInput } = buildRangeFilterFields(state);
    const enabledSel = makeSelect('v1-rep-enabled', [
      { value: '', label: 'All devices' },
      { value: 'true', label: 'Enabled only' },
      { value: 'false', label: 'Disabled only' },
    ], state.enabled);
    const ospfChk = el('input', { id: 'v1-rep-ospf', type: 'checkbox', className: 'nem-checkbox', checked: state.ospf_only });
    const limitInput = el('input', { id: 'v1-rep-limit', type: 'number', min: 1, max: 1000, className: 'nem-input', value: state.limit });

    const statusBanner = el('div', { id: 'v1-report-export-banner', className: 'v1-banner v1-banner--warn v1-hidden' });
    const resultsArea = el('div', { id: 'v1-reports-results' });

    function currentParams(forExport = false) {
      const range = buildTimeRangeParams({
        period: periodSel.value,
        start: startInput.value.trim(),
        end: endInput.value.trim(),
      });
      if (range.error) return { error: range.error };
      const params = { ...range };
      if (enabledSel.value !== '') params.enabled = enabledSel.value;
      if (activeReport === 'incidents' && ospfChk.checked) params.ospf_only = 'true';
      if (forExport) {
        params.report = activeReport;
        params.format = 'csv';
        params.limit = Math.min(1000, Math.max(1, Number(limitInput.value) || 500));
      } else if (activeReport !== 'summary') {
        params.page = state.page;
        params.page_size = state.page_size;
      }
      return params;
    }

    async function loadReport() {
      const params = currentParams(false);
      if (params.error) {
        ctx.showBanner('warn', params.error);
        return;
      }
      clearEl(resultsArea);
      try {
        let data;
        if (activeReport === 'summary') data = await ctx.api.getReportSummary(params);
        else if (activeReport === 'events') data = await ctx.api.getReportEvents(params);
        else if (activeReport === 'incidents') data = await ctx.api.getReportIncidents(params);
        else data = await ctx.api.getReportDevices(params);

        if (activeReport === 'summary') {
          resultsArea.appendChild(el('div', { className: 'v1-card' },
            el('pre', { className: 'v1-mono-pre', id: 'v1-report-summary-json', text: JSON.stringify(data, null, 2) }),
          ));
          return;
        }

        const pageData = normalizePageEnvelope(data, state.page, state.page_size);
        if (pageData.items.length === 0) {
          resultsArea.appendChild(el('div', { className: 'v1-empty', text: 'No report rows for selected filters.' }));
          return;
        }
        const cols = Object.keys(pageData.items[0]).slice(0, 6);
        const table = el('table', { className: 'v1-table' },
          el('thead', {}, el('tr', {}, ...cols.map((c) => el('th', { text: c })))),
          el('tbody', {}, ...pageData.items.map((row) =>
            el('tr', {}, ...cols.map((c) => el('td', { text: row[c] === null || row[c] === undefined ? '—' : String(row[c]) }))),
          )),
        );
        resultsArea.appendChild(el('div', { className: 'v1-card' }, el('div', { className: 'v1-table-wrap' }, table)));
      } catch (err) {
        resultsArea.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    async function handleExportCsv() {
      const params = currentParams(true);
      if (params.error) {
        ctx.showBanner('warn', params.error);
        return;
      }
      statusBanner.classList.add('v1-hidden');
      try {
        const res = await ctx.api.exportReportCsv(params);
        triggerBlobDownload(res.blob, res.filename);
        statusBanner.classList.remove('v1-hidden');
        statusBanner.className = res.truncated ? 'v1-banner v1-banner--warn' : 'v1-banner v1-banner--info';
        statusBanner.textContent = res.truncated
          ? `Downloaded ${res.filename}. Warning: X-Report-Truncated=true (results capped at 1,000 rows).`
          : `Downloaded ${res.filename}.`;
      } catch (err) {
        ctx.showBanner('error', formatErrorWithRequestId(err));
      }
    }

    const toolbar = el('form', {
      className: 'v1-toolbar',
      onSubmit: (e) => {
        e.preventDefault();
        state = {
          ...state,
          period: periodSel.value,
          start: startInput.value.trim(),
          end: endInput.value.trim(),
          enabled: enabledSel.value,
          ospf_only: ospfChk.checked,
          limit: Number(limitInput.value) || 500,
        };
        loadReport();
      },
    },
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-period', text: 'Period' }), periodSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-start', text: 'Start (UTC)' }), startInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-end', text: 'End (UTC)' }), endInput),
      activeReport === 'devices'
        ? el('div', { className: 'v1-field' }, el('label', { for: 'v1-rep-enabled', text: 'Enabled Filter' }), enabledSel)
        : null,
      activeReport === 'incidents'
        ? el('div', { className: 'v1-field' }, el('label', { for: 'v1-rep-ospf', text: 'OSPF Only' }), ospfChk)
        : null,
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-rep-limit', text: 'CSV Limit (<=1000)' }), limitInput),
      el('button', { type: 'submit', className: 'nem-btn nem-btn-primary nem-btn-sm', text: 'Load JSON' }),
      el('button', { type: 'button', id: 'v1-export-csv-btn', className: 'nem-btn nem-btn-outline nem-btn-sm', text: 'Export CSV', onClick: handleExportCsv }),
    );

    root.appendChild(toolbar);
    root.appendChild(statusBanner);
    root.appendChild(resultsArea);
    await loadReport();
  };
}
