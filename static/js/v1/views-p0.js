/**
 * P0 Operational Views for /api/v1:
 * - Dashboard Summary + Grafana Deep-link + Storage Health
 * - Events Catalog (frozen UTC range pagination) + Event Detail + Related + Legacy Cursor
 * - Alerts & Incidents + Evidence + Acknowledge/Status mutations + Grafana link
 * - Topology Graph (UUID & synthetic node inspection, truncated warning, unmapped target=null, 4 OSPF states)
 * - Reports & Authenticated CSV Export (Content-Disposition filename + X-Report-Truncated warning)
 */

import {
  ALERT_STATUS_KEYS,
  CATEGORY_KEYS,
  DEVICE_STATUS_KEYS,
  EVENT_TYPE_KEYS,
  EVENT_VENDOR_KEYS,
  OSPF_STATES,
  SEVERITY_KEYS,
  buildTimeRangeParams,
  clearEl,
  el,
  formatErrorWithRequestId,
  formatLinkAvailability,
  formatMeanResolution,
  formatNumber,
  formatTimestamp,
  normalizeCounts,
  normalizePageEnvelope,
  translateConsole,
} from './formatters.js';

function translateAlertStatus(status) {
  switch (String(status || '').toLowerCase()) {
    case 'new':
      return translateConsole('status.new', null, 'New');
    case 'acknowledged':
      return translateConsole('status.acknowledged', null, 'Acknowledged');
    case 'in_progress':
      return translateConsole('status.in_progress', null, 'In progress');
    case 'resolved':
      return translateConsole('status.resolved', null, 'Resolved');
    case 'false_positive':
      return translateConsole('status.false_positive', null, 'False positive');
    default:
      return status || '—';
  }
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
      { value: 'daily', label: translateConsole('console.filter.period_daily', null, 'Daily') },
      { value: 'weekly', label: translateConsole('console.filter.period_weekly', null, 'Weekly') },
      { value: 'monthly', label: translateConsole('console.filter.period_monthly', null, 'Monthly') },
      { value: 'custom', label: translateConsole('console.filter.period_custom_90d', null, 'Custom UTC (<=90d)') },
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
        ctx.showBanner('warn', translateConsole('console.dashboard.grafana_no_url', null, 'Grafana link response did not contain a URL.'));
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
          el('button', {
            type: 'button',
            className: 'nem-btn nem-btn-outline nem-btn-sm',
            text: translateConsole('console.common.retry', null, 'Retry'),
            onClick: () => loadAndRender(container),
          }),
        ),
      );
    }

    if (health) {
      const healthStatus = String(health.status || 'unknown').toLowerCase();
      if (healthStatus === 'degraded') {
        container.appendChild(
          el('div', { className: 'v1-banner v1-banner--warn', id: 'v1-health-degraded-banner' },
            el('span', {
              text: translateConsole(
                'console.dashboard.degraded_banner',
                { loki: health.loki || 'unknown', postgres: health.postgres || 'unknown' },
                `Storage Health DEGRADED — Loki: ${health.loki || 'unknown'}, PostgreSQL: ${health.postgres || 'unknown'}`,
              ),
            }),
          ),
        );
      }
    }

    if (!summary) {
      container.appendChild(
        el('div', {
          className: 'v1-empty',
          id: 'v1-dashboard-nodata',
          text: translateConsole('console.dashboard.no_data', null, 'No dashboard summary available yet.'),
        }),
      );
      return;
    }

    // Coverage Start notice
    container.appendChild(
      el('div', { className: 'v1-banner v1-banner--info', id: 'v1-coverage-start' },
        el('span', {
          text: translateConsole(
            'console.dashboard.coverage_banner',
            {
              coverage: formatTimestamp(summary.coverage_start),
              start: formatTimestamp(summary.start),
              end: formatTimestamp(summary.end),
            },
            `PostgreSQL coverage_start: ${formatTimestamp(summary.coverage_start)} · Window: ${formatTimestamp(summary.start)} → ${formatTimestamp(summary.end)}`,
          ),
        }),
      ),
    );

    const totalEvents = Number(summary.total_events ?? 0);
    const activeIncidents = Number(summary.active_incidents ?? 0);
    const resolvedIncidents = Number(summary.resolved_incidents ?? 0);

    // Primary KPI strip
    const kpiGrid = el('div', { className: 'v1-kpi-grid' },
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: translateConsole('console.dashboard.kpi_total_events', null, 'Total Events') }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-total-events', text: formatNumber(totalEvents) }),
      ),
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: translateConsole('console.dashboard.kpi_incidents', null, 'Active / Resolved Incidents') }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-total-alerts', text: `${formatNumber(activeIncidents)} / ${formatNumber(resolvedIncidents)}` }),
      ),
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: translateConsole('console.dashboard.kpi_devices', null, 'Registered Devices') }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-registered-devices', text: formatNumber(summary.registered_devices ?? 0) }),
      ),
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: translateConsole('console.dashboard.kpi_mean_resolution', null, 'Mean Resolution Time') }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-mean-resolution', text: formatMeanResolution(summary.mean_resolution_seconds) }),
      ),
      el('div', { className: 'v1-card' },
        el('div', { className: 'v1-kpi-label', text: translateConsole('console.dashboard.kpi_link_availability', null, 'Link Availability') }),
        el('div', { className: 'v1-kpi-value', id: 'kpi-link-availability', text: formatLinkAvailability(summary.link_availability) }),
      ),
    );
    container.appendChild(kpiGrid);

    // Distinct Empty State when 0 events
    if (totalEvents === 0) {
      container.appendChild(
        el('div', { className: 'v1-empty', id: 'v1-dashboard-empty', style: 'margin-bottom: 16px;' },
          el('strong', { text: translateConsole('console.dashboard.empty_title', null, '0 events recorded in the selected window.') }),
          el('div', {
            style: 'margin-top: 6px; font-size: 13px;',
            text: translateConsole('console.dashboard.empty_sub', null, 'Query succeeded with empty dataset (not a backend error).'),
          }),
        ),
      );
    }

    // Separate Device Status + Severity + Category breakdowns
    const deviceStatus = normalizeCounts(summary.device_status, DEVICE_STATUS_KEYS);
    const bySeverity = normalizeCounts(summary.by_severity, SEVERITY_KEYS);
    const byCategory = normalizeCounts(summary.by_category, CATEGORY_KEYS);

    const splitGrid = el('div', { className: 'v1-split-grid' },
      el('div', { className: 'v1-card', id: 'v1-device-status-card' },
        el('h3', { style: 'margin: 0 0 10px; font-size: 14px;', text: translateConsole('console.dashboard.device_status_title', null, 'Device Status Breakdown') }),
        el('div', { className: 'v1-chip-row' },
          ...DEVICE_STATUS_KEYS.map((k) => el('span', { className: 'v1-chip', text: `${k}: ${formatNumber(deviceStatus[k])}` })),
        ),
      ),
      el('div', { className: 'v1-card', id: 'v1-by-severity-card' },
        el('h3', { style: 'margin: 0 0 10px; font-size: 14px;', text: translateConsole('console.dashboard.by_severity_title', null, 'Events by Severity') }),
        el('div', { className: 'v1-chip-row' },
          ...Object.entries(bySeverity).map(([k, v]) => el('span', { className: 'v1-chip', text: `${k}: ${formatNumber(v)}` })),
        ),
      ),
      el('div', { className: 'v1-card', id: 'v1-by-category-card' },
        el('h3', { style: 'margin: 0 0 10px; font-size: 14px;', text: translateConsole('console.dashboard.by_category_title', null, 'Events by Category') }),
        el('div', { className: 'v1-chip-row' },
          ...Object.entries(byCategory).map(([k, v]) => el('span', { className: 'v1-chip', text: `${k}: ${formatNumber(v)}` })),
        ),
      ),
    );
    container.appendChild(splitGrid);

    // Optional significant_events (omitted by backend for viewer role)
    if (ctx.caps.showSignificantEvents && Array.isArray(summary.significant_events)) {
      const sigCard = el('div', { className: 'v1-card', id: 'v1-significant-events-card' },
        el('h3', { style: 'margin: 0 0 10px; font-size: 14px;', text: translateConsole('console.dashboard.significant_title', null, 'Significant Events') }),
      );
      if (summary.significant_events.length === 0) {
        sigCard.appendChild(el('div', {
          className: 'v1-page-sub',
          text: translateConsole('console.dashboard.significant_empty', null, 'No significant events in this window.'),
        }));
      } else {
        const table = el('table', { className: 'v1-table' },
          el('thead', {}, el('tr', {},
            el('th', { text: translateConsole('console.table.timestamp', null, 'Timestamp') }),
            el('th', { text: translateConsole('console.table.device', null, 'Device') }),
            el('th', { text: translateConsole('console.table.severity', null, 'Severity') }),
            el('th', { text: translateConsole('console.table.message', null, 'Message') }),
          )),
          el('tbody', {}, ...summary.significant_events.map((ev) =>
            el('tr', {},
              el('td', { text: formatTimestamp(ev.event_timestamp) }),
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
        el('h1', { className: 'v1-page-title', text: translateConsole('console.dashboard.title', null, 'Network Monitoring Dashboard') }),
        el('p', { className: 'v1-page-sub', text: translateConsole('console.dashboard.subtitle', null, 'Operational telemetry summary, device health, and Grafana drill-down.') }),
      ),
      el('div', { style: 'display: flex; gap: 8px; flex-wrap: wrap;' },
        el('button', {
          type: 'button',
          id: 'v1-open-grafana-btn',
          className: 'nem-btn nem-btn-outline nem-btn-sm',
          text: translateConsole('console.dashboard.open_grafana', null, 'Open in Grafana'),
          onClick: openGrafana,
        }),
      ),
    );
    root.appendChild(header);

    const { periodSel, startInput, endInput } = buildRangeFilterFields(state);
    const sevSel = makeSelect('v1-dash-severity', [
      { value: '', label: translateConsole('console.filter.all_severities', null, 'All severities') },
      ...SEVERITY_KEYS.map((s) => ({ value: s, label: s })),
    ], state.severity);
    const catSel = makeSelect('v1-dash-category', [
      { value: '', label: translateConsole('console.filter.all_categories', null, 'All categories') },
      ...CATEGORY_KEYS.map((c) => ({ value: c, label: c })),
    ], state.category);
    const devInput = el('input', {
      id: 'v1-dash-device',
      type: 'text',
      className: 'nem-input',
      placeholder: translateConsole('console.filter.device_name_placeholder', null, 'Device name'),
      value: state.device_name,
    });
    const searchInput = el('input', {
      id: 'v1-dash-search',
      type: 'text',
      className: 'nem-input',
      placeholder: translateConsole('console.common.search_placeholder', null, 'Search…'),
      value: state.search,
    });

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
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-period', text: translateConsole('console.filter.period', null, 'Period') }), periodSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-start', text: translateConsole('console.filter.start_utc', null, 'Start (UTC)') }), startInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-end', text: translateConsole('console.filter.end_utc', null, 'End (UTC)') }), endInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-dash-severity', text: translateConsole('console.filter.severity', null, 'Severity') }), sevSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-dash-category', text: translateConsole('console.filter.category', null, 'Category') }), catSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-dash-device', text: translateConsole('console.filter.device', null, 'Device') }), devInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-dash-search', text: translateConsole('console.filter.search', null, 'Search') }), searchInput),
      el('button', { type: 'submit', id: 'v1-dash-apply-btn', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.filter.apply', null, 'Apply') }),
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
    ctx.openDrawer(
      translateConsole('console.events.drawer_title', { id: eventId.slice(0, 12) }, `Event ${eventId.slice(0, 12)}…`),
      el('div', { text: translateConsole('console.events.drawer_loading', null, 'Loading event detail…') }),
    );
    const body = ctx.getDrawerBody();
    const rangeParams = frozenCatalogQuery
      ? { period: frozenCatalogQuery.period, start: frozenCatalogQuery.start, end: frozenCatalogQuery.end }
      : { period: 'daily' };

    async function renderDetail(includeRaw = false) {
      clearEl(body);
      try {
        const [detail, related] = await Promise.all([
          ctx.api.getEventDetail(eventId, { ...rangeParams, include_raw: includeRaw ? 'true' : 'false' }),
          ctx.api.getRelatedEvents(eventId, { ...rangeParams, limit: 20 }).catch(() => ({ incident_ids: [], related_event_ids: [] })),
        ]);
        const ev = detail.event && typeof detail.event === 'object' ? detail.event : {};

        if (detail.payload_status === 'unavailable') {
          body.appendChild(
            el('div', { className: 'v1-banner v1-banner--warn', id: 'v1-payload-unavailable-notice' },
              el('span', {
                text: translateConsole(
                  'console.events.payload_unavailable',
                  null,
                  'Loki raw payload is currently unavailable (payload_status="unavailable"). PostgreSQL metadata remains accessible.',
                ),
              }),
            ),
          );
        }

        const unmappedLabel = translateConsole('console.events.meta_unmapped', null, 'unmapped');
        const metaCard = el('div', { className: 'v1-card' },
          el('div', {
            style: 'font-size: 12px; color: var(--color-text-muted); margin-bottom: 6px;',
            text: translateConsole('console.events.meta_event_id', { id: detail.event_id || eventId }, `Event ID: ${detail.event_id || eventId}`),
          }),
          el('div', { text: translateConsole('console.events.meta_timestamp', { ts: formatTimestamp(ev.event_timestamp) }, `Timestamp: ${formatTimestamp(ev.event_timestamp)}`) }),
          el('div', {
            text: translateConsole(
              'console.events.meta_device',
              { name: ev.device_name || '—', id: ev.device_id || unmappedLabel },
              `Device: ${ev.device_name || '—'} (${ev.device_id || unmappedLabel})`,
            ),
          }),
          el('div', {
            text: translateConsole(
              'console.events.meta_sev_cat',
              { sev: ev.severity || '—', cat: ev.category || '—' },
              `Severity / Category: ${ev.severity || '—'} / ${ev.category || '—'}`,
            ),
          }),
          el('div', {
            text: translateConsole(
              'console.events.meta_type_vendor',
              { type: ev.event_type || '—', vendor: ev.vendor || '—' },
              `Event Type / Vendor: ${ev.event_type || '—'} / ${ev.vendor || '—'}`,
            ),
          }),
          el('div', {
            text: translateConsole(
              'console.events.meta_parse_corr',
              { parse: detail.parsing_status || '—', corr: detail.correlation_status || '—' },
              `Parsing / Correlation: ${detail.parsing_status || '—'} / ${detail.correlation_status || '—'}`,
            ),
          }),
          el('div', {
            text: translateConsole(
              'console.events.meta_payload_status',
              { status: detail.payload_status || 'available' },
              `Payload Status: ${detail.payload_status || 'available'}`,
            ),
          }),
        );
        body.appendChild(metaCard);

        // XSS-safe plain text message
        body.appendChild(el('h4', { style: 'margin: 4px 0;', text: translateConsole('console.events.normalized_msg', null, 'Normalized Message') }));
        body.appendChild(el('pre', { className: 'v1-mono-pre', id: 'v1-event-message-pre', text: ev.message || '—' }));

        if (ctx.caps.includeRaw) {
          const rawHeader = el('div', { style: 'display:flex; justify-content:space-between; align-items:center; gap:8px;' },
            el('h4', { style: 'margin: 4px 0;', text: translateConsole('console.events.raw_msg', null, 'Raw Message (Redacted)') }),
            el('button', {
              type: 'button',
              id: 'v1-event-include-raw-btn',
              className: 'nem-btn nem-btn-outline nem-btn-sm',
              text: includeRaw
                ? translateConsole('console.events.reload_raw', null, 'Reload Raw')
                : translateConsole('console.events.load_raw', null, 'Load Raw (?include_raw=true)'),
              onClick: () => renderDetail(true),
            }),
          );
          body.appendChild(rawHeader);
          body.appendChild(el('pre', {
            className: 'v1-mono-pre',
            id: 'v1-event-raw-pre',
            text: detail.raw_message || (
              includeRaw
                ? translateConsole('console.events.raw_not_returned', null, '(not returned)')
                : translateConsole('console.events.raw_click_hint', null, '(click button to request redacted raw message)')
            ),
          }));
        }

        const relIncidentIds = Array.isArray(related?.incident_ids) ? related.incident_ids : [];
        const relEventIds = Array.isArray(related?.related_event_ids) ? related.related_event_ids : [];
        body.appendChild(el('h4', {
          style: 'margin: 8px 0 4px;',
          text: translateConsole(
            'console.events.related_heading',
            { incCount: formatNumber(relIncidentIds.length), evCount: formatNumber(relEventIds.length) },
            `Related Incidents (${relIncidentIds.length}) & Events (${relEventIds.length})`,
          ),
        }));
        if (relIncidentIds.length === 0 && relEventIds.length === 0) {
          body.appendChild(el('div', {
            className: 'v1-page-sub',
            text: translateConsole('console.events.related_empty', null, 'No related incidents or events found.'),
          }));
        } else {
          body.appendChild(el('pre', {
            className: 'v1-mono-pre',
            id: 'v1-event-relations-pre',
            text: JSON.stringify({ incident_ids: relIncidentIds, related_event_ids: relEventIds }, null, 2),
          }));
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
          el('h1', { className: 'v1-page-title', text: translateConsole('console.events.title', null, 'Network Events') }),
          el('p', { className: 'v1-page-sub', text: translateConsole('console.events.subtitle', null, 'Numbered catalog query (/events/catalog) and independent legacy cursor history (/events).') }),
        ),
      ),
    );

    const tabs = el('div', { className: 'v1-tabs' },
      el('button', {
        type: 'button',
        id: 'v1-events-tab-catalog',
        className: `nem-btn nem-btn-outline nem-btn-sm v1-tab-btn ${mode === 'catalog' ? 'active' : ''}`,
        text: translateConsole('console.events.tab_catalog', null, 'Catalog (Paged)'),
        onClick: () => { mode = 'catalog'; renderEventsView(root); },
      }),
      el('button', {
        type: 'button',
        id: 'v1-events-tab-cursor',
        className: `nem-btn nem-btn-outline nem-btn-sm v1-tab-btn ${mode === 'cursor' ? 'active' : ''}`,
        text: translateConsole('console.events.tab_cursor', null, 'Legacy Cursor History'),
        onClick: () => { mode = 'cursor'; renderEventsView(root); },
      }),
    );
    root.appendChild(tabs);

    const resultsArea = el('div', { id: 'v1-events-results' });

    if (mode === 'catalog') {
      const { periodSel, startInput, endInput } = buildRangeFilterFields(catalogState);
      const devIdInput = el('input', {
        id: 'v1-ev-device-id',
        className: 'nem-input',
        placeholder: translateConsole('console.filter.device_uuid_placeholder', null, 'Device UUID'),
        value: catalogState.device_id,
      });
      const devNameInput = el('input', {
        id: 'v1-ev-device-name',
        className: 'nem-input',
        placeholder: translateConsole('console.filter.device_name_placeholder', null, 'Device name'),
        value: catalogState.device_name,
      });
      const allLabel = translateConsole('console.common.all', null, 'All');
      const sevSel = makeSelect('v1-ev-severity', [{ value: '', label: allLabel }, ...SEVERITY_KEYS.map((s) => ({ value: s, label: s }))], catalogState.severity);
      const catSel = makeSelect('v1-ev-category', [{ value: '', label: allLabel }, ...CATEGORY_KEYS.map((c) => ({ value: c, label: c }))], catalogState.category);
      const typeInput = makeSelect('v1-ev-type', [{ value: '', label: translateConsole('console.filter.all_event_types', null, 'All event types') }, ...EVENT_TYPE_KEYS.map((t) => ({ value: t, label: t }))], catalogState.event_type);
      const vendorInput = makeSelect('v1-ev-vendor', [{ value: '', label: translateConsole('console.filter.all_vendors', null, 'All vendors') }, ...EVENT_VENDOR_KEYS.map((v) => ({ value: v, label: v }))], catalogState.vendor);
      const searchInput = el('input', {
        id: 'v1-ev-search',
        className: 'nem-input',
        placeholder: translateConsole('console.events.search_placeholder', null, 'Search message…'),
        value: catalogState.search,
      });
      const sortSel = makeSelect('v1-ev-sort', [
        { value: 'desc', label: translateConsole('console.filter.sort_desc', null, 'Newest first (desc)') },
        { value: 'asc', label: translateConsole('console.filter.sort_asc', null, 'Oldest first (asc)') },
      ], catalogState.sort);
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
        resultsArea.appendChild(el('div', { className: 'v1-card', text: translateConsole('console.events.loading', null, 'Loading events catalog…') }));
        try {
          const raw = await ctx.api.getEventsCatalog({
            ...frozenCatalogQuery,
            page: catalogState.page,
          });
          const pageData = normalizePageEnvelope(raw, catalogState.page, frozenCatalogQuery.page_size);
          clearEl(resultsArea);
          if (pageData.items.length === 0) {
            resultsArea.appendChild(el('div', {
              className: 'v1-empty',
              id: 'v1-events-empty',
              text: translateConsole('console.events.empty', null, 'No events matched the selected filters (0 rows).'),
            }));
            return;
          }
          const table = el('table', { className: 'v1-table' },
            el('thead', {}, el('tr', {},
              el('th', { text: translateConsole('console.table.time', null, 'Time') }),
              el('th', { text: translateConsole('console.table.device', null, 'Device') }),
              el('th', { text: translateConsole('console.table.severity', null, 'Severity') }),
              el('th', { text: translateConsole('console.table.category', null, 'Category') }),
              el('th', { text: translateConsole('console.table.message', null, 'Message') }),
              el('th', { text: translateConsole('console.table.action', null, 'Action') }),
            )),
            el('tbody', {}, ...pageData.items.map((ev) =>
              el('tr', {},
                el('td', { text: formatTimestamp(ev.event_timestamp) }),
                el('td', { text: ev.device_name || '—' }),
                el('td', { text: ev.severity || '—' }),
                el('td', { text: ev.category || '—' }),
                el('td', { text: ev.message || '—' }),
                el('td', {},
                  el('button', {
                    type: 'button',
                    className: 'nem-btn nem-btn-outline nem-btn-sm v1-event-detail-btn',
                    text: translateConsole('console.common.inspect', null, 'Inspect'),
                    onClick: () => openEventDrawer(ev.event_id),
                  }),
                ),
              ),
            )),
          );
          const totalPages = Math.max(1, Math.ceil(pageData.total / pageData.page_size));
          const pager = el('div', { className: 'v1-pagination' },
            el('span', {
              className: 'v1-page-sub',
              text: translateConsole(
                'console.events.pagination',
                { page: formatNumber(pageData.page), totalPages: formatNumber(totalPages), total: formatNumber(pageData.total) },
                `Page ${pageData.page} of ${totalPages} · Total: ${pageData.total}`,
              ),
            }),
            el('div', { style: 'display:flex; gap:8px;' },
              el('button', {
                type: 'button',
                id: 'v1-events-prev',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: translateConsole('console.events.prev', null, 'Previous'),
                disabled: pageData.page <= 1,
                onClick: () => loadCatalogPage(pageData.page - 1),
              }),
              el('button', {
                type: 'button',
                id: 'v1-events-next',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: translateConsole('console.events.next', null, 'Next'),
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
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-period', text: translateConsole('console.filter.period', null, 'Period') }), periodSel),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-start', text: translateConsole('console.filter.start_utc', null, 'Start (UTC)') }), startInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-end', text: translateConsole('console.filter.end_utc', null, 'End (UTC)') }), endInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-device-name', text: translateConsole('console.filter.device_name', null, 'Device Name') }), devNameInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-device-id', text: translateConsole('console.filter.device_id', null, 'Device ID') }), devIdInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-severity', text: translateConsole('console.filter.severity', null, 'Severity') }), sevSel),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-category', text: translateConsole('console.filter.category', null, 'Category') }), catSel),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-type', text: translateConsole('console.filter.event_type', null, 'Event Type') }), typeInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-vendor', text: translateConsole('console.filter.vendor', null, 'Vendor') }), vendorInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-search', text: translateConsole('console.filter.search', null, 'Search') }), searchInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-sort', text: translateConsole('console.filter.sort', null, 'Sort') }), sortSel),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-ev-page-size', text: translateConsole('console.filter.page_size', null, 'Page Size') }), sizeInput),
        el('button', { type: 'submit', id: 'v1-ev-apply-btn', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.events.query_btn', null, 'Query Catalog') }),
      );

      root.appendChild(form);
      root.appendChild(resultsArea);
      await loadCatalogPage(catalogState.page);
    } else {
      // Legacy Cursor Mode
      const devInput = el('input', {
        id: 'v1-cur-device',
        className: 'nem-input',
        placeholder: translateConsole('console.filter.device_name_placeholder', null, 'Device name'),
        value: cursorState.device_name,
      });
      const sevSel = makeSelect(
        'v1-cur-severity',
        [{ value: '', label: translateConsole('console.common.all', null, 'All') }, ...SEVERITY_KEYS.map((s) => ({ value: s, label: s }))],
        cursorState.severity,
      );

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
            resultsArea.appendChild(el('div', { className: 'v1-empty', text: translateConsole('console.events.cursor_empty', null, 'No legacy cursor events found.') }));
            return;
          }
          const table = el('table', { className: 'v1-table' },
            el('thead', {}, el('tr', {},
              el('th', { text: translateConsole('console.table.timestamp', null, 'Timestamp') }),
              el('th', { text: translateConsole('console.table.device', null, 'Device') }),
              el('th', { text: translateConsole('console.table.severity', null, 'Severity') }),
              el('th', { text: translateConsole('console.table.message', null, 'Message') }),
              el('th', { text: translateConsole('console.events.cursor_raw_access', null, 'Raw Access') }),
            )),
            el('tbody', {}, ...items.map((ev) =>
              el('tr', {},
                el('td', { text: formatTimestamp(ev.timestamp) }),
                el('td', { text: ev.device_name || '—' }),
                el('td', { text: ev.severity || '—' }),
                el('td', { text: ev.message || '—' }),
                el('td', {
                  text: ev.raw_message === '[restricted]'
                    ? translateConsole('console.events.cursor_restricted', null, '[restricted] (policy restricted)')
                    : (ev.raw_message || '—'),
                }),
              ),
            )),
          );
          const cursorStateText = cursorState.cursor
            ? translateConsole('console.events.cursor_yes', null, 'yes')
            : translateConsole('console.events.cursor_initial', null, 'initial page');
          const pager = el('div', { className: 'v1-pagination' },
            el('span', {
              className: 'v1-page-sub',
              text: translateConsole('console.events.cursor_summary', { state: cursorStateText }, `OSPF included · Cursor active: ${cursorStateText}`),
            }),
            el('div', { style: 'display:flex; gap:8px;' },
              el('button', {
                type: 'button',
                id: 'v1-cursor-next-btn',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: translateConsole('console.events.cursor_next', null, 'Next Cursor Page'),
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
            return loadCursorPage(
              translateConsole(
                'console.events.cursor_reset',
                { error: formatErrorWithRequestId(err) },
                `Cursor expired or invalid (${formatErrorWithRequestId(err)}); reset to first page.`,
              ),
            );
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
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-cur-device', text: translateConsole('console.filter.device_name', null, 'Device Name') }), devInput),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-cur-severity', text: translateConsole('console.filter.severity', null, 'Severity') }), sevSel),
        el('button', { type: 'submit', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.events.cursor_query_btn', null, 'Query Legacy Cursor') }),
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
    ctx.openDrawer(
      translateConsole('console.alerts.drawer_title', { id: alertId.slice(0, 12) }, `Incident ${alertId.slice(0, 12)}…`),
      el('div', { text: translateConsole('console.alerts.drawer_loading', null, 'Loading alert & evidence…') }),
    );
    const body = ctx.getDrawerBody();

    async function loadDrawer(statusMessage = '') {
      clearEl(body);
      try {
        const [alert, evidence] = await Promise.all([
          ctx.api.getAlertDetail(alertId),
          ctx.api.getAlertEvidence(alertId).catch(() => null),
        ]);

        const canNotifyTelegram = typeof ctx.can === 'function'
          ? ctx.can('telegram.write')
          : Boolean(ctx.caps && ctx.caps.telegramWrite);
        const telegramMsg = el('div', { id: 'v1-alert-telegram-msg', className: 'v1-page-sub', role: 'status' });

        const summaryCard = el('div', { className: 'v1-card' },
          el('div', { style: 'font-weight:700; margin-bottom:6px;', text: `${alert.rule_id || 'Alert'} · ${alert.severity || '—'}` }),
          el('div', { text: translateConsole('console.alerts.meta_status', { status: translateAlertStatus(alert.status) }, `Status: ${translateAlertStatus(alert.status)}`) }),
          el('div', {
            text: translateConsole(
              'console.alerts.meta_device_if',
              { device: alert.device_name || '—', iface: alert.interface_name || '—' },
              `Device: ${alert.device_name || '—'} · Interface: ${alert.interface_name || '—'}`,
            ),
          }),
          el('div', {
            text: translateConsole(
              'console.alerts.meta_seen',
              { first: formatTimestamp(alert.first_seen), last: formatTimestamp(alert.last_seen) },
              `First / Last Seen: ${formatTimestamp(alert.first_seen)} → ${formatTimestamp(alert.last_seen)}`,
            ),
          }),
          el('div', { style: 'margin-top: 10px; display: flex; gap: 8px; flex-wrap: wrap; align-items: center;' },
            el('button', {
              type: 'button',
              id: 'v1-alert-grafana-btn',
              className: 'nem-btn nem-btn-outline nem-btn-sm',
              text: translateConsole('console.dashboard.open_grafana', null, 'Open in Grafana'),
              onClick: () => openGrafanaIncident(alert.aggregate_id || alertId),
            }),
            canNotifyTelegram
              ? el('button', {
                type: 'button',
                id: 'v1-alert-notify-telegram-btn',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: translateConsole('drawer.notify_telegram', null, 'Send to Telegram'),
                onClick: async () => {
                  try {
                    const res = await ctx.api.notifyAlertTelegram(alertId);
                    const ok = !res || res.sent !== false;
                    const msg = ok
                      ? translateConsole('toast.telegram_notify_sent', { event_id: alertId }, `Sent alert ${alertId} to Telegram`)
                      : translateConsole('toast.telegram_notify_failed', { event_id: alertId }, `Failed sending ${alertId} to Telegram`);
                    telegramMsg.textContent = msg;
                    ctx.showBanner(ok ? 'info' : 'error', msg);
                  } catch (err) {
                    const errMsg = formatErrorWithRequestId(err);
                    telegramMsg.textContent = errMsg;
                    ctx.showBanner('error', errMsg);
                  }
                },
              })
              : null,
          ),
          telegramMsg,
        );
        body.appendChild(summaryCard);

        if (ctx.caps.alertMutate) {
          const noteInput = el('input', {
            id: 'v1-alert-note-input',
            className: 'nem-input',
            placeholder: translateConsole('console.alerts.note_placeholder', null, 'Operator note (optional)'),
          });
          const statusOpts = [
            { value: 'acknowledged', label: translateAlertStatus('acknowledged') },
            { value: 'resolved', label: translateAlertStatus('resolved') },
          ];
          if (ctx.caps.reopenAlertNew) {
            statusOpts.unshift({ value: 'new', label: translateConsole('console.alerts.status_new_reopen', null, 'new (reopen)') });
          }
          const statusSel = makeSelect('v1-alert-status-select', statusOpts, alert.status || 'acknowledged');
          const actionMsg = el('div', { id: 'v1-alert-action-msg', className: 'v1-page-sub', text: statusMessage });

          const actionCard = el('div', { className: 'v1-card', style: 'display:flex; flex-direction:column; gap:8px;' },
            el('h4', { style: 'margin:0;', text: translateConsole('console.alerts.actions_heading', null, 'Incident Actions') }),
            noteInput,
            el('div', { style: 'display:flex; gap:8px; flex-wrap:wrap; align-items:center;' },
              el('button', {
                type: 'button',
                id: 'v1-alert-ack-btn',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: translateConsole('console.alerts.ack_btn', null, 'Acknowledge'),
                onClick: async () => {
                  try {
                    const note = noteInput.value.trim();
                    await ctx.api.acknowledgeAlert(alertId, note ? { note } : {});
                    await loadDrawer(translateConsole('console.alerts.acked_msg', null, 'Alert acknowledged.'));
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
                text: translateConsole('console.alerts.update_status_btn', null, 'Update Status'),
                onClick: async () => {
                  try {
                    const note = noteInput.value.trim();
                    await ctx.api.updateAlertStatus(alertId, { status: statusSel.value, ...(note ? { note } : {}) });
                    await loadDrawer(
                      translateConsole(
                        'console.alerts.status_updated_msg',
                        { status: translateAlertStatus(statusSel.value) },
                        `Status updated to ${translateAlertStatus(statusSel.value)}.`,
                      ),
                    );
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

          body.appendChild(el('h4', {
            style: 'margin: 4px 0;',
            text: translateConsole('console.alerts.evidence_refs', { count: formatNumber(refs.length) }, `Evidence Event Refs (${refs.length})`),
          }));
          body.appendChild(el('pre', { className: 'v1-mono-pre', id: 'v1-alert-evidence-refs', text: JSON.stringify(refs, null, 2) }));

          body.appendChild(el('h4', {
            style: 'margin: 4px 0;',
            text: translateConsole('console.alerts.evidence_history', { count: formatNumber(history.length) }, `Lifecycle History (${history.length})`),
          }));
          body.appendChild(el('pre', { className: 'v1-mono-pre', id: 'v1-alert-evidence-history', text: JSON.stringify(history, null, 2) }));

          if (ospf) {
            body.appendChild(el('h4', { style: 'margin: 4px 0;', text: translateConsole('console.alerts.evidence_ospf', null, 'OSPF Evidence') }));
            body.appendChild(el('pre', { className: 'v1-mono-pre', id: 'v1-alert-evidence-ospf', text: JSON.stringify(ospf, null, 2) }));
          }
        }
      } catch (err) {
        body.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    await loadDrawer();
  }

  async function renderAlertsView(root) {
    clearEl(root);
    root.appendChild(
      el('div', { className: 'v1-page-header' },
        el('div', {},
          el('h1', { className: 'v1-page-title', text: translateConsole('console.alerts.title', null, 'Alerts & Incidents') }),
          el('p', { className: 'v1-page-sub', text: translateConsole('console.alerts.subtitle', null, 'Correlated incidents, OSPF evidence inspection, and status transitions.') }),
        ),
      ),
    );

    const allLabel = translateConsole('console.common.all', null, 'All');
    const sevSel = makeSelect('v1-al-severity', [{ value: '', label: allLabel }, ...SEVERITY_KEYS.map((s) => ({ value: s, label: s }))], state.severity);
    const statusSel = makeSelect('v1-al-status', [
      { value: '', label: allLabel },
      ...ALERT_STATUS_KEYS.map((st) => ({ value: st, label: translateAlertStatus(st) })),
    ], state.status);
    const devInput = el('input', {
      id: 'v1-al-device',
      className: 'nem-input',
      placeholder: translateConsole('console.filter.device_name_placeholder', null, 'Device name'),
      value: state.device_name,
    });
    const ruleInput = el('input', {
      id: 'v1-al-rule',
      className: 'nem-input',
      placeholder: translateConsole('console.filter.rule_id', null, 'Rule ID'),
      value: state.rule_id,
    });
    const searchInput = el('input', {
      id: 'v1-al-search',
      className: 'nem-input',
      placeholder: translateConsole('console.common.search_placeholder', null, 'Search…'),
      value: state.search,
    });

    const resultsArea = el('div', { id: 'v1-alerts-results' });

    async function loadAlerts(page = state.page) {
      state.page = page;
      clearEl(resultsArea);
      resultsArea.appendChild(el('div', { className: 'v1-card', text: translateConsole('console.alerts.loading', null, 'Loading alerts…') }));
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
          resultsArea.appendChild(el('div', {
            className: 'v1-empty',
            id: 'v1-alerts-empty',
            text: translateConsole('console.alerts.empty', null, 'No alerts found (0 rows).'),
          }));
          return;
        }
        const table = el('table', { className: 'v1-table' },
          el('thead', {}, el('tr', {},
            el('th', { text: translateConsole('console.alerts.col_id', null, 'Alert ID') }),
            el('th', { text: translateConsole('console.alerts.col_rule', null, 'Rule') }),
            el('th', { text: translateConsole('console.table.severity', null, 'Severity') }),
            el('th', { text: translateConsole('console.alerts.col_status', null, 'Status') }),
            el('th', { text: translateConsole('console.table.device', null, 'Device') }),
            el('th', { text: translateConsole('console.alerts.col_last_seen', null, 'Last Seen') }),
            el('th', { text: translateConsole('console.table.actions', null, 'Actions') }),
          )),
          el('tbody', {}, ...pageData.items.map((a) => {
            const aid = a.aggregate_id || '';
            return el('tr', {},
              el('td', { style: 'font-family:monospace;', text: aid.slice(0, 12) }),
              el('td', { text: a.rule_id || '—' }),
              el('td', { text: a.severity || '—' }),
              el('td', { text: translateAlertStatus(a.status) }),
              el('td', { text: a.device_name || '—' }),
              el('td', { text: formatTimestamp(a.last_seen) }),
              el('td', { style: 'display:flex; gap:6px; flex-wrap:wrap;' },
                el('button', {
                  type: 'button',
                  className: 'nem-btn nem-btn-outline nem-btn-sm v1-alert-inspect-btn',
                  text: translateConsole('console.common.inspect', null, 'Inspect'),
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
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-severity', text: translateConsole('console.filter.severity', null, 'Severity') }), sevSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-status', text: translateConsole('console.filter.status', null, 'Status') }), statusSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-device', text: translateConsole('console.filter.device', null, 'Device') }), devInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-rule', text: translateConsole('console.filter.rule_id', null, 'Rule ID') }), ruleInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-al-search', text: translateConsole('console.filter.search', null, 'Search') }), searchInput),
      el('button', { type: 'submit', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.alerts.filter_btn', null, 'Filter Alerts') }),
    );
    root.appendChild(toolbar);
    root.appendChild(resultsArea);
    await loadAlerts(state.page);
  }

  renderAlertsView.openAlertDrawer = (alertId, onUpdated) => openAlertDrawer(alertId, onUpdated);
  return renderAlertsView;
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
          el('h1', { className: 'v1-page-title', text: translateConsole('console.topology.title', null, 'Network Topology & OSPF') }),
          el('p', { className: 'v1-page-sub', text: translateConsole('console.topology.subtitle', null, 'Live link graph across routers, synthetic nodes, and unmapped neighbors.') }),
        ),
      ),
    );

    const contentArea = el('div', { id: 'v1-topology-content' });
    const inspectorCard = el('div', { className: 'v1-card', id: 'v1-topology-inspector', style: 'margin-top: 14px;' },
      el('div', {
        className: 'v1-page-sub',
        text: translateConsole('console.topology.inspector_hint', null, 'Click any topology node to inspect /api/v1/topology/nodes/{device_id}.'),
      }),
    );
    root.appendChild(contentArea);
    root.appendChild(inspectorCard);

    async function inspectNode(node) {
      clearEl(inspectorCard);
      if (node.kind === 'unmapped') {
        inspectorCard.appendChild(el('h3', {
          style: 'margin:0 0 6px;',
          text: translateConsole('console.topology.unmapped_label', null, 'Unmapped / Unknown'),
        }));
        inspectorCard.appendChild(el('div', {
          text: translateConsole('console.topology.unmapped_desc', null, 'Synthetic placeholder for links where target is null (kind="unmapped").'),
        }));
        return;
      }
      inspectorCard.appendChild(el('div', {
        text: translateConsole('console.topology.loading_node', { id: node.id }, `Loading node ${node.id}…`),
      }));
      try {
        const detail = await ctx.api.getTopologyNode(node.id);
        clearEl(inspectorCard);
        inspectorCard.appendChild(el('h3', { style: 'margin:0 0 8px;', text: detail.name || detail.id || node.id }));
        inspectorCard.appendChild(el('div', {
          text: translateConsole('console.topology.node_id', { id: detail.id || node.id }, `Node ID: ${detail.id || node.id}`),
        }));
        inspectorCard.appendChild(el('div', {
          text: translateConsole(
            'console.topology.node_mgmt_ip',
            { ip: detail.management_ip ? detail.management_ip : '—' },
            `Management IP: ${detail.management_ip ? detail.management_ip : '—'}`,
          ),
        }));
        inspectorCard.appendChild(el('div', {
          text: translateConsole(
            'console.topology.node_status',
            { status: detail.status || 'unknown', count: formatNumber(detail.active_incident_count ?? 0) },
            `Node Status: ${detail.status || 'unknown'} · Active Incidents: ${detail.active_incident_count ?? 0}`,
          ),
        }));
        inspectorCard.appendChild(el('div', {
          text: translateConsole(
            'console.topology.node_vendor_type',
            { vendor: detail.vendor || '—', type: detail.device_type || '—' },
            `Vendor / Device Type: ${detail.vendor || '—'} / ${detail.device_type || '—'}`,
          ),
        }));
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
            el('span', {
              text: translateConsole(
                'console.topology.truncated',
                null,
                'Topology response is truncated (truncated=true). Narrow scope or inspect individual nodes.',
              ),
            }),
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
        _nid: n.id || `node-${idx}`,
        _label: n.name || n.id || `node-${idx}`,
      }));
      const nodeMap = new Map(nodes.map((n) => [n._nid, n]));
      const needsUnmapped = rawLinks.some((l) => l.kind === 'unmapped' || l.target === null || l.target === undefined);
      if (needsUnmapped && !nodeMap.has('__unmapped__')) {
        const unmappedNode = {
          _nid: '__unmapped__',
          _label: translateConsole('console.topology.unmapped_label', null, 'Unmapped / Unknown'),
          kind: 'unmapped',
          status: 'unknown',
        };
        nodes.push(unmappedNode);
        nodeMap.set('__unmapped__', unmappedNode);
      }

      if (nodes.length === 0) {
        contentArea.appendChild(el('div', {
          className: 'v1-empty',
          id: 'v1-topology-empty',
          text: translateConsole('console.topology.empty', null, 'No topology nodes available.'),
        }));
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
        const state = OSPF_STATES.includes(String(link.status || '').toLowerCase())
          ? String(link.status).toLowerCase()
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
          el('h1', { className: 'v1-page-title', text: translateConsole('console.reports.title', null, 'Operational Reports & Export') }),
          el('p', { className: 'v1-page-sub', text: translateConsole('console.reports.subtitle', null, 'Inspect report datasets and export CSV via Bearer-authenticated blob download.') }),
        ),
      ),
    );

    const tabs = el('div', { className: 'v1-tabs' },
      ...allowed.map((rep) =>
        el('button', {
          type: 'button',
          id: `v1-report-tab-${rep}`,
          className: `nem-btn nem-btn-outline nem-btn-sm v1-tab-btn ${activeReport === rep ? 'active' : ''}`,
          text: translateConsole(`console.reports.tab_${rep}`, null, rep.toUpperCase()),
          onClick: () => { activeReport = rep; state.page = 1; renderReportsView(root); },
        }),
      ),
    );
    root.appendChild(tabs);

    const { periodSel, startInput, endInput } = buildRangeFilterFields(state);
    const enabledSel = makeSelect('v1-rep-enabled', [
      { value: '', label: translateConsole('console.reports.all_devices', null, 'All devices') },
      { value: 'true', label: translateConsole('console.reports.enabled_only', null, 'Enabled only') },
      { value: 'false', label: translateConsole('console.reports.disabled_only', null, 'Disabled only') },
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
          resultsArea.appendChild(el('div', { className: 'v1-empty', text: translateConsole('console.reports.empty', null, 'No report rows for selected filters.') }));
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
          ? translateConsole(
            'console.reports.downloaded_truncated',
            { filename: res.filename },
            `Downloaded ${res.filename}. Warning: X-Report-Truncated=true (results capped at 1,000 rows).`,
          )
          : translateConsole('console.reports.downloaded', { filename: res.filename }, `Downloaded ${res.filename}.`);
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
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-period', text: translateConsole('console.filter.period', null, 'Period') }), periodSel),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-start', text: translateConsole('console.filter.start_utc', null, 'Start (UTC)') }), startInput),
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-filter-end', text: translateConsole('console.filter.end_utc', null, 'End (UTC)') }), endInput),
      activeReport === 'devices'
        ? el('div', { className: 'v1-field' }, el('label', { for: 'v1-rep-enabled', text: translateConsole('console.reports.enabled_filter', null, 'Enabled Filter') }), enabledSel)
        : null,
      activeReport === 'incidents'
        ? el('div', { className: 'v1-field' }, el('label', { for: 'v1-rep-ospf', text: translateConsole('console.reports.ospf_only', null, 'OSPF Only') }), ospfChk)
        : null,
      el('div', { className: 'v1-field' }, el('label', { for: 'v1-rep-limit', text: translateConsole('console.reports.csv_limit', null, 'CSV Limit (<=1000)') }), limitInput),
      el('button', { type: 'submit', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.reports.load_json', null, 'Load JSON') }),
      el('button', { type: 'button', id: 'v1-export-csv-btn', className: 'nem-btn nem-btn-outline nem-btn-sm', text: translateConsole('console.reports.export_csv', null, 'Export CSV'), onClick: handleExportCsv }),
    );

    root.appendChild(toolbar);
    root.appendChild(statusBanner);
    root.appendChild(resultsArea);
    await loadReport();
  };
}
