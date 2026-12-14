/**
 * P1 (Devices) & P2 (Users, Correlation Rules, Audit Logs) Operational Views for /api/v1.
 */

import {
  CATEGORY_KEYS,
  DEVICE_TYPE_KEYS,
  EVENT_TYPE_KEYS,
  EVENT_VENDOR_KEYS,
  RULE_GROUP_BY_KEYS,
  SEVERITY_KEYS,
  buildTimeRangeParams,
  clearEl,
  el,
  formatErrorWithRequestId,
  formatNumber,
  formatTimestamp,
  normalizePageEnvelope,
  translateConsole,
} from './formatters.js';
import { getRoleLabel } from './rbac.js';

function makeSelect(id, options, selected) {
  const select = el('select', { id, className: 'nem-select' });
  for (const opt of options) {
    const o = el('option', { value: opt.value, text: opt.label });
    if (String(opt.value) === String(selected ?? '')) o.selected = true;
    select.appendChild(o);
  }
  return select;
}

function parseAddresses(raw) {
  return String(raw || '')
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/**
 * P1 — Devices Inventory (Analyst read-only; Admin CRUD sending full source_addresses on PATCH)
 */
export function createDevicesController(ctx) {
  let state = { page: 1, page_size: 50, search: '', enabled: '' };

  async function openDeviceDrawer(deviceId) {
    ctx.openDrawer(
      translateConsole('console.devices.drawer_title', { id: deviceId }, `Device ${deviceId}`),
      el('div', { text: translateConsole('console.devices.drawer_loading', null, 'Loading device details…') }),
    );
    const body = ctx.getDrawerBody();
    try {
      const [device, eventsRes, incidentsRes] = await Promise.all([
        ctx.api.getDevice(deviceId),
        ctx.api.getDeviceEvents(deviceId, { period: 'daily', page: 1, page_size: 20 }).catch(() => ({ items: [] })),
        ctx.api.getDeviceIncidents(deviceId, { period: 'daily', page: 1, page_size: 20 }).catch(() => ({ items: [] })),
      ]);
      clearEl(body);
      const addrs = Array.isArray(device.source_addresses) ? device.source_addresses : [];
      const enabledLabel = device.enabled === false
        ? translateConsole('console.common.disabled_state', null, 'disabled')
        : translateConsole('console.common.enabled_state', null, 'enabled');
      body.appendChild(
        el('div', { className: 'v1-card' },
          el('div', { style: 'font-weight:700; margin-bottom:6px;', text: device.name || device.hostname || deviceId }),
          el('div', { text: translateConsole('console.devices.meta_id', { id: device.device_id || deviceId }, `Device ID: ${device.device_id || deviceId}`) }),
          el('div', { text: translateConsole('console.devices.meta_type_vendor', { type: device.device_type || '—', vendor: device.vendor || '—' }, `Type / Vendor: ${device.device_type || '—'} / ${device.vendor || '—'}`) }),
          el('div', { text: translateConsole('console.devices.meta_mgmt_ip', { ip: device.management_ip || '—' }, `Management IP: ${device.management_ip || '—'}`) }),
          el('div', { text: translateConsole('console.devices.meta_sources', { sources: addrs.length ? addrs.join(', ') : '—' }, `Source Addresses: ${addrs.length ? addrs.join(', ') : '—'}`) }),
          el('div', { text: translateConsole('console.devices.meta_status', { status: device.status || 'unknown', enabled: enabledLabel }, `Status: ${device.status || 'unknown'} · Enabled: ${enabledLabel}`) }),
        ),
      );

      if (ctx.caps.deviceWrite) {
        const nameIn = el('input', { id: 'v1-dev-edit-name', className: 'nem-input', value: device.name || '' });
        const typeSel = makeSelect('v1-dev-edit-type', DEVICE_TYPE_KEYS.map((t) => ({ value: t, label: t })), device.device_type || 'router');
        const vendorSel = makeSelect('v1-dev-edit-vendor', [{ value: '', label: translateConsole('console.common.none', null, 'None') }, ...EVENT_VENDOR_KEYS.map((v) => ({ value: v, label: v }))], device.vendor || '');
        const ipIn = el('input', { id: 'v1-dev-edit-ip', className: 'nem-input', value: device.management_ip || '' });
        const srcIn = el('input', {
          id: 'v1-dev-edit-sources',
          className: 'nem-input',
          value: addrs.join(', '),
          placeholder: translateConsole('console.devices.field_sources_placeholder', null, 'Comma-separated source IPs'),
        });
        const enChk = el('input', { id: 'v1-dev-edit-enabled', type: 'checkbox', className: 'nem-checkbox', checked: device.enabled !== false });
        const msgEl = el('div', { id: 'v1-dev-edit-msg', className: 'v1-page-sub' });

        body.appendChild(
          el('form', {
            className: 'v1-card',
            style: 'display:flex; flex-direction:column; gap:8px;',
            onSubmit: async (e) => {
              e.preventDefault();
              try {
                // Always send complete source_addresses array on PATCH; strictly match DevicePatch schema
                await ctx.api.updateDevice(deviceId, {
                  name: nameIn.value.trim(),
                  device_type: typeSel.value,
                  vendor: vendorSel.value || null,
                  management_ip: ipIn.value.trim() || null,
                  source_addresses: parseAddresses(srcIn.value),
                  enabled: enChk.checked,
                });
                msgEl.textContent = translateConsole('console.devices.updated', null, 'Device updated.');
              } catch (err) {
                msgEl.textContent = formatErrorWithRequestId(err);
              }
            },
          },
            el('h4', { style: 'margin:0;', text: translateConsole('console.devices.edit_heading', null, 'Edit Device (sends full source_addresses)') }),
            el('label', { text: translateConsole('console.devices.field_name', null, 'Name') }), nameIn,
            el('label', { text: translateConsole('console.devices.field_type', null, 'Device Type') }), typeSel,
            el('label', { text: translateConsole('console.devices.field_vendor', null, 'Vendor') }), vendorSel,
            el('label', { text: translateConsole('console.devices.field_mgmt_ip', null, 'Management IP') }), ipIn,
            el('label', { text: translateConsole('console.devices.field_sources_edit', null, 'Source Addresses (full array sent on PATCH)') }), srcIn,
            el('label', { style: 'display:flex; align-items:center; gap:6px;' }, enChk, el('span', { text: translateConsole('console.common.enabled', null, 'Enabled') })),
            el('div', { style: 'display:flex; gap:8px; flex-wrap:wrap;' },
              el('button', { type: 'submit', id: 'v1-dev-save-btn', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.devices.save_btn', null, 'Save Changes') }),
              el('button', {
                type: 'button',
                id: 'v1-dev-delete-btn',
                className: 'nem-btn nem-btn-outline nem-btn-sm',
                text: translateConsole('console.devices.delete_btn', null, 'Deactivate (DELETE)'),
                onClick: async () => {
                  try {
                    await ctx.api.deleteDevice(deviceId);
                    msgEl.textContent = translateConsole('console.devices.deactivated', null, 'Device deactivated (204).');
                  } catch (err) {
                    msgEl.textContent = formatErrorWithRequestId(err);
                  }
                },
              }),
            ),
            msgEl,
          ),
        );
      }

      const evItems = normalizePageEnvelope(eventsRes).items;
      const incItems = normalizePageEnvelope(incidentsRes).items;
      body.appendChild(el('h4', { style: 'margin:4px 0;', text: translateConsole('console.devices.recent_events', { count: formatNumber(evItems.length) }, `Recent Events (${evItems.length})`) }));
      body.appendChild(el('pre', { className: 'v1-mono-pre', text: JSON.stringify(evItems, null, 2) }));
      body.appendChild(el('h4', { style: 'margin:4px 0;', text: translateConsole('console.devices.recent_incidents', { count: formatNumber(incItems.length) }, `Recent Incidents (${incItems.length})`) }));
      body.appendChild(el('pre', { className: 'v1-mono-pre', text: JSON.stringify(incItems, null, 2) }));
    } catch (err) {
      clearEl(body);
      body.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
    }
  }

  return async function renderDevicesView(root) {
    clearEl(root);
    root.appendChild(
      el('div', { className: 'v1-page-header' },
        el('div', {},
          el('h1', { className: 'v1-page-title', text: translateConsole('console.devices.title', null, 'Registered Devices') }),
          el('p', {
            className: 'v1-page-sub',
            text: ctx.caps.deviceWrite
              ? translateConsole('console.devices.sub_admin', null, 'Full device inventory CRUD (Admin).')
              : translateConsole('console.devices.sub_readonly', null, 'Read-only device inventory & activity (Analyst).'),
          }),
        ),
      ),
    );

    const searchIn = el('input', {
      id: 'v1-dev-search',
      className: 'nem-input',
      placeholder: translateConsole('console.devices.search_placeholder', null, 'Search hostname / IP…'),
      value: state.search,
    });
    const enSel = makeSelect('v1-dev-enabled', [
      { value: '', label: translateConsole('console.common.all', null, 'All') },
      { value: 'true', label: translateConsole('console.common.enabled', null, 'Enabled') },
      { value: 'false', label: translateConsole('console.common.disabled', null, 'Disabled') },
    ], state.enabled);
    const resultsArea = el('div', { id: 'v1-devices-results' });

    async function loadDevices(page = state.page) {
      state.page = page;
      clearEl(resultsArea);
      try {
        const raw = await ctx.api.getDevices({
          page: state.page,
          page_size: state.page_size,
          search: state.search || undefined,
          enabled: state.enabled !== '' ? state.enabled : undefined,
        });
        const pageData = normalizePageEnvelope(raw, state.page, state.page_size);
        if (pageData.items.length === 0) {
          resultsArea.appendChild(el('div', { className: 'v1-empty', text: translateConsole('console.devices.empty', null, 'No devices found.') }));
          return;
        }
        const table = el('table', { className: 'v1-table' },
          el('thead', {}, el('tr', {},
            el('th', { text: translateConsole('console.devices.field_name', null, 'Name') }),
            el('th', { text: translateConsole('console.devices.col_type', null, 'Type') }),
            el('th', { text: translateConsole('console.devices.field_vendor', null, 'Vendor') }),
            el('th', { text: translateConsole('console.devices.field_mgmt_ip', null, 'Management IP') }),
            el('th', { text: translateConsole('console.devices.col_sources', null, 'Source Addresses') }),
            el('th', { text: translateConsole('console.filter.status', null, 'Status') }),
            el('th', { text: translateConsole('console.table.action', null, 'Action') }),
          )),
          el('tbody', {}, ...pageData.items.map((d) => {
            const did = d.device_id;
            const srcs = Array.isArray(d.source_addresses) ? d.source_addresses.join(', ') : '—';
            const enabledState = d.enabled === false
              ? translateConsole('console.common.disabled_state', null, 'disabled')
              : translateConsole('console.common.enabled_state', null, 'enabled');
            return el('tr', {},
              el('td', { text: d.name || d.hostname || '—' }),
              el('td', { text: d.device_type || '—' }),
              el('td', { text: d.vendor || '—' }),
              el('td', { text: d.management_ip || '—' }),
              el('td', { text: srcs || '—' }),
              el('td', { text: `${d.status || 'unknown'} (${enabledState})` }),
              el('td', {},
                el('button', {
                  type: 'button',
                  className: 'nem-btn nem-btn-outline nem-btn-sm v1-device-inspect-btn',
                  text: translateConsole('console.common.inspect', null, 'Inspect'),
                  onClick: () => openDeviceDrawer(did),
                }),
              ),
            );
          })),
        );
        resultsArea.appendChild(el('div', { className: 'v1-card' }, el('div', { className: 'v1-table-wrap' }, table)));
      } catch (err) {
        resultsArea.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    if (ctx.caps.deviceWrite) {
      const cName = el('input', { id: 'v1-dev-new-name', className: 'nem-input', placeholder: 'edge-rtr-01', required: true });
      const cType = makeSelect('v1-dev-new-type', DEVICE_TYPE_KEYS.map((t) => ({ value: t, label: t })), 'router');
      const cVendor = makeSelect('v1-dev-new-vendor', [{ value: '', label: translateConsole('console.common.none', null, 'None') }, ...EVENT_VENDOR_KEYS.map((v) => ({ value: v, label: v }))], 'cisco');
      const cIp = el('input', { id: 'v1-dev-new-ip', className: 'nem-input', placeholder: '10.10.1.1' });
      const cSrc = el('input', { id: 'v1-dev-new-sources', className: 'nem-input', placeholder: '10.10.1.1, 10.10.1.2' });
      const cMsg = el('div', { id: 'v1-dev-create-msg', className: 'v1-page-sub' });
      root.appendChild(
        el('form', {
          className: 'v1-toolbar',
          id: 'v1-dev-create-form',
          onSubmit: async (e) => {
            e.preventDefault();
            try {
              await ctx.api.createDevice({
                name: cName.value.trim(),
                device_type: cType.value,
                vendor: cVendor.value || null,
                management_ip: cIp.value.trim() || null,
                source_addresses: parseAddresses(cSrc.value),
                enabled: true,
              });
              cMsg.textContent = translateConsole('console.devices.created', null, 'Device created.');
              cName.value = '';
              await loadDevices(1);
            } catch (err) {
              cMsg.textContent = formatErrorWithRequestId(err);
            }
          },
        },
          el('div', { className: 'v1-field' }, el('label', { for: 'v1-dev-new-name', text: translateConsole('console.devices.new_name', null, 'New Device Name') }), cName),
          el('div', { className: 'v1-field' }, el('label', { for: 'v1-dev-new-type', text: translateConsole('console.devices.field_type', null, 'Device Type') }), cType),
          el('div', { className: 'v1-field' }, el('label', { for: 'v1-dev-new-vendor', text: translateConsole('console.devices.field_vendor', null, 'Vendor') }), cVendor),
          el('div', { className: 'v1-field' }, el('label', { for: 'v1-dev-new-ip', text: translateConsole('console.devices.field_mgmt_ip', null, 'Management IP') }), cIp),
          el('div', { className: 'v1-field' }, el('label', { for: 'v1-dev-new-sources', text: translateConsole('console.devices.new_sources', null, 'Source Addresses') }), cSrc),
          el('button', { type: 'submit', id: 'v1-dev-create-btn', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.devices.add_btn', null, 'Add Device') }),
          cMsg,
        ),
      );
    }

    root.appendChild(
      el('form', {
        className: 'v1-toolbar',
        onSubmit: (e) => {
          e.preventDefault();
          state.search = searchIn.value.trim();
          state.enabled = enSel.value;
          loadDevices(1);
        },
      },
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-dev-search', text: translateConsole('console.filter.search', null, 'Search') }), searchIn),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-dev-enabled', text: translateConsole('console.common.enabled', null, 'Enabled') }), enSel),
        el('button', { type: 'submit', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.devices.filter_btn', null, 'Filter') }),
      ),
    );
    root.appendChild(resultsArea);
    await loadDevices(state.page);
  };
}

/**
 * P2 — Users Management (Admin only)
 */
export function createUsersController(ctx) {
  return async function renderUsersView(root) {
    clearEl(root);
    root.appendChild(
      el('div', { className: 'v1-page-header' },
        el('div', {},
          el('h1', { className: 'v1-page-title', text: translateConsole('console.users.title', null, 'User Accounts') }),
          el('p', {
            className: 'v1-page-sub',
            text: translateConsole(
              'console.users.subtitle',
              null,
              'Admin-only account management. Passwords require 12–1024 characters; changing role, enabled, or password revokes all active sessions for that user.',
            ),
          }),
        ),
      ),
    );

    const statusBox = el('div', { id: 'v1-users-status', className: 'v1-banner v1-banner--info v1-hidden' });
    const listArea = el('div', { id: 'v1-users-list' });

    async function loadUsers() {
      clearEl(listArea);
      try {
        const raw = await ctx.api.getUsers({ page: 1, page_size: 100 });
        const users = Array.isArray(raw) ? raw : normalizePageEnvelope(raw).items;
        if (users.length === 0) {
          listArea.appendChild(el('div', { className: 'v1-empty', text: translateConsole('console.users.empty', null, 'No user accounts returned.') }));
          return;
        }
        const table = el('table', { className: 'v1-table' },
          el('thead', {}, el('tr', {},
            el('th', { text: translateConsole('console.users.col_username', null, 'Username') }),
            el('th', { text: translateConsole('console.users.col_role', null, 'Role') }),
            el('th', { text: translateConsole('console.users.col_enabled', null, 'Enabled') }),
            el('th', { text: translateConsole('console.users.col_new_pwd', null, 'New Password (12–1024)') }),
            el('th', { text: translateConsole('console.table.action', null, 'Action') }),
          )),
          el('tbody', {}, ...users.map((u) => {
            const roleSel = makeSelect(`v1-user-role-${u.username}`, [
              { value: 'admin', label: getRoleLabel('admin') },
              { value: 'analyst', label: getRoleLabel('analyst') },
              { value: 'viewer', label: getRoleLabel('viewer') },
            ], u.role);
            const enChk = el('input', { type: 'checkbox', className: 'nem-checkbox', checked: u.enabled !== false });
            const pwdIn = el('input', {
              type: 'password',
              className: 'nem-input',
              placeholder: translateConsole('console.users.pwd_optional_placeholder', null, 'Optional (12–1024 chars)'),
              minlength: 12,
              maxlength: 1024,
            });
            return el('tr', {},
              el('td', { text: u.username }),
              el('td', {}, roleSel),
              el('td', {}, enChk),
              el('td', {}, pwdIn),
              el('td', {},
                el('button', {
                  type: 'button',
                  className: 'nem-btn nem-btn-outline nem-btn-sm',
                  text: translateConsole('console.users.save_btn', null, 'Save'),
                  onClick: async () => {
                    const pwd = pwdIn.value;
                    if (pwd && (pwd.length < 12 || pwd.length > 1024)) {
                      statusBox.className = 'v1-banner v1-banner--error';
                      statusBox.textContent = translateConsole('console.users.pwd_length_error', null, 'Password must be between 12 and 1024 characters.');
                      return;
                    }
                    try {
                      await ctx.api.updateUser(u.username, {
                        role: roleSel.value,
                        enabled: enChk.checked,
                        ...(pwd ? { password: pwd } : {}),
                      });
                      pwdIn.value = '';
                      statusBox.className = 'v1-banner v1-banner--info';
                      statusBox.textContent = translateConsole(
                        'console.users.updated',
                        { username: u.username },
                        `Updated ${u.username}. All active sessions for ${u.username} have been revoked.`,
                      );
                      await loadUsers();
                    } catch (err) {
                      statusBox.className = 'v1-banner v1-banner--error';
                      statusBox.textContent = formatErrorWithRequestId(err);
                    }
                  },
                }),
              ),
            );
          })),
        );
        listArea.appendChild(el('div', { className: 'v1-card' }, el('div', { className: 'v1-table-wrap' }, table)));
      } catch (err) {
        listArea.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    const newU = el('input', { id: 'v1-user-new-name', className: 'nem-input', placeholder: 'ops.analyst', required: true });
    const newRole = makeSelect('v1-user-new-role', [
      { value: 'viewer', label: getRoleLabel('viewer') },
      { value: 'analyst', label: getRoleLabel('analyst') },
      { value: 'admin', label: getRoleLabel('admin') },
    ], 'analyst');
    const newPwd = el('input', {
      id: 'v1-user-new-pwd',
      type: 'password',
      className: 'nem-input',
      placeholder: translateConsole('console.users.pwd_min_placeholder', null, 'Min 12 chars'),
      required: true,
    });

    root.appendChild(
      el('form', {
        className: 'v1-toolbar',
        id: 'v1-user-create-form',
        onSubmit: async (e) => {
          e.preventDefault();
          const password = newPwd.value;
          newPwd.value = '';
          if (password.length < 12 || password.length > 1024) {
            statusBox.className = 'v1-banner v1-banner--error';
            statusBox.textContent = translateConsole('console.users.pwd_length_error', null, 'Password must be between 12 and 1024 characters.');
            return;
          }
          try {
            await ctx.api.createUser({ username: newU.value.trim(), role: newRole.value, password });
            newU.value = '';
            statusBox.className = 'v1-banner v1-banner--info';
            statusBox.textContent = translateConsole('console.users.created', null, 'User created.');
            await loadUsers();
          } catch (err) {
            statusBox.className = 'v1-banner v1-banner--error';
            statusBox.textContent = formatErrorWithRequestId(err);
          }
        },
      },
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-user-new-name', text: translateConsole('console.users.col_username', null, 'Username') }), newU),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-user-new-role', text: translateConsole('console.users.col_role', null, 'Role') }), newRole),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-user-new-pwd', text: translateConsole('console.users.pwd_label', null, 'Password (12–1024)') }), newPwd),
        el('button', { type: 'submit', id: 'v1-user-create-btn', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.users.create_btn', null, 'Create User') }),
      ),
    );
    root.appendChild(statusBox);
    root.appendChild(listArea);
    await loadUsers();
  };
}

/**
 * P2 — Correlation Rules (Admin only; built-in badge & non-deletable)
 */
export function createRulesController(ctx) {
  return async function renderRulesView(root) {
    clearEl(root);
    root.appendChild(
      el('div', { className: 'v1-page-header' },
        el('div', {},
          el('h1', { className: 'v1-page-title', text: translateConsole('console.rules.title', null, 'Correlation Rules') }),
          el('p', { className: 'v1-page-sub', text: translateConsole('console.rules.subtitle', null, 'Create, validate, and simulate correlation rules. Built-in rules cannot be deleted.') }),
        ),
      ),
    );

    const statusBox = el('div', { id: 'v1-rules-status', className: 'v1-banner v1-banner--info v1-hidden' });
    const listArea = el('div', { id: 'v1-rules-list' });
    const outputPre = el('pre', { id: 'v1-rule-test-output', className: 'v1-mono-pre v1-hidden' });

    async function loadRules() {
      clearEl(listArea);
      try {
        const raw = await ctx.api.getRules();
        const rules = Array.isArray(raw) ? raw : normalizePageEnvelope(raw).items;
        if (rules.length === 0) {
          listArea.appendChild(el('div', { className: 'v1-empty', text: translateConsole('console.rules.empty', null, 'No correlation rules found.') }));
          return;
        }
        const table = el('table', { className: 'v1-table' },
          el('thead', {}, el('tr', {},
            el('th', { text: translateConsole('console.rules.col_id', null, 'Rule ID') }),
            el('th', { text: translateConsole('console.rules.col_name', null, 'Name') }),
            el('th', { text: translateConsole('console.rules.col_origin', null, 'Origin') }),
            el('th', { text: translateConsole('console.rules.col_sev_cat', null, 'Severity / Category') }),
            el('th', { text: translateConsole('console.common.enabled', null, 'Enabled') }),
            el('th', { text: translateConsole('console.table.actions', null, 'Actions') }),
          )),
          el('tbody', {}, ...rules.map((r) => {
            const rid = r.id;
            const isBuiltIn = r.origin === 'built_in';
            const def = r.definition && typeof r.definition === 'object' ? r.definition : {};
            return el('tr', {},
              el('td', { style: 'font-family:monospace;', text: rid }),
              el('td', { text: def.name || def.scope || rid }),
              el('td', {}, el('span', { className: 'v1-pill', text: isBuiltIn ? 'built_in' : 'custom' })),
              el('td', { text: `${def.severity || '—'} / ${def.category || '—'}` }),
              el('td', {
                text: r.enabled === false
                  ? translateConsole('console.common.disabled_state', null, 'disabled')
                  : translateConsole('console.common.enabled_state', null, 'enabled'),
              }),
              el('td', { style: 'display:flex; gap:6px; flex-wrap:wrap;' },
                el('button', {
                  type: 'button',
                  className: 'nem-btn nem-btn-outline nem-btn-sm v1-rule-validate-btn',
                  text: translateConsole('console.rules.validate_btn', null, 'Validate'),
                  onClick: async () => {
                    try {
                      const res = await ctx.api.validateRule(rid);
                      outputPre.classList.remove('v1-hidden');
                      outputPre.textContent = JSON.stringify(res, null, 2);
                    } catch (err) {
                      statusBox.className = 'v1-banner v1-banner--error';
                      statusBox.textContent = formatErrorWithRequestId(err);
                    }
                  },
                }),
                el('button', {
                  type: 'button',
                  className: 'nem-btn nem-btn-outline nem-btn-sm v1-rule-test-btn',
                  text: translateConsole('console.rules.test_btn', null, 'Test'),
                  onClick: async () => {
                    try {
                      const res = await ctx.api.testRule(rid, { events: [] });
                      outputPre.classList.remove('v1-hidden');
                      outputPre.textContent = JSON.stringify(res, null, 2);
                    } catch (err) {
                      statusBox.className = 'v1-banner v1-banner--error';
                      statusBox.textContent = formatErrorWithRequestId(err);
                    }
                  },
                }),
                el('button', {
                  type: 'button',
                  className: 'nem-btn nem-btn-outline nem-btn-sm v1-rule-delete-btn',
                  text: isBuiltIn
                    ? translateConsole('console.rules.builtin_locked', null, 'Built-in (Locked)')
                    : translateConsole('console.rules.delete_btn', null, 'Delete'),
                  disabled: isBuiltIn,
                  onClick: async () => {
                    try {
                      await ctx.api.deleteRule(rid);
                      statusBox.className = 'v1-banner v1-banner--info';
                      statusBox.textContent = translateConsole('console.rules.deactivated', { id: rid }, `Rule ${rid} deactivated.`);
                      await loadRules();
                    } catch (err) {
                      statusBox.className = 'v1-banner v1-banner--error';
                      statusBox.textContent = formatErrorWithRequestId(err);
                    }
                  },
                }),
              ),
            );
          })),
        );
        listArea.appendChild(el('div', { className: 'v1-card' }, el('div', { className: 'v1-table-wrap' }, table)));
      } catch (err) {
        listArea.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    const rId = el('input', { id: 'v1-rule-new-id', className: 'nem-input', placeholder: 'custom-ospf-flap', required: true });
    const rName = el('input', { id: 'v1-rule-new-name', className: 'nem-input', placeholder: 'OSPF Flap Threshold', required: true });
    const rSev = makeSelect('v1-rule-new-sev', SEVERITY_KEYS.map((s) => ({ value: s, label: s })), 'high');
    const rCat = makeSelect('v1-rule-new-cat', CATEGORY_KEYS.map((c) => ({ value: c, label: c })), 'routing');
    const rEvType = makeSelect('v1-rule-new-event-type', EVENT_TYPE_KEYS.map((t) => ({ value: t, label: t })), 'routing_neighbor_down');
    const rGroupBy = makeSelect('v1-rule-new-group-by', RULE_GROUP_BY_KEYS.map((g) => ({ value: g, label: g })), 'device_name');

    root.appendChild(
      el('form', {
        className: 'v1-toolbar',
        id: 'v1-rule-create-form',
        onSubmit: async (e) => {
          e.preventDefault();
          try {
            await ctx.api.createRule({
              id: rId.value.trim(),
              enabled: true,
              definition: {
                name: rName.value.trim(),
                severity: rSev.value,
                category: rCat.value,
                event_types: [rEvType.value],
                group_by: [rGroupBy.value],
              },
            });
            rId.value = '';
            rName.value = '';
            statusBox.className = 'v1-banner v1-banner--info';
            statusBox.textContent = translateConsole('console.rules.created', null, 'Rule created.');
            await loadRules();
          } catch (err) {
            statusBox.className = 'v1-banner v1-banner--error';
            statusBox.textContent = formatErrorWithRequestId(err);
          }
        },
      },
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-rule-new-id', text: translateConsole('console.rules.col_id', null, 'Rule ID') }), rId),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-rule-new-name', text: translateConsole('console.rules.rule_name', null, 'Rule Name') }), rName),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-rule-new-sev', text: translateConsole('console.filter.severity', null, 'Severity') }), rSev),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-rule-new-cat', text: translateConsole('console.filter.category', null, 'Category') }), rCat),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-rule-new-event-type', text: translateConsole('console.filter.event_type', null, 'Event Type') }), rEvType),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-rule-new-group-by', text: translateConsole('console.rules.group_by', null, 'Group By') }), rGroupBy),
        el('button', { type: 'submit', id: 'v1-rule-create-btn', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.rules.create_btn', null, 'Create Rule') }),
      ),
    );
    root.appendChild(statusBox);
    root.appendChild(listArea);
    root.appendChild(outputPre);
    await loadRules();
  };
}

/**
 * P2 — Audit Logs (Admin only)
 */
export function createAuditLogsController(ctx) {
  let state = { period: 'daily', start: '', end: '', action: '', actor: '', outcome: '', page: 1, page_size: 50 };

  return async function renderAuditLogsView(root) {
    clearEl(root);
    root.appendChild(
      el('div', { className: 'v1-page-header' },
        el('div', {},
          el('h1', { className: 'v1-page-title', text: translateConsole('console.audit.title', null, 'Audit Logs') }),
          el('p', { className: 'v1-page-sub', text: translateConsole('console.audit.subtitle', null, 'Immutable operator activity log filtered by time window, action, actor, and outcome.') }),
        ),
      ),
    );

    const periodSel = makeSelect('v1-audit-period', [
      { value: 'daily', label: translateConsole('console.filter.period_daily', null, 'Daily') },
      { value: 'weekly', label: translateConsole('console.filter.period_weekly', null, 'Weekly') },
      { value: 'monthly', label: translateConsole('console.filter.period_monthly', null, 'Monthly') },
      { value: 'custom', label: translateConsole('console.filter.period_custom', null, 'Custom UTC') },
    ], state.period);
    const startIn = el('input', { id: 'v1-audit-start', className: 'nem-input', placeholder: '2026-12-01T00:00:00Z', value: state.start });
    const endIn = el('input', { id: 'v1-audit-end', className: 'nem-input', placeholder: '2026-12-07T00:00:00Z', value: state.end });
    const actionIn = el('input', {
      id: 'v1-audit-action',
      className: 'nem-input',
      placeholder: translateConsole('console.audit.action_placeholder', null, 'action'),
      value: state.action,
    });
    const actorIn = el('input', {
      id: 'v1-audit-actor',
      className: 'nem-input',
      placeholder: translateConsole('console.audit.actor_placeholder', null, 'actor'),
      value: state.actor,
    });
    const outcomeSel = makeSelect('v1-audit-outcome', [
      { value: '', label: translateConsole('console.audit.all_outcomes', null, 'All outcomes') },
      { value: 'success', label: 'success' },
      { value: 'failure', label: 'failure' },
    ], state.outcome);
    const listArea = el('div', { id: 'v1-audit-results' });

    async function loadLogs() {
      const range = buildTimeRangeParams({ period: periodSel.value, start: startIn.value.trim(), end: endIn.value.trim() });
      if (range.error) {
        ctx.showBanner('warn', range.error);
        return;
      }
      clearEl(listArea);
      try {
        const raw = await ctx.api.getAuditLogs({
          ...range,
          page: state.page,
          page_size: state.page_size,
          action: state.action || undefined,
          actor: state.actor || undefined,
          outcome: state.outcome || undefined,
        });
        const pageData = normalizePageEnvelope(raw, state.page, state.page_size);
        if (pageData.items.length === 0) {
          listArea.appendChild(el('div', { className: 'v1-empty', text: translateConsole('console.audit.empty', null, 'No audit log entries found.') }));
          return;
        }
        const table = el('table', { className: 'v1-table' },
          el('thead', {}, el('tr', {},
            el('th', { text: translateConsole('console.table.timestamp', null, 'Timestamp') }),
            el('th', { text: translateConsole('console.audit.col_actor', null, 'Actor') }),
            el('th', { text: translateConsole('console.audit.col_action', null, 'Action') }),
            el('th', { text: translateConsole('console.audit.col_outcome', null, 'Outcome') }),
            el('th', { text: translateConsole('console.audit.col_resource', null, 'Resource') }),
            el('th', { text: translateConsole('console.audit.col_request_id', null, 'Request ID') }),
          )),
          el('tbody', {}, ...pageData.items.map((log) =>
            el('tr', {},
              el('td', { text: formatTimestamp(log.timestamp) }),
              el('td', { text: log.actor_id || '—' }),
              el('td', { text: log.action || '—' }),
              el('td', { text: log.outcome || '—' }),
              el('td', { text: `${log.resource_type || '—'}${log.resource_id ? `:${log.resource_id}` : ''}` }),
              el('td', { text: log.request_id || '—' }),
            ),
          )),
        );
        listArea.appendChild(el('div', { className: 'v1-card' }, el('div', { className: 'v1-table-wrap' }, table)));
      } catch (err) {
        listArea.appendChild(el('div', { className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }));
      }
    }

    root.appendChild(
      el('form', {
        className: 'v1-toolbar',
        onSubmit: (e) => {
          e.preventDefault();
          state = {
            ...state,
            period: periodSel.value,
            start: startIn.value.trim(),
            end: endIn.value.trim(),
            action: actionIn.value.trim(),
            actor: actorIn.value.trim(),
            outcome: outcomeSel.value,
            page: 1,
          };
          loadLogs();
        },
      },
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-audit-period', text: translateConsole('console.filter.period', null, 'Period') }), periodSel),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-audit-start', text: translateConsole('console.filter.start_utc', null, 'Start (UTC)') }), startIn),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-audit-end', text: translateConsole('console.filter.end_utc', null, 'End (UTC)') }), endIn),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-audit-action', text: translateConsole('console.audit.col_action', null, 'Action') }), actionIn),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-audit-actor', text: translateConsole('console.audit.col_actor', null, 'Actor') }), actorIn),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-audit-outcome', text: translateConsole('console.audit.col_outcome', null, 'Outcome') }), outcomeSel),
        el('button', { type: 'submit', id: 'v1-audit-apply-btn', className: 'nem-btn nem-btn-primary nem-btn-sm', text: translateConsole('console.audit.filter_btn', null, 'Filter Audit Logs') }),
      ),
    );
    root.appendChild(listArea);
    await loadLogs();
  };
}

function normalizeCollection(raw) {
  if (Array.isArray(raw)) return raw;
  if (raw && typeof raw === 'object' && Array.isArray(raw.items)) return raw.items;
  return [];
}

function getDeliveryStatusClass(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'sent' || s === 'edited' || s === 'processed') return 'v1-pill v1-pill--ok';
  if (s === 'failed' || s === 'rejected') return 'v1-pill v1-pill--down';
  return 'v1-pill';
}

/**
 * Render Telegram ChatOps control-plane view inside the given container.
 * @param {HTMLElement} root
 * @param {object} ctx
 * @param {{setBanner?: (kind: string, text: string) => void}} [opts]
 */
export async function renderTelegramView(root, ctx, opts = {}) {
  clearEl(root);
  const canWrite = typeof ctx.can === 'function'
    ? ctx.can('telegram.write')
    : Boolean(ctx.caps && ctx.caps.telegramWrite);

  const statusBanner = opts.statusBanner || el('div', { id: 'v1-tg-action-status', className: 'v1-banner v1-banner--info v1-hidden', role: 'status' });
  const contentArea = el('div', { id: 'v1-tg-content' });

  function setStatus(kind, text) {
    if (!text) {
      statusBanner.className = 'v1-banner v1-banner--info v1-hidden';
      statusBanner.textContent = '';
      return;
    }
    const cls = kind === 'error' ? 'v1-banner--error' : (kind === 'warn' ? 'v1-banner--warn' : 'v1-banner--info');
    statusBanner.className = `v1-banner ${cls}`;
    statusBanner.textContent = text;
  }

  async function loadAndRender() {
    clearEl(contentArea);
    contentArea.appendChild(el('div', {
      className: 'v1-card',
      id: 'v1-tg-loading',
      text: translateConsole('console.telegram.loading', null, 'Loading Telegram ChatOps status…'),
    }));

    try {
      const [statusRes, mutesRes, deliveriesRes] = await Promise.all([
        ctx.api.getTelegramStatus(),
        ctx.api.listTelegramMutes(true),
        ctx.api.listTelegramDeliveries({ limit: 50 }),
      ]);
      const st = statusRes && typeof statusRes === 'object' ? statusRes : {};
      const stats = st.stats && typeof st.stats === 'object' ? st.stats : {};
      const mutes = normalizeCollection(mutesRes);
      const deliveries = normalizeCollection(deliveriesRes);

      clearEl(contentArea);

      if (!canWrite) {
        contentArea.appendChild(
          el('div', { id: 'v1-tg-readonly-notice', className: 'tg-notice-banner', role: 'status', style: 'margin-bottom: 14px;' },
            el('span', {
              text: translateConsole(
                'console.telegram.readonly_notice',
                null,
                'Read-only access (Viewer): Analyst or Admin role is required to change Telegram settings, send test messages, or manage rule mutes.',
              ),
            }),
          ),
        );
      }

      if (st.last_error && String(st.last_error).trim()) {
        contentArea.appendChild(
          el('div', { id: 'v1-tg-error-banner', className: 'tg-notice-banner tg-error-banner', role: 'alert', style: 'margin-bottom: 14px;' },
            el('strong', { text: translateConsole('telegram.error_banner_label', null, 'Last Telegram delivery error:') }),
            el('span', { style: 'font-family: var(--font-mono, monospace);', text: String(st.last_error) }),
          ),
        );
      }

      const modeLabel = st.mode === 'live'
        ? translateConsole('telegram.mode.live', null, 'Live')
        : translateConsole('telegram.mode.simulated', null, 'Simulated');
      const configuredLabel = st.configured
        ? translateConsole('telegram.kpi.configured_yes', null, 'Configured')
        : translateConsole('telegram.kpi.configured_no', null, 'Not configured');
      const pollLabel = st.poll_active
        ? translateConsole('telegram.kpi.poll_active', null, 'Polling: ON')
        : translateConsole('telegram.kpi.poll_off', null, 'Polling: OFF');
      const enabledLabel = st.enabled
        ? translateConsole('telegram.kpi.status_enabled', null, 'Active')
        : translateConsole('telegram.kpi.status_paused', null, 'Paused');

      const maskedChats = Array.isArray(st.allowed_chat_ids_masked) ? st.allowed_chat_ids_masked : [];
      const chatsText = maskedChats.length > 0
        ? maskedChats.join(', ')
        : (st.mode === 'simulated' ? 'simulated-nem' : translateConsole('console.common.none', null, 'None'));
      const lastDeliveryText = st.last_delivery_at
        ? formatTimestamp(st.last_delivery_at)
        : translateConsole('telegram.kpi.never_delivered', null, 'No delivery yet');

      const kpiGrid = el('div', { className: 'v1-kpi-grid' },
        el('div', { className: 'v1-card' },
          el('div', { className: 'v1-kpi-label', text: translateConsole('telegram.kpi.connection', null, 'CONNECTION & MODE') }),
          el('div', { className: 'v1-kpi-value tg-kpi-val-compact', id: 'v1-tg-kpi-mode', text: modeLabel }),
          el('div', { className: 'v1-page-sub', text: `${configuredLabel} · ${pollLabel} · ${enabledLabel}` }),
        ),
        el('div', { className: 'v1-card' },
          el('div', { className: 'v1-kpi-label', text: translateConsole('telegram.kpi.deliveries_24h', null, 'DELIVERIES (24H)') }),
          el('div', { className: 'v1-kpi-value', id: 'v1-tg-kpi-sent', text: formatNumber(stats.sent_24h ?? 0) }),
          el('div', {
            className: 'v1-page-sub',
            text: `${translateConsole('telegram.kpi.failed_24h', { count: formatNumber(stats.failed_24h ?? 0) }, `Failed (24h): ${stats.failed_24h ?? 0}`)} · ${translateConsole('telegram.kpi.min_severity', { sev: String(st.min_severity || 'high').toUpperCase() }, `Min severity: ${String(st.min_severity || 'high').toUpperCase()}`)}`,
          }),
        ),
        el('div', { className: 'v1-card' },
          el('div', { className: 'v1-kpi-label', text: translateConsole('telegram.kpi.active_mutes', null, 'ACTIVE RULE MUTES') }),
          el('div', { className: 'v1-kpi-value', id: 'v1-tg-kpi-mutes', text: formatNumber(stats.active_mutes ?? mutes.length) }),
          el('div', {
            className: 'v1-page-sub',
            text: translateConsole(
              'telegram.kpi.rate_limit',
              { limit: formatNumber(st.rate_limit ?? 20), window: formatNumber(st.rate_window_seconds ?? 60) },
              `Rate limit: ${st.rate_limit ?? 20} / ${st.rate_window_seconds ?? 60}s`,
            ),
          }),
        ),
        el('div', { className: 'v1-card' },
          el('div', { className: 'v1-kpi-label', text: translateConsole('telegram.kpi.allowed_chats', null, 'ALLOWED CHATS') }),
          el('div', { className: 'v1-kpi-value', id: 'v1-tg-kpi-chats', text: formatNumber(st.allowed_chat_count ?? maskedChats.length) }),
          el('div', { className: 'v1-page-sub', text: `${chatsText} · ${lastDeliveryText}` }),
        ),
      );
      contentArea.appendChild(kpiGrid);

      // Settings & Connectivity Test Cards (no secret fields)
      const enabledChk = el('input', {
        id: 'v1-tg-enabled',
        type: 'checkbox',
        className: 'nem-checkbox',
        checked: Boolean(st.enabled),
        disabled: !canWrite,
      });
      const sevSel = makeSelect('v1-tg-min-severity', SEVERITY_KEYS.map((s) => ({
        value: s,
        label: s.charAt(0).toUpperCase() + s.slice(1),
      })), st.min_severity || 'high');
      sevSel.disabled = !canWrite;

      const tzOptions = [
        { value: 'Asia/Ho_Chi_Minh', label: 'Asia/Ho_Chi_Minh' },
        { value: 'UTC', label: 'UTC' },
      ];
      if (st.timezone && st.timezone !== 'Asia/Ho_Chi_Minh' && st.timezone !== 'UTC') {
        tzOptions.push({ value: st.timezone, label: st.timezone });
      }
      const tzSel = makeSelect('v1-tg-timezone', tzOptions, st.timezone || 'Asia/Ho_Chi_Minh');
      tzSel.disabled = !canWrite;

      const rateLimitIn = el('input', {
        id: 'v1-tg-rate-limit',
        type: 'number',
        min: 1,
        max: 1000,
        required: true,
        className: 'nem-input',
        value: st.rate_limit ?? 20,
        disabled: !canWrite,
      });
      const rateWindowIn = el('input', {
        id: 'v1-tg-rate-window',
        type: 'number',
        min: 1,
        max: 3600,
        required: true,
        className: 'nem-input',
        value: st.rate_window_seconds ?? 60,
        disabled: !canWrite,
      });

      const settingsHeader = el('div', { style: 'display:flex; justify-content:space-between; align-items:flex-start; gap:10px; flex-wrap:wrap; margin-bottom:12px;' },
        el('div', {},
          el('h2', { style: 'margin:0; font-size:16px;', text: translateConsole('telegram.settings.title', null, 'Notification Settings') }),
          el('p', { className: 'v1-page-sub', text: translateConsole('telegram.settings.subtitle', null, 'Configure alert threshold, rate limiting, and display timezone. Bot tokens remain server-side only.') }),
        ),
        st.bot_username
          ? el('span', { className: 'v1-pill', text: translateConsole('telegram.settings.bot_username', { username: st.bot_username }, `Bot: @${st.bot_username}`) })
          : null,
      );

      const settingsForm = el('form', {
        id: 'v1-tg-settings-form',
        className: 'v1-card',
        onSubmit: async (e) => {
          e.preventDefault();
          if (!canWrite) return;
          try {
            await ctx.api.updateTelegramSettings({
              enabled: enabledChk.checked,
              min_severity: sevSel.value,
              timezone: tzSel.value,
              rate_limit: Number(rateLimitIn.value),
              rate_window_seconds: Number(rateWindowIn.value),
            });
            setStatus('info', translateConsole('toast.telegram_settings_updated', null, 'Telegram settings updated'));
            await loadAndRender();
          } catch (err) {
            setStatus('error', formatErrorWithRequestId(err));
          }
        },
      },
        settingsHeader,
        el('div', { style: 'margin-bottom: 12px;' },
          el('label', { for: 'v1-tg-enabled', className: 'tg-checkbox-row' },
            enabledChk,
            el('span', { style: 'font-size:13px; font-weight:600;', text: translateConsole('telegram.settings.enabled_label', null, 'Enable outbound Telegram notifications') }),
          ),
        ),
        el('div', { className: 'tg-settings-grid' },
          el('div', { className: 'v1-field' }, el('label', { for: 'v1-tg-min-severity', text: translateConsole('telegram.settings.min_severity_label', null, 'Minimum severity') }), sevSel),
          el('div', { className: 'v1-field' }, el('label', { for: 'v1-tg-timezone', text: translateConsole('telegram.settings.timezone_label', null, 'Display timezone') }), tzSel),
          el('div', { className: 'v1-field' }, el('label', { for: 'v1-tg-rate-limit', text: translateConsole('telegram.settings.rate_limit_label', null, 'Rate limit (messages)') }), rateLimitIn),
          el('div', { className: 'v1-field' }, el('label', { for: 'v1-tg-rate-window', text: translateConsole('telegram.settings.rate_window_label', null, 'Rate window (seconds)') }), rateWindowIn),
        ),
        el('div', { className: 'tg-form-actions' },
          el('button', {
            type: 'submit',
            id: 'v1-tg-save-btn',
            className: 'nem-btn nem-btn-primary nem-btn-sm',
            disabled: !canWrite,
            text: translateConsole('telegram.settings.save_btn', null, 'Save settings'),
          }),
        ),
      );

      const testMsgIn = el('input', {
        id: 'v1-tg-test-message',
        type: 'text',
        className: 'nem-input',
        placeholder: translateConsole('telegram.test.message_placeholder', null, 'NEM connectivity check from Network Event Management'),
        disabled: !canWrite,
      });

      const testForm = el('form', {
        id: 'v1-tg-test-form',
        className: 'v1-card',
        onSubmit: async (e) => {
          e.preventDefault();
          if (!canWrite) return;
          try {
            const msgVal = testMsgIn.value.trim();
            const res = await ctx.api.sendTelegramTest(msgVal ? { message: msgVal } : {});
            if (res && res.status === 'failed') {
              setStatus('error', translateConsole('toast.telegram_test_failed', { error: res.error || 'error' }, `Telegram test failed: ${res.error || 'error'}`));
            } else {
              setStatus('info', translateConsole('toast.telegram_test_sent', null, 'Telegram test message sent'));
            }
            await loadAndRender();
          } catch (err) {
            setStatus('error', formatErrorWithRequestId(err));
          }
        },
      },
        el('h2', { style: 'margin:0; font-size:16px;', text: translateConsole('telegram.test.title', null, 'Connectivity Test') }),
        el('p', { className: 'v1-page-sub', style: 'margin-bottom:12px;', text: translateConsole('telegram.test.subtitle', null, 'Dispatch a diagnostic message to configured allowed chats.') }),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-tg-test-message', text: translateConsole('telegram.test.message_label', null, 'Test message (optional)') }), testMsgIn),
        el('div', { className: 'tg-form-actions' },
          el('button', {
            type: 'submit',
            id: 'v1-tg-send-test-btn',
            className: 'nem-btn nem-btn-outline nem-btn-sm',
            disabled: !canWrite,
            text: translateConsole('telegram.test.send_btn', null, 'Send test message'),
          }),
        ),
      );

      contentArea.appendChild(el('div', { className: 'tg-split-grid', style: 'margin-bottom: 16px;' }, settingsForm, testForm));

      // Active Rule Mutes Card
      const muteRuleIn = el('input', {
        id: 'v1-tg-mute-rule',
        type: 'text',
        required: true,
        className: 'nem-input',
        placeholder: translateConsole('telegram.mutes.rule_placeholder', null, 'e.g. 100305'),
        disabled: !canWrite,
      });
      const muteDurationIn = el('input', {
        id: 'v1-tg-mute-duration',
        type: 'number',
        min: 1,
        max: 10080,
        required: true,
        value: 30,
        className: 'nem-input',
        disabled: !canWrite,
      });
      const muteTargetIn = el('input', {
        id: 'v1-tg-mute-target',
        type: 'text',
        className: 'nem-input',
        placeholder: translateConsole('telegram.mutes.target_placeholder', null, 'e.g. vnpt-edge-fw-01'),
        disabled: !canWrite,
      });
      const muteReasonIn = el('input', {
        id: 'v1-tg-mute-reason',
        type: 'text',
        className: 'nem-input',
        placeholder: translateConsole('telegram.mutes.reason_placeholder', null, 'e.g. Planned maintenance'),
        disabled: !canWrite,
      });

      const muteForm = el('form', {
        id: 'v1-tg-mute-form',
        className: 'tg-mutes-form-grid',
        style: 'margin-bottom: 16px;',
        onSubmit: async (e) => {
          e.preventDefault();
          if (!canWrite) return;
          const ruleKey = muteRuleIn.value.trim();
          const mins = Number(muteDurationIn.value);
          const targetVal = muteTargetIn.value.trim();
          const reasonVal = muteReasonIn.value.trim();
          try {
            await ctx.api.createTelegramMute({
              rule_key: ruleKey,
              duration_minutes: mins,
              target: targetVal || null,
              reason: reasonVal,
            });
            setStatus('info', translateConsole('toast.telegram_mute_created', { rule_key: ruleKey, minutes: mins }, `Muted rule ${ruleKey} for ${mins}m`));
            await loadAndRender();
          } catch (err) {
            setStatus('error', formatErrorWithRequestId(err));
          }
        },
      },
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-tg-mute-rule', text: translateConsole('telegram.mutes.rule_label', null, 'Rule key') }), muteRuleIn),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-tg-mute-duration', text: translateConsole('telegram.mutes.duration_label', null, 'Duration (minutes)') }), muteDurationIn),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-tg-mute-target', text: translateConsole('telegram.mutes.target_label', null, 'Target (optional)') }), muteTargetIn),
        el('div', { className: 'v1-field' }, el('label', { for: 'v1-tg-mute-reason', text: translateConsole('telegram.mutes.reason_label', null, 'Reason (optional)') }), muteReasonIn),
        el('button', {
          type: 'submit',
          id: 'v1-tg-add-mute-btn',
          className: 'nem-btn nem-btn-primary nem-btn-sm',
          disabled: !canWrite,
          text: translateConsole('telegram.mutes.add_btn', null, 'Mute rule'),
        }),
      );

      const mutesTableBody = mutes.length > 0
        ? el('tbody', {}, ...mutes.map((m) => {
          const mid = m.id ?? m.mute_id;
          return el('tr', {},
            el('td', { style: 'font-family: var(--font-mono, monospace);', text: m.rule_key || '—' }),
            el('td', { style: 'font-family: var(--font-mono, monospace);', text: m.target || translateConsole('telegram.mutes.all_targets', null, 'All targets') }),
            el('td', { text: m.reason || '—' }),
            el('td', { text: m.muted_by || '—' }),
            el('td', { style: 'font-family: var(--font-mono, monospace);', text: formatTimestamp(m.expires_at) }),
            el('td', {},
              el('button', {
                type: 'button',
                className: 'nem-btn nem-btn-outline nem-btn-sm v1-tg-unmute-btn',
                disabled: !canWrite,
                text: translateConsole('telegram.mutes.unmute_btn', null, 'Unmute'),
                onClick: async () => {
                  if (!canWrite) return;
                  try {
                    await ctx.api.deleteTelegramMute(mid);
                    setStatus('info', translateConsole('toast.telegram_mute_deleted', { mute_id: mid }, `Removed mute ${mid}`));
                    await loadAndRender();
                  } catch (err) {
                    setStatus('error', formatErrorWithRequestId(err));
                  }
                },
              }),
            ),
          );
        }))
        : el('tbody', {}, el('tr', {}, el('td', { colspan: 6, className: 'v1-page-sub', text: translateConsole('telegram.mutes.empty', null, 'No active rule mutes.') })));

      const mutesTable = el('table', { id: 'v1-tg-mutes-table', className: 'v1-table tg-table' },
        el('thead', {}, el('tr', {},
          el('th', { text: translateConsole('telegram.mutes.col_rule', null, 'RULE KEY') }),
          el('th', { text: translateConsole('telegram.mutes.col_target', null, 'TARGET') }),
          el('th', { text: translateConsole('telegram.mutes.col_reason', null, 'REASON') }),
          el('th', { text: translateConsole('telegram.mutes.col_muted_by', null, 'MUTED BY') }),
          el('th', { text: translateConsole('telegram.mutes.col_muted_until', null, 'MUTED UNTIL (GMT+7)') }),
          el('th', { text: translateConsole('telegram.mutes.col_actions', null, 'ACTIONS') }),
        )),
        mutesTableBody,
      );

      contentArea.appendChild(
        el('div', { className: 'v1-card', style: 'margin-bottom: 16px;' },
          el('h2', { style: 'margin:0; font-size:16px;', text: translateConsole('telegram.mutes.title', null, 'Active Rule Mutes') }),
          el('p', { className: 'v1-page-sub', style: 'margin-bottom:12px;', text: translateConsole('telegram.mutes.subtitle', null, 'Suppress outbound Telegram alerts for noisy rules or planned maintenance (1–10080 min).') }),
          muteForm,
          el('div', { className: 'v1-table-wrap' }, mutesTable),
        ),
      );

      // Delivery Logs Card
      const deliveriesBody = deliveries.length > 0
        ? el('tbody', {}, ...deliveries.map((d) => {
          const alertRef = d.alert_id || d.event_id || '';
          const dirText = translateConsole(`telegram.direction.${d.direction}`, null, d.direction || '—');
          const actionText = translateConsole(`telegram.action.${d.action}`, null, d.action || '—');
          const statusText = translateConsole(`telegram.status.${d.status}`, null, d.status || '—');
          const detailText = d.error ? String(d.error) : (d.message_id ? `#${d.message_id}` : '—');
          const alertCell = alertRef && typeof ctx.openAlertDrawer === 'function'
            ? el('button', {
              type: 'button',
              className: 'nem-btn nem-btn-outline nem-btn-sm v1-tg-open-alert-btn',
              title: translateConsole('console.telegram.open_alert', { id: alertRef }, `Open alert ${alertRef}`),
              text: alertRef.length > 16 ? `${alertRef.slice(0, 12)}…` : alertRef,
              onClick: () => ctx.openAlertDrawer(alertRef),
            })
            : el('span', { text: alertRef || '—' });

          return el('tr', {},
            el('td', { style: 'font-family: var(--font-mono, monospace); white-space: nowrap;', text: formatTimestamp(d.created_at) }),
            el('td', { text: dirText }),
            el('td', { style: 'font-family: var(--font-mono, monospace);', text: actionText }),
            el('td', { style: 'font-family: var(--font-mono, monospace);' }, alertCell),
            el('td', { style: 'font-family: var(--font-mono, monospace);', text: d.chat_id_masked || '—' }),
            el('td', {}, el('span', { className: getDeliveryStatusClass(d.status), text: statusText })),
            el('td', { style: 'font-family: var(--font-mono, monospace);', text: detailText }),
          );
        }))
        : el('tbody', {}, el('tr', {}, el('td', { colspan: 7, className: 'v1-page-sub', text: translateConsole('telegram.deliveries.empty', null, 'No delivery or two-way sync records yet.') })));

      const deliveriesTable = el('table', { id: 'v1-tg-deliveries-table', className: 'v1-table tg-table' },
        el('thead', {}, el('tr', {},
          el('th', { text: translateConsole('telegram.deliveries.col_time', null, 'TIME (GMT+7)') }),
          el('th', { text: translateConsole('telegram.deliveries.col_direction', null, 'DIRECTION') }),
          el('th', { text: translateConsole('telegram.deliveries.col_action', null, 'ACTION') }),
          el('th', { text: translateConsole('telegram.deliveries.col_alert', null, 'ALERT ID') }),
          el('th', { text: translateConsole('telegram.deliveries.col_chat', null, 'CHAT') }),
          el('th', { text: translateConsole('telegram.deliveries.col_status', null, 'STATUS') }),
          el('th', { text: translateConsole('telegram.deliveries.col_detail', null, 'DETAIL / MSG ID') }),
        )),
        deliveriesBody,
      );

      contentArea.appendChild(
        el('div', { className: 'v1-card' },
          el('h2', { style: 'margin:0; font-size:16px;', text: translateConsole('telegram.deliveries.title', null, 'Delivery & Two-Way Sync History') }),
          el('p', { className: 'v1-page-sub', style: 'margin-bottom:12px;', text: translateConsole('telegram.deliveries.subtitle', null, 'Recent outbound alerts, card sync edits, and inbound Telegram callbacks.') }),
          el('div', { className: 'v1-table-wrap' }, deliveriesTable),
        ),
      );
    } catch (err) {
      clearEl(contentArea);
      contentArea.appendChild(
        el('div', { id: 'v1-tg-load-error', className: 'v1-banner v1-banner--error', text: formatErrorWithRequestId(err) }),
      );
    }
  }

  root.appendChild(
    el('div', { className: 'v1-page-header' },
      el('div', {},
        el('h1', { className: 'v1-page-title', text: translateConsole('telegram.heading', null, 'Telegram ChatOps') }),
        el('p', { className: 'v1-page-sub', text: translateConsole('telegram.subtitle', null, 'Bidirectional NEM alert notifications, rule mutes, and delivery audit trail (GMT+7).') }),
      ),
      el('button', {
        type: 'button',
        id: 'v1-tg-refresh-btn',
        className: 'nem-btn nem-btn-outline nem-btn-sm',
        text: translateConsole('console.telegram.refresh_btn', null, 'Refresh'),
        onClick: () => loadAndRender(),
      }),
    ),
  );
  root.appendChild(statusBanner);
  root.appendChild(contentArea);
  await loadAndRender();
}

/**
 * Telegram ChatOps Control Plane (/api/v1/telegram/*)
 */
export function createTelegramController(ctx) {
  return async function renderTelegram(root) {
    await renderTelegramView(root, ctx);
  };
}
