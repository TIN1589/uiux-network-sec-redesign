/**
 * Role-based UI capability mapping for the Network Event Management /api/v1 console.
 * Server authorization remains authoritative; this module controls navigation and affordances.
 */

import { translateConsole } from './formatters.js';

export const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', labelKey: 'console.nav.dashboard', group: 'Operations', groupKey: 'console.nav_group.operations' },
  { id: 'topology', label: 'Topology', labelKey: 'console.nav.topology', group: 'Operations', groupKey: 'console.nav_group.operations' },
  { id: 'events', label: 'Events', labelKey: 'console.nav.events', group: 'Operations', groupKey: 'console.nav_group.operations' },
  { id: 'alerts', label: 'Alerts', labelKey: 'console.nav.alerts', group: 'Operations', groupKey: 'console.nav_group.operations' },
  { id: 'telegram', label: 'Telegram ChatOps', labelKey: 'nav.telegram', group: 'Operations', groupKey: 'console.nav_group.operations' },
  { id: 'devices', label: 'Devices', labelKey: 'console.nav.devices', group: 'Inventory', groupKey: 'console.nav_group.inventory' },
  { id: 'reports', label: 'Reports', labelKey: 'console.nav.reports', group: 'Reporting', groupKey: 'console.nav_group.reporting' },
  { id: 'users', label: 'Users', labelKey: 'console.nav.users', group: 'Admin', groupKey: 'console.nav_group.admin' },
  { id: 'rules', label: 'Correlation Rules', labelKey: 'console.nav.rules', group: 'Admin', groupKey: 'console.nav_group.admin' },
  { id: 'audit-logs', label: 'Audit Logs', labelKey: 'console.nav.audit_logs', group: 'Admin', groupKey: 'console.nav_group.admin' },
];

const ROLE_CAPABILITIES = {
  admin: {
    role: 'admin',
    label: 'Administrator',
    labelKey: 'console.role.admin',
    views: ['dashboard', 'topology', 'events', 'alerts', 'telegram', 'devices', 'reports', 'users', 'rules', 'audit-logs'],
    includeRaw: true,
    reopenAlertNew: true,
    alertMutate: true,
    deviceWrite: true,
    telegramRead: true,
    telegramWrite: true,
    'telegram.read': true,
    'telegram.write': true,
    allReports: true,
    allowedReports: ['summary', 'events', 'incidents', 'devices'],
    grafanaLink: true,
    showManagementIp: true,
    showSignificantEvents: true,
    userAdmin: true,
    ruleAdmin: true,
    auditLogs: true,
  },
  analyst: {
    role: 'analyst',
    label: 'Analyst',
    labelKey: 'console.role.analyst',
    views: ['dashboard', 'topology', 'events', 'alerts', 'telegram', 'devices', 'reports'],
    includeRaw: false,
    reopenAlertNew: false,
    alertMutate: true,
    deviceWrite: false,
    telegramRead: true,
    telegramWrite: true,
    'telegram.read': true,
    'telegram.write': true,
    allReports: true,
    allowedReports: ['summary', 'events', 'incidents', 'devices'],
    grafanaLink: true,
    showManagementIp: true,
    showSignificantEvents: true,
    userAdmin: false,
    ruleAdmin: false,
    auditLogs: false,
  },
  viewer: {
    role: 'viewer',
    label: 'Viewer',
    labelKey: 'console.role.viewer',
    views: ['dashboard', 'topology', 'telegram', 'reports'],
    includeRaw: false,
    reopenAlertNew: false,
    alertMutate: false,
    deviceWrite: false,
    telegramRead: true,
    telegramWrite: false,
    'telegram.read': true,
    'telegram.write': false,
    allReports: false,
    allowedReports: ['summary'],
    grafanaLink: true,
    showManagementIp: false,
    showSignificantEvents: false,
    userAdmin: false,
    ruleAdmin: false,
    auditLogs: false,
  },
};

/**
 * Normalize backend and legacy UI role names into canonical /api/v1 roles.
 * @param {string|null|undefined} rawRole
 * @returns {'admin'|'analyst'|'viewer'}
 */
export function normalizeRole(rawRole) {
  const value = String(rawRole || '').trim().toLowerCase();
  if (value === 'admin') return 'admin';
  if (value === 'analyst' || value === 'tier2') return 'analyst';
  return 'viewer';
}

/**
 * Return capability object for a role.
 * @param {string|null|undefined} rawRole
 */
export function getCapabilities(rawRole) {
  return ROLE_CAPABILITIES[normalizeRole(rawRole)];
}

/**
 * Return ordered navigation items permitted for the given role.
 * @param {string|null|undefined} rawRole
 */
export function getVisibleNavItems(rawRole) {
  const caps = getCapabilities(rawRole);
  return NAV_ITEMS.filter((item) => caps.views.includes(item.id));
}

/**
 * Check whether the role can access a console view.
 * @param {string|null|undefined} rawRole
 * @param {string} viewId
 */
export function canAccessView(rawRole, viewId) {
  return getCapabilities(rawRole).views.includes(viewId);
}

/**
 * Check a boolean capability flag for the role.
 * @param {string|null|undefined} rawRole
 * @param {string} capability
 */
export function canPerform(rawRole, capability) {
  return Boolean(getCapabilities(rawRole)[capability]);
}

/**
 * Alias for permission-style capability checks (e.g. can(role, 'telegram.write')).
 * @param {string|null|undefined} rawRole
 * @param {string} permission
 * @returns {boolean}
 */
export function can(rawRole, permission) {
  return canPerform(rawRole, permission);
}

/**
 * Return localized display label for a canonical console role.
 * @param {string|null|undefined} rawRole
 * @returns {string}
 */
export function getRoleLabel(rawRole) {
  const caps = getCapabilities(rawRole);
  return translateConsole(caps.labelKey, null, caps.label);
}

/**
 * Return localized navigation item label.
 * @param {typeof NAV_ITEMS[number]} item
 * @returns {string}
 */
export function getNavItemLabel(item) {
  return translateConsole(item.labelKey, null, item.label);
}

/**
 * Return localized navigation group heading.
 * @param {typeof NAV_ITEMS[number]} item
 * @returns {string}
 */
export function getNavGroupLabel(item) {
  return translateConsole(item.groupKey, null, item.group);
}
