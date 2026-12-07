/**
 * Role-based UI capability mapping for the Network Event Management /api/v1 console.
 * Server authorization remains authoritative; this module controls navigation and affordances.
 */

export const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', group: 'Operations' },
  { id: 'topology', label: 'Topology', group: 'Operations' },
  { id: 'events', label: 'Events', group: 'Operations' },
  { id: 'alerts', label: 'Alerts', group: 'Operations' },
  { id: 'devices', label: 'Devices', group: 'Inventory' },
  { id: 'reports', label: 'Reports', group: 'Reporting' },
  { id: 'users', label: 'Users', group: 'Admin' },
  { id: 'rules', label: 'Correlation Rules', group: 'Admin' },
  { id: 'audit-logs', label: 'Audit Logs', group: 'Admin' },
];

const ROLE_CAPABILITIES = {
  admin: {
    role: 'admin',
    label: 'Administrator',
    views: ['dashboard', 'topology', 'events', 'alerts', 'devices', 'reports', 'users', 'rules', 'audit-logs'],
    includeRaw: true,
    reopenAlertNew: true,
    alertMutate: true,
    deviceWrite: true,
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
    views: ['dashboard', 'topology', 'events', 'alerts', 'devices', 'reports'],
    includeRaw: false,
    reopenAlertNew: false,
    alertMutate: true,
    deviceWrite: false,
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
    views: ['dashboard', 'topology', 'reports'],
    includeRaw: false,
    reopenAlertNew: false,
    alertMutate: false,
    deviceWrite: false,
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
