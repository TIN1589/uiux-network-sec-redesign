/**
 * Main SPA Coordinator for /console (/api/v1 operational UI).
 */

import { createApiClient, createMemoryAuthStore } from './api-client.js';
import { clearEl, el } from './formatters.js';
import { canAccessView, getCapabilities, getVisibleNavItems, normalizeRole } from './rbac.js';
import {
  createAlertsController,
  createDashboardController,
  createEventsController,
  createReportsController,
  createTopologyController,
} from './views-p0.js';
import {
  createAuditLogsController,
  createDevicesController,
  createRulesController,
  createUsersController,
} from './views-p1-p2.js';

const THEME_KEY = 'nem-theme';

function initThemeToggle(btn) {
  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(THEME_KEY, theme);
    const meta = document.getElementById('meta-theme-color');
    if (meta) meta.setAttribute('content', theme === 'dark' ? '#0E0F0C' : '#F3F1EC');
    btn.textContent = theme === 'dark' ? 'Light Mode' : 'Dark Mode';
  }
  const initial = document.documentElement.getAttribute('data-theme') || localStorage.getItem(THEME_KEY) || 'light';
  applyTheme(initial === 'dark' ? 'dark' : 'light');
  btn.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    applyTheme(cur === 'dark' ? 'light' : 'dark');
  });
}

function bootstrap() {
  const metaApi = document.querySelector('meta[name="api-base-url"]');
  const apiBaseUrl = metaApi ? metaApi.getAttribute('content') : 'http://localhost:8000/api/v1';
  const authStore = createMemoryAuthStore();

  const signinView = document.getElementById('v1-signin-view');
  const appShell = document.getElementById('v1-app-shell');
  const loginForm = document.getElementById('v1-login-form');
  const loginUsername = document.getElementById('v1-login-username');
  const loginPassword = document.getElementById('v1-login-password');
  const loginSubmit = document.getElementById('v1-login-submit');
  const loginError = document.getElementById('v1-login-error');
  const loginNotice = document.getElementById('v1-login-notice');
  const errUserEl = document.getElementById('v1-login-err-username');
  const errPassEl = document.getElementById('v1-login-err-password');

  const navList = document.getElementById('v1-nav-list');
  const mainView = document.getElementById('v1-main-view');
  const userBadge = document.getElementById('v1-user-badge');
  const healthPill = document.getElementById('v1-storage-health-pill');
  const globalBanner = document.getElementById('v1-global-banner');
  const globalBannerText = document.getElementById('v1-global-banner-text');
  const bannerRetryBtn = document.getElementById('v1-banner-retry');

  const sidebar = document.getElementById('v1-sidebar');
  const sidebarBackdrop = document.getElementById('v1-sidebar-backdrop');
  const mobileMenuBtn = document.getElementById('v1-mobile-menu-btn');
  const logoutBtn = document.getElementById('v1-logout-btn');
  const themeBtn = document.getElementById('v1-theme-toggle');

  const drawerBackdrop = document.getElementById('v1-drawer-backdrop');
  const drawerTitle = document.getElementById('v1-drawer-title');
  const drawerBody = document.getElementById('v1-drawer-body');
  const drawerClose = document.getElementById('v1-drawer-close');

  let activeView = 'dashboard';
  let countdownTimer = null;

  initThemeToggle(themeBtn);

  function closeSidebar() {
    sidebar.classList.remove('open');
    sidebarBackdrop.classList.remove('open');
  }

  mobileMenuBtn.addEventListener('click', () => {
    sidebar.classList.add('open');
    sidebarBackdrop.classList.add('open');
  });
  sidebarBackdrop.addEventListener('click', closeSidebar);

  function openDrawer(title, initialNode) {
    drawerTitle.textContent = title;
    clearEl(drawerBody);
    if (initialNode) drawerBody.appendChild(initialNode);
    drawerBackdrop.classList.remove('v1-hidden');
  }

  function closeDrawer() {
    drawerBackdrop.classList.add('v1-hidden');
  }

  drawerClose.addEventListener('click', closeDrawer);
  drawerBackdrop.addEventListener('click', (e) => {
    if (e.target === drawerBackdrop) closeDrawer();
  });

  function showBanner(level, message) {
    globalBanner.className = `v1-banner v1-banner--${level === 'error' ? 'error' : level === 'info' ? 'info' : 'warn'}`;
    globalBannerText.textContent = message;
  }

  function hideBanner() {
    globalBanner.classList.add('v1-hidden');
    globalBannerText.textContent = '';
  }

  function setLoginFieldErrors(fieldErrors = {}) {
    if (fieldErrors.username) {
      errUserEl.textContent = fieldErrors.username;
      errUserEl.classList.remove('v1-hidden');
    } else {
      errUserEl.classList.add('v1-hidden');
      errUserEl.textContent = '';
    }
    if (fieldErrors.password) {
      errPassEl.textContent = fieldErrors.password;
      errPassEl.classList.remove('v1-hidden');
    } else {
      errPassEl.classList.add('v1-hidden');
      errPassEl.textContent = '';
    }
  }

  function startRateLimitCountdown(seconds) {
    if (countdownTimer) clearInterval(countdownTimer);
    let remaining = Math.max(1, Number(seconds) || 30);
    loginSubmit.disabled = true;
    loginSubmit.textContent = `Retry in ${remaining}s`;
    countdownTimer = setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        clearInterval(countdownTimer);
        countdownTimer = null;
        loginSubmit.disabled = false;
        loginSubmit.textContent = 'Sign in';
      } else {
        loginSubmit.textContent = `Retry in ${remaining}s`;
      }
    }, 1000);
  }

  function switchToSignIn(reason = null) {
    closeDrawer();
    closeSidebar();
    appShell.classList.add('v1-hidden');
    signinView.classList.remove('v1-hidden');
    if (reason) {
      loginNotice.textContent = reason;
      loginNotice.classList.remove('v1-hidden');
    } else {
      loginNotice.classList.add('v1-hidden');
    }
  }

  const api = createApiClient({
    baseUrl: apiBaseUrl,
    authStore,
    onUnauthorized(err) {
      const reqPart = err.requestId ? ` (X-Request-ID: ${err.requestId})` : '';
      switchToSignIn(`Session expired or revoked.${reqPart}`);
    },
    onForbidden(err) {
      const reqPart = err.requestId ? ` (X-Request-ID: ${err.requestId})` : '';
      showBanner('error', `${err.message}${reqPart}`);
    },
    onDegraded(err) {
      const reqPart = err.requestId ? ` (X-Request-ID: ${err.requestId})` : '';
      showBanner('error', `${err.message}${reqPart}`);
    },
    onRateLimit(seconds) {
      startRateLimitCountdown(seconds);
    },
  });

  async function refreshStorageHealth() {
    try {
      const health = await api.getStorageHealth();
      const status = String(health.status || 'unknown').toLowerCase();
      healthPill.textContent = `Storage: ${status} (Loki: ${health.loki || '?'}, PG: ${health.postgres || '?'})`;
      healthPill.className = `v1-pill ${status === 'ok' || status === 'healthy' ? 'v1-pill--ok' : 'v1-pill--degraded'}`;
      return health;
    } catch (err) {
      healthPill.textContent = `Storage: unavailable (${err.status || 503})`;
      healthPill.className = 'v1-pill v1-pill--down';
      return null;
    }
  }

  function createViewContext() {
    const user = authStore.getUser() || { username: 'anonymous', role: 'viewer' };
    const role = normalizeRole(user.role);
    return {
      api,
      user,
      role,
      caps: getCapabilities(role),
      showBanner,
      hideBanner,
      openDrawer,
      closeDrawer,
      getDrawerBody: () => drawerBody,
      refreshStorageHealth,
    };
  }

  let controllers = null;

  function buildControllers() {
    const ctx = createViewContext();
    return {
      dashboard: createDashboardController(ctx),
      topology: createTopologyController(ctx),
      events: createEventsController(ctx),
      alerts: createAlertsController(ctx),
      reports: createReportsController(ctx),
      devices: createDevicesController(ctx),
      users: createUsersController(ctx),
      rules: createRulesController(ctx),
      'audit-logs': createAuditLogsController(ctx),
    };
  }

  async function navigate(viewId) {
    const user = authStore.getUser();
    if (!user) return switchToSignIn('Please sign in to continue.');
    const target = canAccessView(user.role, viewId) ? viewId : 'dashboard';
    activeView = target;
    closeSidebar();
    renderNav();
    hideBanner();
    const fn = controllers && controllers[target];
    if (fn) await fn(mainView);
  }

  function renderNav() {
    const user = authStore.getUser();
    if (!user) return;
    const items = getVisibleNavItems(user.role);
    clearEl(navList);
    let lastGroup = null;
    for (const item of items) {
      if (item.group !== lastGroup) {
        navList.appendChild(el('div', { className: 'v1-nav-group', text: item.group }));
        lastGroup = item.group;
      }
      navList.appendChild(
        el('button', {
          type: 'button',
          id: `v1-nav-${item.id}`,
          className: `v1-nav-btn ${activeView === item.id ? 'active' : ''}`,
          text: item.label,
          onClick: () => navigate(item.id),
        }),
      );
    }
  }

  async function enterAuthenticatedShell() {
    const user = authStore.getUser();
    const role = normalizeRole(user && user.role);
    userBadge.textContent = `${user ? user.username : 'user'} (${role})`;
    signinView.classList.add('v1-hidden');
    appShell.classList.remove('v1-hidden');
    loginError.classList.add('v1-hidden');
    loginNotice.classList.add('v1-hidden');
    controllers = buildControllers();
    renderNav();
    await navigate(activeView);
  }

  bannerRetryBtn.addEventListener('click', () => navigate(activeView));

  logoutBtn.addEventListener('click', async () => {
    await api.logout();
    controllers = null;
    switchToSignIn('Signed out.');
  });

  loginForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    loginError.classList.add('v1-hidden');
    setLoginFieldErrors({});
    const username = loginUsername.value.trim();
    const password = loginPassword.value;
    loginPassword.value = '';

    try {
      await api.login(username, password);
      activeView = 'dashboard';
      await enterAuthenticatedShell();
    } catch (err) {
      setLoginFieldErrors(err.fieldErrors || {});
      const reqPart = err.requestId ? ` [X-Request-ID: ${err.requestId}]` : '';
      loginError.textContent = `${err.message}${reqPart}`;
      loginError.classList.remove('v1-hidden');
    }
  });
}

if (typeof document !== 'undefined') {
  bootstrap();
}
