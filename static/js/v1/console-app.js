/**
 * Main SPA Coordinator for /console (/api/v1 operational UI).
 */

import { createApiClient, createMemoryAuthStore } from './api-client.js';
import {
  clearEl,
  el,
  formatApiErrorMessage,
  formatErrorWithRequestId,
  formatNumber,
  getConsoleLang,
  translateConsole,
} from './formatters.js';
import {
  can,
  canAccessView,
  getCapabilities,
  getNavGroupLabel,
  getNavItemLabel,
  getRoleLabel,
  getVisibleNavItems,
  normalizeRole,
} from './rbac.js';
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
  createTelegramController,
  createUsersController,
} from './views-p1-p2.js';

const THEME_KEY = 'nem-theme';

function initThemeToggle(btn) {
  function syncThemeLabel() {
    const cur = document.documentElement.getAttribute('data-theme');
    btn.textContent = cur === 'dark'
      ? translateConsole('console.theme.light', null, 'Light Mode')
      : translateConsole('console.theme.dark', null, 'Dark Mode');
  }
  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem(THEME_KEY, theme);
    const meta = document.getElementById('meta-theme-color');
    if (meta) meta.setAttribute('content', theme === 'dark' ? '#0E0F0C' : '#F3F1EC');
    syncThemeLabel();
  }
  const initial = document.documentElement.getAttribute('data-theme') || localStorage.getItem(THEME_KEY) || 'light';
  applyTheme(initial === 'dark' ? 'dark' : 'light');
  btn.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    applyTheme(cur === 'dark' ? 'light' : 'dark');
  });
  return syncThemeLabel;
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
  const langBtn = document.getElementById('v1-lang-toggle');

  const drawerBackdrop = document.getElementById('v1-drawer-backdrop');
  const drawerTitle = document.getElementById('v1-drawer-title');
  const drawerBody = document.getElementById('v1-drawer-body');
  const drawerClose = document.getElementById('v1-drawer-close');

  let activeView = 'dashboard';
  let pendingAlertDeepLink = null;
  try {
    const initialParams = new URLSearchParams(window.location.search || '');
    const rawAlertParam = (initialParams.get('alert') || '').trim();
    if (rawAlertParam) pendingAlertDeepLink = rawAlertParam;
  } catch {
    pendingAlertDeepLink = null;
  }
  let countdownTimer = null;
  let countdownRemaining = 0;
  let lastHealthState = { kind: 'checking', health: null, status: null };

  const syncThemeLabel = initThemeToggle(themeBtn);

  function syncLangToggle() {
    if (!langBtn) return;
    const lang = getConsoleLang();
    langBtn.textContent = lang === 'vi' ? 'EN' : 'VI';
    const label = translateConsole('lang.switch_to', null, lang === 'vi' ? 'Switch to English' : 'Switch to Tiếng Việt');
    langBtn.setAttribute('aria-label', label);
    langBtn.setAttribute('title', label);
  }

  function applyShellI18n() {
    if (typeof window !== 'undefined' && window.NEMI18n && typeof window.NEMI18n.apply === 'function') {
      window.NEMI18n.apply(document);
    }
    document.title = translateConsole('console.page_title', null, 'Network Monitoring Dashboard – Network Event Management');
    syncLangToggle();
    syncThemeLabel();
  }

  function renderStorageHealthPill() {
    if (lastHealthState.kind === 'ok' && lastHealthState.health) {
      const h = lastHealthState.health;
      const status = String(h.status || 'unknown').toLowerCase();
      healthPill.textContent = translateConsole(
        'console.topbar.storage_status',
        { status, loki: h.loki || '?', postgres: h.postgres || '?' },
        `Storage: ${status} (Loki: ${h.loki || '?'}, PG: ${h.postgres || '?'})`,
      );
      healthPill.className = `v1-pill ${status === 'ok' ? 'v1-pill--ok' : 'v1-pill--degraded'}`;
    } else if (lastHealthState.kind === 'error') {
      healthPill.textContent = translateConsole(
        'console.topbar.storage_unavailable',
        { status: lastHealthState.status || 503 },
        `Storage: unavailable (${lastHealthState.status || 503})`,
      );
      healthPill.className = 'v1-pill v1-pill--down';
    } else {
      healthPill.textContent = translateConsole('console.topbar.storage_checking', null, 'Storage: checking…');
    }
  }

  function renderUserBadge() {
    const user = authStore.getUser();
    if (!user) return;
    const role = normalizeRole(user.role);
    userBadge.textContent = `${user.username || 'user'} (${getRoleLabel(role)})`;
  }

  applyShellI18n();
  renderStorageHealthPill();

  if (langBtn) {
    langBtn.addEventListener('click', () => {
      if (typeof window !== 'undefined' && window.NEMI18n && typeof window.NEMI18n.setLang === 'function') {
        const next = getConsoleLang() === 'vi' ? 'en' : 'vi';
        // Never reload on /console because the Bearer JWT lives strictly in closure RAM.
        window.NEMI18n.setLang(next, { reload: false });
      }
    });
  }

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
    countdownRemaining = Math.max(1, Number(seconds) || 30);
    loginSubmit.disabled = true;
    loginSubmit.textContent = translateConsole(
      'console.signin.retry_in',
      { seconds: countdownRemaining },
      `Retry in ${countdownRemaining}s`,
    );
    countdownTimer = setInterval(() => {
      countdownRemaining -= 1;
      if (countdownRemaining <= 0) {
        clearInterval(countdownTimer);
        countdownTimer = null;
        countdownRemaining = 0;
        loginSubmit.disabled = false;
        loginSubmit.textContent = translateConsole('console.signin.submit', null, 'Sign in');
      } else {
        loginSubmit.textContent = translateConsole(
          'console.signin.retry_in',
          { seconds: countdownRemaining },
          `Retry in ${countdownRemaining}s`,
        );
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
      switchToSignIn(formatErrorWithRequestId(err));
    },
    onForbidden(err) {
      showBanner('error', formatErrorWithRequestId(err));
    },
    onDegraded(err) {
      showBanner('error', formatErrorWithRequestId(err));
    },
    onRateLimit(seconds) {
      startRateLimitCountdown(seconds);
    },
  });

  async function refreshStorageHealth() {
    try {
      const health = await api.getStorageHealth();
      lastHealthState = { kind: 'ok', health, status: 200 };
      renderStorageHealthPill();
      return health;
    } catch (err) {
      lastHealthState = { kind: 'error', health: null, status: err && err.status ? err.status : 503 };
      renderStorageHealthPill();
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
      can: (permission) => can(role, permission),
      t: translateConsole,
      getLang: getConsoleLang,
      formatNumber,
      showBanner,
      hideBanner,
      openDrawer,
      closeDrawer,
      getDrawerBody: () => drawerBody,
      openAlertDrawer: (alertId) => (
        controllers && controllers.alerts && typeof controllers.alerts.openAlertDrawer === 'function'
          ? controllers.alerts.openAlertDrawer(alertId)
          : undefined
      ),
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
      telegram: createTelegramController(ctx),
      reports: createReportsController(ctx),
      devices: createDevicesController(ctx),
      users: createUsersController(ctx),
      rules: createRulesController(ctx),
      'audit-logs': createAuditLogsController(ctx),
    };
  }

  async function navigate(viewId) {
    const user = authStore.getUser();
    if (!user) return switchToSignIn(translateConsole('console.signin.prompt', null, 'Please sign in to continue.'));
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
        navList.appendChild(el('div', { className: 'v1-nav-group', text: getNavGroupLabel(item) }));
        lastGroup = item.group;
      }
      navList.appendChild(
        el('button', {
          type: 'button',
          id: `v1-nav-${item.id}`,
          className: `v1-nav-btn ${activeView === item.id ? 'active' : ''}`,
          text: getNavItemLabel(item),
          onClick: () => navigate(item.id),
        }),
      );
    }
  }

  async function consumePendingAlertDeepLink() {
    if (!pendingAlertDeepLink) return;
    const alertId = pendingAlertDeepLink;
    pendingAlertDeepLink = null;
    try {
      const url = new URL(window.location.href);
      if (url.searchParams.has('alert')) {
        url.searchParams.delete('alert');
        window.history.replaceState(null, '', `${url.pathname}${url.search}${url.hash}`);
      }
    } catch {
      // Ignore history mutation errors in non-standard browsing contexts.
    }
    if (controllers && controllers.alerts && typeof controllers.alerts.openAlertDrawer === 'function') {
      await controllers.alerts.openAlertDrawer(alertId);
    }
  }

  async function enterAuthenticatedShell() {
    renderUserBadge();
    signinView.classList.add('v1-hidden');
    appShell.classList.remove('v1-hidden');
    loginError.classList.add('v1-hidden');
    loginNotice.classList.add('v1-hidden');
    controllers = buildControllers();
    const user = authStore.getUser();
    if (pendingAlertDeepLink && user && canAccessView(user.role, 'alerts')) {
      activeView = 'alerts';
    }
    renderNav();
    await navigate(activeView);
    await consumePendingAlertDeepLink();
  }

  document.addEventListener('nem:langchange', () => {
    applyShellI18n();
    renderStorageHealthPill();
    if (countdownTimer && countdownRemaining > 0) {
      loginSubmit.textContent = translateConsole(
        'console.signin.retry_in',
        { seconds: countdownRemaining },
        `Retry in ${countdownRemaining}s`,
      );
    }
    if (authStore.isAuthenticated()) {
      renderUserBadge();
      renderNav();
      if (controllers && controllers[activeView]) {
        void controllers[activeView](mainView);
      }
    }
  });

  bannerRetryBtn.addEventListener('click', () => navigate(activeView));

  logoutBtn.addEventListener('click', async () => {
    await api.logout();
    controllers = null;
    switchToSignIn(translateConsole('console.signin.signed_out', null, 'Signed out.'));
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
      loginError.textContent = `${formatApiErrorMessage(err, { isLogin: true })}${reqPart}`;
      loginError.classList.remove('v1-hidden');
    }
  });

  if (authStore.isAuthenticated()) {
    void enterAuthenticatedShell();
  }
}

if (typeof document !== 'undefined') {
  bootstrap();
}
