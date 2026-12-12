import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const JS_DIR = path.resolve(__dirname, '..');
const CATALOG_PATH = path.join(JS_DIR, 'i18n-catalog.js');
const RUNTIME_PATH = path.join(JS_DIR, 'i18n.js');

function createFakeElement(attrs = {}) {
  const attrMap = new Map(Object.entries(attrs));
  let textContentValue = '';
  let innerHtmlSetCount = 0;

  const element = {
    getAttribute(name) {
      return attrMap.has(name) ? attrMap.get(name) : null;
    },
    setAttribute(name, value) {
      attrMap.set(name, String(value));
    },
    hasAttribute(name) {
      return attrMap.has(name);
    },
    get textContent() {
      return textContentValue;
    },
    set textContent(value) {
      textContentValue = String(value);
    },
    get innerHTML() {
      return textContentValue;
    },
    set innerHTML(_value) {
      innerHtmlSetCount += 1;
      throw new Error('innerHTML must never be assigned by NEMI18n');
    },
    get _innerHtmlSetCount() {
      return innerHtmlSetCount;
    },
  };

  return element;
}

function loadNEMI18n({
  docLang = '',
  storedLang = null,
  protocol = 'http:',
  storageThrows = false,
  elements = [],
} = {}) {
  const store = new Map();
  if (storedLang !== null) {
    store.set('nem-lang', storedLang);
  }

  const localStorage = {
    getItem(key) {
      if (storageThrows) throw new Error('Storage blocked');
      return store.has(key) ? store.get(key) : null;
    },
    setItem(key, value) {
      if (storageThrows) throw new Error('Storage blocked');
      store.set(key, String(value));
    },
  };

  const events = [];
  let reloadCount = 0;

  const document = {
    documentElement: { lang: docLang },
    cookie: '',
    querySelectorAll(selector) {
      if (selector === '[data-i18n]') {
        return elements.filter((el) => el.hasAttribute('data-i18n'));
      }
      if (selector === '[data-i18n-attr]') {
        return elements.filter((el) => el.hasAttribute('data-i18n-attr'));
      }
      return [];
    },
    dispatchEvent(event) {
      events.push({ target: 'document', event });
      return true;
    },
  };

  const location = {
    protocol,
    reload() {
      reloadCount += 1;
    },
  };

  class FakeCustomEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.detail = init.detail;
    }
  }

  const context = {
    document,
    localStorage,
    location,
    CustomEvent: FakeCustomEvent,
    Intl,
    Object,
    String,
    Number,
    Boolean,
  };
  context.window = context;
  context.globalThis = context;
  vm.createContext(context);

  const catalogCode = fs.readFileSync(CATALOG_PATH, 'utf8');
  const runtimeCode = fs.readFileSync(RUNTIME_PATH, 'utf8');
  vm.runInContext(catalogCode, context, { filename: 'i18n-catalog.js' });
  vm.runInContext(runtimeCode, context, { filename: 'i18n.js' });

  return {
    NEMI18n: context.window.NEMI18n,
    catalog: context.window.__NEM_I18N_CATALOG__,
    document,
    store,
    events,
    getReloadCount: () => reloadCount,
  };
}

test('classic scripts expose window.NEMI18n without ES module syntax', () => {
  const catalogSrc = fs.readFileSync(CATALOG_PATH, 'utf8');
  const runtimeSrc = fs.readFileSync(RUNTIME_PATH, 'utf8');
  assert.match(catalogSrc.split('\n')[0], /generated, do not edit/i);
  assert.doesNotMatch(catalogSrc, /^\s*export\b/m);
  assert.doesNotMatch(runtimeSrc, /^\s*export\b/m);
  assert.doesNotMatch(runtimeSrc, /innerHTML/);

  const { NEMI18n } = loadNEMI18n();
  assert.equal(typeof NEMI18n.getLang, 'function');
  assert.equal(typeof NEMI18n.t, 'function');
  assert.equal(typeof NEMI18n.apply, 'function');
  assert.equal(typeof NEMI18n.setLang, 'function');
  assert.equal(typeof NEMI18n.formatNumber, 'function');
});

test('getLang prioritizes documentElement.lang, then localStorage, then en', () => {
  assert.equal(loadNEMI18n({ docLang: 'vi', storedLang: 'en' }).NEMI18n.getLang(), 'vi');
  assert.equal(loadNEMI18n({ docLang: 'fr', storedLang: 'vi' }).NEMI18n.getLang(), 'vi');
  assert.equal(loadNEMI18n({ docLang: '', storedLang: 'vi' }).NEMI18n.getLang(), 'vi');
  assert.equal(loadNEMI18n({ docLang: 'de', storedLang: 'es' }).NEMI18n.getLang(), 'en');
  assert.equal(loadNEMI18n({ docLang: '', storedLang: 'vi', storageThrows: true }).NEMI18n.getLang(), 'en');
});

test('t translates, interpolates params, and preserves missing keys/params', () => {
  const { NEMI18n, catalog } = loadNEMI18n({ docLang: 'vi' });
  assert.equal(NEMI18n.t('nav.overview'), 'Tổng quan');
  assert.equal(NEMI18n.t('__missing.key'), '__missing.key');
  assert.equal(NEMI18n.t('alerts.selected_count', { count: 3 }), 'Đã chọn 3');
  assert.equal(NEMI18n.t('alerts.selected_count'), 'Đã chọn {count}');

  catalog['__en_only.key'] = { en: 'English fallback' };
  assert.equal(NEMI18n.t('__en_only.key'), 'English fallback');

  const enEnv = loadNEMI18n({ docLang: 'en' });
  assert.equal(enEnv.NEMI18n.t('nav.overview'), 'Overview');
});

test('setLang normalizes allowlist, writes cookie/localStorage, dispatches event, and handles reload', () => {
  const httpEnv = loadNEMI18n({ docLang: 'en', protocol: 'http:' });
  assert.equal(httpEnv.NEMI18n.setLang('fr', { reload: false }), 'en');
  assert.equal(httpEnv.NEMI18n.setLang('vi', { reload: false }), 'vi');
  assert.equal(httpEnv.document.documentElement.lang, 'vi');
  assert.equal(httpEnv.store.get('nem-lang'), 'vi');
  assert.match(httpEnv.document.cookie, /nem_lang=vi/);
  assert.match(httpEnv.document.cookie, /Path=\//);
  assert.match(httpEnv.document.cookie, /Max-Age=31536000/);
  assert.match(httpEnv.document.cookie, /SameSite=Lax/);
  assert.doesNotMatch(httpEnv.document.cookie, /;\s*Secure\b/);
  assert.equal(httpEnv.getReloadCount(), 0);
  assert.equal(httpEnv.events.some((e) => e.event.type === 'nem:langchange' && e.event.detail.lang === 'vi'), true);

  // Default reload on https includes Secure attribute and reloads
  const httpsEnv = loadNEMI18n({ docLang: 'en', protocol: 'https:' });
  httpsEnv.NEMI18n.setLang('vi');
  assert.match(httpsEnv.document.cookie, /;\s*Secure\b/);
  assert.equal(httpsEnv.getReloadCount(), 1);

  // Default reload on file: does not reload unless explicitly requested
  const fileEnv = loadNEMI18n({ docLang: 'en', protocol: 'file:' });
  fileEnv.NEMI18n.setLang('vi');
  assert.equal(fileEnv.getReloadCount(), 0);
  fileEnv.NEMI18n.setLang('en', { reload: true });
  assert.equal(fileEnv.getReloadCount(), 1);

  // Storage failures do not break setLang
  const blockedEnv = loadNEMI18n({ docLang: 'en', protocol: 'file:', storageThrows: true });
  assert.equal(blockedEnv.NEMI18n.setLang('vi'), 'vi');
  assert.equal(blockedEnv.document.documentElement.lang, 'vi');
});

test('apply assigns textContent (never innerHTML) and trims data-i18n-attr pairs', () => {
  const textEl = createFakeElement({ 'data-i18n': '__html.literal' });
  const attrEl = createFakeElement({
    'data-i18n-attr': ' placeholder : nav.overview ; ; aria-label : nav.alerts ; title : __missing.title ; ',
  });

  const env = loadNEMI18n({ docLang: 'vi', elements: [textEl, attrEl] });
  env.catalog['__html.literal'] = { en: '<b>x</b>', vi: '<b>x</b>' };

  env.NEMI18n.apply(env.document);
  assert.equal(textEl.textContent, '<b>x</b>');
  assert.equal(textEl._innerHtmlSetCount, 0);
  assert.equal(attrEl.getAttribute('placeholder'), 'Tổng quan');
  assert.equal(attrEl.getAttribute('aria-label'), 'Cảnh báo');
  assert.equal(attrEl.getAttribute('title'), '__missing.title');
});

test('formatNumber formats with vi-VN or en-US based on active language', () => {
  const viEnv = loadNEMI18n({ docLang: 'vi' });
  const enEnv = loadNEMI18n({ docLang: 'en' });
  assert.equal(viEnv.NEMI18n.formatNumber(1234.5), new Intl.NumberFormat('vi-VN').format(1234.5));
  assert.equal(enEnv.NEMI18n.formatNumber(1234.5), new Intl.NumberFormat('en-US').format(1234.5));
});

test('dashboard JS catalog keys resolve in both en and vi', () => {
  const enEnv = loadNEMI18n({ docLang: 'en' });
  const viEnv = loadNEMI18n({ docLang: 'vi' });

  // Scenario delta and editor labels
  assert.equal(enEnv.NEMI18n.t('scenarios.delta.within_target'), 'Within target');
  assert.equal(viEnv.NEMI18n.t('scenarios.delta.within_target'), 'Đạt mục tiêu');
  assert.equal(enEnv.NEMI18n.t('scenarios.delta.exceeded'), 'Exceeded 5s');
  assert.equal(viEnv.NEMI18n.t('scenarios.delta.exceeded'), 'Vượt ngưỡng 5s');
  assert.equal(enEnv.NEMI18n.t('scenarios.form.edit_heading', { code: 'T1046' }), 'Edit test (T1046)');
  assert.equal(viEnv.NEMI18n.t('scenarios.form.edit_heading', { code: 'T1046' }), 'Chỉnh sửa kiểm thử (T1046)');
  assert.equal(enEnv.NEMI18n.t('scenarios.form.update_test'), 'Update test');
  assert.equal(viEnv.NEMI18n.t('scenarios.form.update_test'), 'Cập nhật kiểm thử');

  // Role labels
  assert.equal(enEnv.NEMI18n.t('role.admin'), 'SecOps Admin');
  assert.equal(viEnv.NEMI18n.t('role.admin'), 'Quản trị SecOps');
  assert.equal(enEnv.NEMI18n.t('role.tier2'), 'Tier-2 Analyst');
  assert.equal(viEnv.NEMI18n.t('role.tier2'), 'Chuyên viên phân tích Tier-2');
  assert.equal(enEnv.NEMI18n.t('role.tier1'), 'Tier-1 Responder');
  assert.equal(viEnv.NEMI18n.t('role.tier1'), 'Ứng cứu viên Tier-1');

  // Topbar live pill and auto-refresh controls
  assert.equal(enEnv.NEMI18n.t('topbar.auto_on'), 'Auto: ON');
  assert.equal(viEnv.NEMI18n.t('topbar.auto_on'), 'Tự động: BẬT');
  assert.equal(enEnv.NEMI18n.t('topbar.auto_off'), 'Auto: OFF');
  assert.equal(viEnv.NEMI18n.t('topbar.auto_off'), 'Tự động: TẮT');
  assert.equal(enEnv.NEMI18n.t('topbar.paused'), 'Paused');
  assert.equal(viEnv.NEMI18n.t('topbar.paused'), 'Tạm dừng');
  assert.equal(enEnv.NEMI18n.t('toast.autorefresh_enabled'), 'Live auto-refresh enabled');
  assert.equal(viEnv.NEMI18n.t('toast.autorefresh_enabled'), 'Đã bật tự động làm mới trực tiếp');
  assert.equal(enEnv.NEMI18n.t('toast.autorefresh_paused'), 'Live auto-refresh paused');
  assert.equal(viEnv.NEMI18n.t('toast.autorefresh_paused'), 'Đã tạm dừng tự động làm mới trực tiếp');
  assert.equal(enEnv.NEMI18n.t('toast.network_error'), 'Network error: could not fetch monitoring data');
  assert.equal(viEnv.NEMI18n.t('toast.network_error'), 'Lỗi mạng: không thể tải dữ liệu giám sát');

  // Chart labels and tooltips
  assert.equal(enEnv.NEMI18n.t('charts.donut.tooltip_alerts', { count: 4, pct: 50 }), '4 alerts (50%)');
  assert.equal(viEnv.NEMI18n.t('charts.donut.tooltip_alerts', { count: 4, pct: 50 }), '4 cảnh báo (50%)');
  assert.equal(enEnv.NEMI18n.t('charts.axis.24h_ago'), '24h ago');
  assert.equal(viEnv.NEMI18n.t('charts.axis.24h_ago'), '24 giờ trước');
  assert.equal(enEnv.NEMI18n.t('charts.axis.now'), 'now');
  assert.equal(viEnv.NEMI18n.t('charts.axis.now'), 'hiện tại');
  assert.equal(enEnv.NEMI18n.t('charts.tooltip.past_hour'), 'Past Hour');
  assert.equal(viEnv.NEMI18n.t('charts.tooltip.past_hour'), 'Giờ vừa qua');
});

function createDomStub({ lang = 'en' } = {}) {
  const elementsById = new Map();
  const docListeners = new Map();
  const winListeners = new Map();

  function makeNode(tagName = 'div', id = '') {
    let textVal = '';
    let innerHtmlSets = 0;
    const attrs = new Map();
    const classes = new Set();
    const children = [];
    const node = {
      tagName: tagName.toUpperCase(),
      id,
      style: {},
      dataset: {},
      children,
      classList: {
        add(...names) { names.forEach((n) => classes.add(n)); },
        remove(...names) { names.forEach((n) => classes.delete(n)); },
        toggle(name, force) {
          if (force === undefined) {
            if (classes.has(name)) { classes.delete(name); return false; }
            classes.add(name); return true;
          }
          if (force) classes.add(name);
          else classes.delete(name);
          return Boolean(force);
        },
        contains(name) { return classes.has(name); },
      },
      get className() { return Array.from(classes).join(' '); },
      set className(val) {
        classes.clear();
        String(val || '').split(/\s+/).filter(Boolean).forEach((c) => classes.add(c));
      },
      get textContent() {
        if (children.length === 0) return textVal;
        return children.map((c) => (c.nodeType === 3 ? c.data : c.textContent)).join('');
      },
      set textContent(val) {
        children.length = 0;
        textVal = String(val ?? '');
      },
      get innerHTML() { return node.textContent; },
      set innerHTML(_val) {
        innerHtmlSets += 1;
        throw new Error('innerHTML must never be assigned by dashboard JS');
      },
      get _innerHtmlSetCount() { return innerHtmlSets; },
      setAttribute(name, value) { attrs.set(name, String(value)); },
      getAttribute(name) { return attrs.has(name) ? attrs.get(name) : null; },
      removeAttribute(name) { attrs.delete(name); },
      appendChild(child) { children.push(child); return child; },
      closest() { return null; },
      querySelector() { return null; },
      querySelectorAll() { return []; },
      addEventListener() {},
      remove() {},
    };
    if (id) elementsById.set(id, node);
    return node;
  }

  const body = makeNode('body');
  const document = {
    cookie: '',
    documentElement: {
      lang,
      style: {},
      getAttribute(name) { return name === 'data-theme' ? 'light' : null; },
      setAttribute() {},
    },
    body,
    createElement(tag) { return makeNode(tag); },
    createTextNode(data) { return { nodeType: 3, data: String(data) }; },
    getElementById(id) { return elementsById.get(id) || null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      for (const fn of docListeners.get(evt.type) || []) fn(evt);
      return true;
    },
  };

  return { makeNode, document, winListeners, elementsById };
}

test('toast.js never assigns innerHTML and renders literal textContent', async () => {
  const toastSrc = fs.readFileSync(path.join(JS_DIR, 'toast.js'), 'utf8');
  assert.doesNotMatch(toastSrc, /\.innerHTML\s*=/);

  const stub = createDomStub();
  const stack = stub.makeNode('div', 'toast-stack');
  const prevWindow = globalThis.window;
  const prevDoc = globalThis.document;
  const prevSetTimeout = globalThis.setTimeout;

  globalThis.document = stub.document;
  globalThis.window = { document: stub.document };
  globalThis.setTimeout = () => 0;

  try {
    const { showToast } = await import(`../toast.js?t=${Date.now()}`);
    showToast('dark', '<img src=x onerror=alert(1)>');
    assert.equal(stack.children.length, 1);
    const toastEl = stack.children[0];
    assert.equal(toastEl._innerHtmlSetCount, 0);
    assert.equal(toastEl.children[1].textContent, '<img src=x onerror=alert(1)>');
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDoc;
    globalThis.setTimeout = prevSetTimeout;
  }
});

test('charts.js translates axis/tooltip labels in vi while preserving severity names', async () => {
  const chartsSrc = fs.readFileSync(path.join(JS_DIR, 'charts.js'), 'utf8');
  assert.doesNotMatch(chartsSrc, /\.innerHTML\s*=/);

  const stub = createDomStub({ lang: 'vi' });
  const donutCanvas = stub.makeNode('canvas', 'severityDonutChart');
  const barCanvas = stub.makeNode('canvas', 'hourlyBarChart');
  const donutTotalEl = stub.makeNode('span', 'ov-donut-total');
  const tabOverview = stub.makeNode('section', 'tab-overview');
  tabOverview.setAttribute('data-window', '24h');
  stub.makeNode('div', 'ov-kpi-crit').textContent = '2';
  stub.makeNode('div', 'ov-kpi-high').textContent = '4';
  stub.makeNode('div', 'ov-kpi-med').textContent = '1';
  stub.makeNode('div', 'ov-kpi-low').textContent = '1';
  stub.makeNode('div', 'ov-kpi-total').textContent = '8';

  const { NEMI18n } = loadNEMI18n({ docLang: 'vi' });
  const createdCharts = [];
  class FakeChart {
    static defaults = {};
    constructor(canvas, config) {
      this.canvas = canvas;
      this.config = config;
      createdCharts.push(this);
    }
    destroy() {}
  }

  const prevWindow = globalThis.window;
  const prevDoc = globalThis.document;
  const prevChart = globalThis.Chart;

  globalThis.document = stub.document;
  globalThis.Chart = FakeChart;
  globalThis.window = {
    NEMI18n,
    devicePixelRatio: 1,
    innerWidth: 1440,
    addEventListener() {},
  };

  try {
    const { initOverviewCharts, destroyOverviewCharts } = await import(`../charts.js?t=${Date.now()}`);
    initOverviewCharts();
    const donut = createdCharts.find((c) => c.canvas === donutCanvas);
    const bar = createdCharts.find((c) => c.canvas === barCanvas);
    assert.ok(donut);
    assert.ok(bar);
    assert.deepEqual(donut.config.data.labels, ['Critical', 'High', 'Medium', 'Low']);
    assert.deepEqual(
      bar.config.data.datasets.map((d) => d.label),
      ['Critical', 'High', 'Medium', 'Low'],
    );
    assert.equal(donutTotalEl.textContent, '8');
    assert.equal(
      donut.config.options.plugins.tooltip.callbacks.label({ raw: 2 }),
      ' 2 cảnh báo (25%)',
    );
    assert.equal(bar.config.data.labels[0], '24 giờ trước');
    assert.equal(bar.config.data.labels[12], '12 giờ');
    assert.equal(bar.config.data.labels[23], 'hiện tại');
    assert.equal(bar.config.options.plugins.tooltip.callbacks.title([{ dataIndex: 23 }]), 'Giờ vừa qua');
    assert.equal(bar.config.options.plugins.tooltip.callbacks.title([{ dataIndex: 21 }]), '3 giờ trước');
    destroyOverviewCharts();
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDoc;
    globalThis.Chart = prevChart;
  }
});

test('app.js updates bulk bar, live pill, auto-refresh, and role labels in vi without innerHTML', async () => {
  const appSrc = fs.readFileSync(path.join(JS_DIR, 'app.js'), 'utf8');
  assert.doesNotMatch(appSrc, /\.innerHTML\s*=/);

  const stub = createDomStub({ lang: 'vi' });
  const { NEMI18n } = loadNEMI18n({ docLang: 'vi' });

  const bulkBar = stub.makeNode('div', 'bulk-action-bar');
  const bulkCountText = stub.makeNode('span', 'bulk-count-text');
  const autoBtn = stub.makeNode('button', 'btn-autorefresh');
  const autoLabel = stub.makeNode('span', 'autorefresh-label');
  const liveDot = stub.makeNode('span', 'live-status-dot');
  const liveText = stub.makeNode('span', 'live-status-text');
  const toastStack = stub.makeNode('div', 'toast-stack');

  const prevWindow = globalThis.window;
  const prevDoc = globalThis.document;
  const prevSetInterval = globalThis.setInterval;
  const prevSetTimeout = globalThis.setTimeout;
  const prevNavigator = globalThis.navigator;
  const prevSessionStorage = globalThis.sessionStorage;

  globalThis.document = stub.document;
  globalThis.setInterval = () => 0;
  globalThis.setTimeout = () => 0;
  Object.defineProperty(globalThis, 'navigator', { value: {}, configurable: true });
  globalThis.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
  globalThis.window = {
    NEMI18n,
    location: { protocol: 'file:', pathname: '/', search: '', hash: '' },
    addEventListener() {},
    dispatchEvent() {},
    innerWidth: 1440,
    innerHeight: 900,
  };

  try {
    const appMod = await import(`../app.js?t=${Date.now()}`);
    appMod.state.selectedAlertIds.add('EVT-1');
    appMod.state.selectedAlertIds.add('EVT-2');
    appMod.syncBulkBar();
    assert.equal(bulkBar.classList.contains('hidden'), false);
    assert.equal(bulkCountText.textContent, 'Đã chọn 2');

    // Toggle Auto-Refresh OFF -> Paused
    appMod.state.autoRefreshOn = true;
    appMod.toggleAutoRefresh();
    assert.equal(autoBtn.getAttribute('aria-pressed'), 'false');
    assert.equal(autoLabel.textContent, 'Tự động: TẮT');
    assert.equal(liveDot.className, 'status-dot dot-paused');
    assert.equal(liveText._innerHtmlSetCount, 0);
    assert.equal(liveText.textContent, 'Tạm dừng · GMT+7');

    // Toggle Auto-Refresh ON -> Live
    appMod.toggleAutoRefresh();
    assert.equal(autoLabel.textContent, 'Tự động: BẬT');
    assert.equal(liveText._innerHtmlSetCount, 0);
    assert.equal(liveText.textContent, 'Trực tiếp · 1s trước · GMT+7');

    // Switch role in standalone file: mode -> Vietnamese role label toast
    appMod.switchRole('tier2');
    const lastToast = toastStack.children[toastStack.children.length - 1];
    assert.equal(lastToast.textContent, 'Vai trò hiện tại: Chuyên viên phân tích Tier-2');
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDoc;
    globalThis.setInterval = prevSetInterval;
    globalThis.setTimeout = prevSetTimeout;
    if (prevNavigator === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, 'navigator', { value: prevNavigator, configurable: true });
    globalThis.sessionStorage = prevSessionStorage;
  }
});

test('app.js submitSignInForm displays Vietnamese auth.err_invalid_credentials instead of English data.error', async () => {
  const stub = createDomStub({ lang: 'vi' });
  const { NEMI18n } = loadNEMI18n({ docLang: 'vi' });

  const userInput = stub.makeNode('input', 'signin-user');
  userInput.value = 'admin';
  const pwdInput = stub.makeNode('input', 'signin-pwd');
  pwdInput.value = 'wrongpass';
  const csrfInput = stub.makeNode('input', 'signin-csrf');
  csrfInput.value = 'csrf-token-1';
  const errBanner = stub.makeNode('div', 'signin-err-banner');
  errBanner.classList.add('hidden');

  const prevWindow = globalThis.window;
  const prevDoc = globalThis.document;
  const prevSetInterval = globalThis.setInterval;
  const prevSetTimeout = globalThis.setTimeout;
  const prevNavigator = globalThis.navigator;
  const prevSessionStorage = globalThis.sessionStorage;
  const prevFetch = globalThis.fetch;
  const prevFormData = globalThis.FormData;

  globalThis.document = stub.document;
  globalThis.setInterval = () => 0;
  globalThis.setTimeout = () => 0;
  Object.defineProperty(globalThis, 'navigator', { value: {}, configurable: true });
  globalThis.sessionStorage = { getItem: () => null, setItem() {}, removeItem() {} };
  globalThis.FormData = class FakeFormData {
    constructor() { this.fields = []; }
    append(k, v) { this.fields.push([k, v]); }
  };
  globalThis.fetch = async () => ({
    ok: false,
    status: 401,
    async json() {
      return { success: false, error: 'Invalid username or password' };
    },
  });
  globalThis.window = {
    NEMI18n,
    location: { protocol: 'http:', pathname: '/', search: '', hash: '' },
    addEventListener() {},
    dispatchEvent() {},
    innerWidth: 1440,
    innerHeight: 900,
  };

  try {
    const appMod = await import(`../app.js?t=${Date.now()}`);
    await appMod.submitSignInForm({ preventDefault() {} });
    assert.equal(errBanner.classList.contains('hidden'), false);
    assert.equal(errBanner._innerHtmlSetCount, 0);
    assert.equal(errBanner.textContent, 'Tên đăng nhập hoặc mật khẩu không đúng');
    assert.notEqual(errBanner.textContent, 'Invalid username or password');
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDoc;
    globalThis.setInterval = prevSetInterval;
    globalThis.setTimeout = prevSetTimeout;
    if (prevNavigator === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, 'navigator', { value: prevNavigator, configurable: true });
    globalThis.sessionStorage = prevSessionStorage;
    globalThis.fetch = prevFetch;
    globalThis.FormData = prevFormData;
  }
});
