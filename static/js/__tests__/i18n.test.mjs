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
