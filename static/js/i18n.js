/**
 * Bilingual VI/EN runtime helper (window.NEMI18n).
 *
 * Loaded as a classic IIFE so both SSR Jinja templates and the standalone
 * file:// preview can resolve translations without a bundler. Translated
 * strings are written strictly via textContent or setAttribute to prevent XSS.
 */
(function initNemI18n(global) {
  'use strict';

  const SUPPORTED_LANGS = ['en', 'vi'];
  const DEFAULT_LANG = 'en';
  const COOKIE_NAME = 'nem_lang';
  const STORAGE_KEY = 'nem-lang';
  const COOKIE_MAX_AGE_SECONDS = 31536000;
  const PARAM_RE = /\{(\w+)\}/g;

  function getDocument() {
    if (typeof document !== 'undefined') return document;
    return global.document || null;
  }

  function getLocation() {
    if (typeof location !== 'undefined') return location;
    return global.location || null;
  }

  function getStorage() {
    try {
      if (typeof localStorage !== 'undefined') return localStorage;
      return global.localStorage || null;
    } catch (_err) {
      // Blocked storage in restricted browser contexts must not break UI rendering.
      return null;
    }
  }

  function getCustomEventCtor() {
    if (typeof CustomEvent === 'function') return CustomEvent;
    if (typeof global.CustomEvent === 'function') return global.CustomEvent;
    return null;
  }

  function getCatalog() {
    return global.__NEM_I18N_CATALOG__ || globalThis.__NEM_I18N_CATALOG__ || {};
  }

  function isSupported(lang) {
    return SUPPORTED_LANGS.indexOf(lang) !== -1;
  }

  function normalizeLang(value) {
    if (typeof value === 'string') {
      const cleaned = value.trim().toLowerCase();
      if (isSupported(cleaned)) return cleaned;
    }
    return DEFAULT_LANG;
  }

  function readStorageLang() {
    const storage = getStorage();
    if (!storage) return null;
    try {
      if (typeof storage.getItem === 'function') {
        return storage.getItem(STORAGE_KEY);
      }
      return storage[STORAGE_KEY];
    } catch (_err) {
      return null;
    }
  }

  function writeStorageLang(lang) {
    const storage = getStorage();
    if (!storage) return;
    try {
      if (typeof storage.setItem === 'function') {
        storage.setItem(STORAGE_KEY, lang);
      } else {
        storage[STORAGE_KEY] = lang;
      }
    } catch (_err) {
      // Ignore storage quota or sandbox errors; cookie and <html lang> remain active.
    }
  }

  function getLang() {
    const doc = getDocument();
    if (doc && doc.documentElement && typeof doc.documentElement.lang === 'string') {
      const docLang = doc.documentElement.lang.trim().toLowerCase();
      if (isSupported(docLang)) return docLang;
    }
    const stored = readStorageLang();
    if (typeof stored === 'string') {
      const storedLang = stored.trim().toLowerCase();
      if (isSupported(storedLang)) return storedLang;
    }
    return DEFAULT_LANG;
  }

  function t(key, params) {
    const k = String(key);
    const lang = getLang();
    const catalog = getCatalog();
    const entry = catalog && Object.prototype.hasOwnProperty.call(catalog, k) ? catalog[k] : null;
    let template = k;
    if (entry && typeof entry === 'object') {
      template = entry[lang] || entry.en || k;
    }
    template = String(template);

    if (!params || typeof params !== 'object') {
      return template;
    }
    return template.replace(PARAM_RE, (match, name) => {
      if (
        Object.prototype.hasOwnProperty.call(params, name) &&
        params[name] !== undefined &&
        params[name] !== null
      ) {
        return String(params[name]);
      }
      return match;
    });
  }

  function applyDataText(el) {
    const textKey = el.getAttribute('data-i18n');
    if (textKey && textKey.trim()) {
      el.textContent = t(textKey.trim());
    }
  }

  function applyDataAttrs(el) {
    const attrSpec = el.getAttribute('data-i18n-attr');
    if (!attrSpec) return;
    const pairs = attrSpec.split(';');
    for (let i = 0; i < pairs.length; i += 1) {
      const entry = pairs[i].trim();
      if (!entry) continue;
      const sepIndex = entry.indexOf(':');
      if (sepIndex <= 0) continue;
      const attrName = entry.slice(0, sepIndex).trim();
      const key = entry.slice(sepIndex + 1).trim();
      if (!attrName || !key) continue;
      el.setAttribute(attrName, t(key));
    }
  }

  function apply(root) {
    const container = root || getDocument();
    if (!container) return;

    if (typeof container.hasAttribute === 'function') {
      if (container.hasAttribute('data-i18n')) applyDataText(container);
      if (container.hasAttribute('data-i18n-attr')) applyDataAttrs(container);
    }

    if (typeof container.querySelectorAll !== 'function') return;
    const textNodes = container.querySelectorAll('[data-i18n]');
    for (let i = 0; i < textNodes.length; i += 1) {
      applyDataText(textNodes[i]);
    }

    const attrNodes = container.querySelectorAll('[data-i18n-attr]');
    for (let i = 0; i < attrNodes.length; i += 1) {
      applyDataAttrs(attrNodes[i]);
    }
  }

  function setLang(lang, opts) {
    const normalized = normalizeLang(lang);
    const doc = getDocument();
    const loc = getLocation();
    const isHttps = Boolean(loc && loc.protocol === 'https:');

    if (doc) {
      let cookieValue =
        COOKIE_NAME +
        '=' +
        normalized +
        '; Path=/; Max-Age=' +
        COOKIE_MAX_AGE_SECONDS +
        '; SameSite=Lax';
      if (isHttps) {
        cookieValue += '; Secure';
      }
      try {
        doc.cookie = cookieValue;
      } catch (_err) {
        // Ignore restricted cookie contexts (e.g. sandboxed frames).
      }
      if (doc.documentElement) {
        doc.documentElement.lang = normalized;
      }
    }

    writeStorageLang(normalized);

    const EventCtor = getCustomEventCtor();
    if (EventCtor) {
      if (doc && typeof doc.dispatchEvent === 'function') {
        doc.dispatchEvent(new EventCtor('nem:langchange', { detail: { lang: normalized } }));
      }
      if (global && global !== doc && typeof global.dispatchEvent === 'function') {
        global.dispatchEvent(new EventCtor('nem:langchange', { detail: { lang: normalized } }));
      }
    }

    const shouldReload =
      opts && typeof opts.reload === 'boolean'
        ? opts.reload
        : Boolean(loc && loc.protocol !== 'file:');
    if (shouldReload && loc && typeof loc.reload === 'function') {
      loc.reload();
    }

    return normalized;
  }

  function formatNumber(n) {
    const num = Number(n);
    if (Number.isNaN(num)) return String(n);
    const locale = getLang() === 'vi' ? 'vi-VN' : 'en-US';
    if (typeof Intl !== 'undefined' && typeof Intl.NumberFormat === 'function') {
      return new Intl.NumberFormat(locale).format(num);
    }
    return String(num);
  }

  global.NEMI18n = Object.freeze({
    getLang,
    t,
    apply,
    setLang,
    formatNumber,
  });
}(typeof window !== 'undefined' ? window : globalThis));
