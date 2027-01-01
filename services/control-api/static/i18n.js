/* Katman · shell boot: i18n, theme and the preference cache.
 *
 * Loaded synchronously in <head> (before app.js and before first paint), so
 * the cached theme is applied without a light flash and t() exists for every
 * later script. No network here except the optional dictionary script.
 *
 * i18n (gettext style, docs/i18n.md):
 *   t('Türkçe kaynak metin', {ad: x})  -> translated text, {ad} placeholders
 *                                         filled; callers still esc() it.
 *   tn('{n} site', '{n} site', n)      -> singular/plural form, {n} filled.
 *   N_('metin')                         -> marker only (returns the text);
 *                                         lets the extractor see strings
 *                                         translated later with t(value).
 *   Turkish is the source language: no dictionary, t() is an identity call.
 *   Other languages register a Turkish->target map from static/i18n/<l>.js
 *   via KatmanI18n.register(lang, map).
 *
 * Theme: 'system' (follows prefers-color-scheme, live), 'light', 'dark'.
 *   <html data-theme> always holds the *effective* theme (light|dark) so every
 *   existing html[data-theme="dark"] rule keeps working; data-theme-pref holds
 *   the choice. <meta name="theme-color"> follows the effective theme.
 *
 * Preferences: window.KatmanPrefs = {get(), pageSize(), onChange(fn)} is the
 * read API for pages; app.js fills it from GET /me/preferences and calls the
 * internal apply(). localStorage 'clp_prefs' is only a fast cache.
 */
(function () {
  'use strict';

  var has = Object.prototype.hasOwnProperty;
  var doc = document.documentElement;

  /* ------------------------------------------------------------- i18n */
  var SOURCE = 'tr';
  var LANG_RE = /^[a-z]{2}$/;
  var dict = null;            // null = source language (identity)
  var lang = SOURCE;
  var pending = '';
  var langListeners = [];
  var dictionaries = Object.create(null);
  var PLACEHOLDER = /\{([A-Za-z0-9_]+)\}/g;

  function fill(text, params) {
    return String(text).replace(PLACEHOLDER, function (match, key) {
      return has.call(params, key) && params[key] !== undefined && params[key] !== null ? String(params[key]) : match;
    });
  }

  function t(text, params) {
    var out = dict !== null && has.call(dict, text) ? dict[text] : text;
    return params ? fill(out, params) : out;
  }

  function tn(one, many, n, params) {
    var count = Number(n) || 0;
    var values = { n: count };
    if (params) for (var key in params) if (has.call(params, key)) values[key] = params[key];
    return t(count === 1 ? one : many, values);
  }

  function N_(text) { return text; }

  function emitLang() {
    langListeners.slice().forEach(function (fn) { try { fn(lang); } catch (e) { /* listener bug must not stop others */ } });
  }

  function activate(code, map) {
    lang = code;
    dict = code === SOURCE ? null : (map || null);
    doc.lang = code;
    emitLang();
  }

  /* Loads /ui/i18n/<code>.js (same origin, CSP script-src 'self'). The server
     serves only files that exist for a two-letter code; the client accepts only
     codes in `allowed` (from GET /me/preferences options). */
  function setLanguage(code, allowed) {
    code = String(code || SOURCE);
    if (!LANG_RE.test(code) || (allowed && allowed.indexOf(code) < 0)) code = SOURCE;
    if (code === lang && !pending) return Promise.resolve(lang);
    if (code === SOURCE) { pending = ''; activate(SOURCE); return Promise.resolve(lang); }
    if (dictionaries[code]) { pending = ''; activate(code, dictionaries[code]); return Promise.resolve(lang); }
    pending = code;
    return new Promise(function (resolve) {
      var script = document.createElement('script');
      script.src = '/ui/i18n/' + code + '.js';
      script.async = true;
      script.onload = function () {
        if (pending === code) { pending = ''; activate(dictionaries[code] ? code : SOURCE, dictionaries[code]); }
        resolve(lang);
      };
      script.onerror = function () {
        if (pending === code) { pending = ''; activate(SOURCE); }
        resolve(lang);
      };
      (document.head || doc).appendChild(script);
    });
  }

  window.t = t;
  window.tn = tn;
  window.N_ = N_;
  window.KatmanI18n = {
    source: SOURCE,
    t: t,
    tn: tn,
    language: function () { return lang; },
    register: function (code, map) {
      if (!LANG_RE.test(String(code)) || !map || typeof map !== 'object') return;
      dictionaries[code] = map;
    },
    setLanguage: setLanguage,
    onChange: function (fn) {
      if (typeof fn !== 'function') return function () {};
      langListeners.push(fn);
      return function () { langListeners = langListeners.filter(function (x) { return x !== fn; }); };
    }
  };

  /* ------------------------------------------------------------ theme */
  var THEMES = ['system', 'light', 'dark'];
  var THEME_COLOR = { light: '#ffffff', dark: '#171e1a' };
  var THEME_KEY = 'clp_theme';
  var themeListeners = [];
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  var themePref = 'system';

  function storedTheme() {
    try {
      var value = localStorage.getItem(THEME_KEY);
      return THEMES.indexOf(value) >= 0 ? value : 'system';
    } catch (e) { return 'system'; }
  }

  function effective(pref) {
    var p = pref || themePref;
    if (p === 'light' || p === 'dark') return p;
    return media && media.matches ? 'dark' : 'light';
  }

  function paintTheme() {
    var eff = effective();
    doc.dataset.theme = eff;
    doc.dataset.themePref = themePref;
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', THEME_COLOR[eff]);
    themeListeners.slice().forEach(function (fn) { try { fn(eff, themePref); } catch (e) { /* ignore */ } });
  }

  function setTheme(pref) {
    themePref = THEMES.indexOf(pref) >= 0 ? pref : 'system';
    try { localStorage.setItem(THEME_KEY, themePref); } catch (e) { /* private mode */ }
    paintTheme();
    return themePref;
  }

  if (media) {
    var follow = function () { if (themePref === 'system') paintTheme(); };
    if (typeof media.addEventListener === 'function') media.addEventListener('change', follow);
    else if (typeof media.addListener === 'function') media.addListener(follow);
  }

  window.KatmanTheme = {
    modes: THEMES.slice(),
    pref: function () { return themePref; },
    effective: function () { return effective(); },
    set: setTheme,
    /* system -> light -> dark -> system */
    next: function () { return THEMES[(THEMES.indexOf(themePref) + 1) % THEMES.length]; },
    onChange: function (fn) {
      if (typeof fn !== 'function') return function () {};
      themeListeners.push(fn);
      return function () { themeListeners = themeListeners.filter(function (x) { return x !== fn; }); };
    }
  };

  /* ------------------------------------------------------ preferences */
  var PREFS_KEY = 'clp_prefs';
  var PAGE_SIZES = [10, 25, 50, 100];
  var PAGE_KEY = /^[a-z][a-z0-9-]{0,39}$/;
  var DEFAULTS = { theme: 'system', language: SOURCE, page_size: 25, landing_page: null };
  var prefListeners = [];
  var prefs = clean(null);

  function clean(raw) {
    var out = { theme: DEFAULTS.theme, language: DEFAULTS.language, page_size: DEFAULTS.page_size, landing_page: null };
    if (raw && typeof raw === 'object') {
      if (THEMES.indexOf(raw.theme) >= 0) out.theme = raw.theme;
      if (LANG_RE.test(String(raw.language || ''))) out.language = raw.language;
      if (PAGE_SIZES.indexOf(Number(raw.page_size)) >= 0) out.page_size = Number(raw.page_size);
      if (typeof raw.landing_page === 'string' && PAGE_KEY.test(raw.landing_page)) out.landing_page = raw.landing_page;
    }
    return out;
  }

  function copy() {
    return { theme: prefs.theme, language: prefs.language, page_size: prefs.page_size, landing_page: prefs.landing_page };
  }

  function cached() {
    try { return clean(JSON.parse(localStorage.getItem(PREFS_KEY) || 'null')); } catch (e) { return clean(null); }
  }

  /* Internal: app.js calls this with the server row (or a saved one). */
  function apply(raw, opts) {
    var before = JSON.stringify(prefs);
    prefs = clean(raw);
    try { localStorage.setItem(PREFS_KEY, JSON.stringify(prefs)); } catch (e) { /* ignore */ }
    if (prefs.theme !== themePref) setTheme(prefs.theme);
    var allowed = opts && opts.languages ? opts.languages : null;
    setLanguage(prefs.language, allowed);
    if (JSON.stringify(prefs) !== before) {
      var snapshot = copy();
      prefListeners.slice().forEach(function (fn) { try { fn(snapshot); } catch (e) { /* ignore */ } });
    }
    return copy();
  }

  window.KatmanPrefs = {
    get: copy,
    pageSize: function () { return prefs.page_size; },
    pageSizes: function () { return PAGE_SIZES.slice(); },
    landingPage: function () { return prefs.landing_page; },
    onChange: function (fn) {
      if (typeof fn !== 'function') return function () {};
      prefListeners.push(fn);
      return function () { prefListeners = prefListeners.filter(function (x) { return x !== fn; }); };
    },
    /* true until a server row was ever cached in this browser */
    firstRun: function () { try { return localStorage.getItem(PREFS_KEY) === null; } catch (e) { return false; } },
    apply: apply,
    /* Logout: forget the cached row so the next user starts from defaults
       (the theme cache stays: it is a per-browser display choice). */
    reset: function () {
      try { localStorage.removeItem(PREFS_KEY); } catch (e) { /* ignore */ }
      prefs = clean(null);
      setLanguage(SOURCE);
    }
  };

  /* ------------------------------------------------------------- boot */
  // An older build stored only light|dark; anything else means 'system'.
  themePref = storedTheme();
  paintTheme();
  prefs = cached();
  prefs.theme = themePref;
  if (prefs.language !== SOURCE) setLanguage(prefs.language);
}());
