/**
 * Web Security Guard shareable view links (pure, no DOM).
 *
 * Encodes the studio tab + audit target into a shareable query string
 * (?tab=&target=) and parses it back with strict allowlists.
 * Prefill only — never runs an audit, never touches the network.
 *
 * UMD: works as window.GuardShare in the browser and as a CommonJS module
 * under node for unit tests.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.GuardShare = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var TABS = ['tab-auditor', 'tab-ssl', 'tab-diff', 'tab-patcher', 'tab-csp', 'tab-sri', 'tab-wcag', 'tab-mcp'];

  function isValidTarget(s) {
    if (typeof s !== 'string') return false;
    if (s.length < 1 || s.length > 500) return false;
    // eslint-disable-next-line no-control-regex
    if (/[\s\x00-\x1f\x7f]/.test(s)) return false;
    var m = /^(https?):\/\/([^/]+)(\/.*)?$/i.exec(s);
    if (!m) return false;
    var host = m[2];
    if (host.indexOf('@') >= 0) return false;
    if (host.length === 0 || host.length > 253) return false;
    return true;
  }

  function parseGuardView(search) {
    var p;
    try {
      p = new URLSearchParams(search || '');
    } catch (e) {
      return null;
    }
    var out = {};
    if (p.has('tab')) {
      var t = p.get('tab');
      if (TABS.indexOf(t) >= 0) out.tab = t;
    }
    if (p.has('target')) {
      var u = p.get('target');
      if (isValidTarget(u)) out.target = u;
    }
    return Object.keys(out).length ? out : null;
  }

  function buildGuardQuery(o) {
    var p = new URLSearchParams();
    o = o || {};
    if (TABS.indexOf(o.tab) >= 0) p.set('tab', o.tab);
    if (isValidTarget(o.target)) p.set('target', o.target);
    return p.toString() ? '?' + p.toString() : '';
  }

  return {
    TABS: TABS,
    isValidTarget: isValidTarget,
    parseGuardView: parseGuardView,
    buildGuardQuery: buildGuardQuery
  };
}));
