/* ============================================================================
   layout.js — core namespace, utilities, inline SVG icons, the syntax
   highlighter, the dashboard renderer, and the SHARED uniform vuln skeleton.

   No ES modules: everything attaches to the global `SecurityLab` so the app
   runs from file:// without a server. Vuln modules register via
   SecurityLab.registerVuln().
   ========================================================================== */
var SecurityLab = (window.SecurityLab = window.SecurityLab || {});

(function (SL) {
  'use strict';

  /* ---- registry ---------------------------------------------------------- */
  SL.vulns = SL.vulns || [];
  SL._vulnById = SL._vulnById || {};
  SL.registerVuln = function (mod) {
    SL.vulns.push(mod);
    SL._vulnById[mod.id] = mod;
  };
  SL.getVuln = function (id) { return SL._vulnById[id]; };

  /* Compose a vuln module from data/content + data/snippets, keeping every
     module a uniform shape. `impl` supplies { index, scenario, buildFlow }. */
  SL.composeVuln = function (key, impl) {
    var c = SL.content[key];
    var s = SL.snippets[key];
    var flaws = c.flaws.map(function (f) {
      return { id: f.id, title: f.title, explanation: f.explanation, snippet: s[f.snippetKey] };
    });
    var fixes = c.fixes.map(function (f) {
      return {
        id: f.id, title: f.title, summary: f.summary, explanation: f.explanation,
        snippet: s[f.snippetKey], appliesToFlawIds: f.appliesTo || []
      };
    });
    SL.registerVuln({
      id: key, index: impl.index, title: c.title, tag: c.tag, icon: c.icon,
      desc: c.desc, scenarioHint: c.scenarioHint,
      flaws: flaws, fixes: fixes,
      scenario: impl.scenario, buildFlow: impl.buildFlow,
      buildRequest: impl.buildRequest, serverFile: impl.serverFile
    });
  };

  /* ---- tiny DOM helpers -------------------------------------------------- */
  var util = (SL.util = SL.util || {});

  util.el = function (tag, attrs, children) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v == null || v === false) return;
        if (k === 'class') node.className = v;
        else if (k === 'html') node.innerHTML = v;
        else if (k === 'text') node.textContent = v;
        else if (k === 'dataset') Object.keys(v).forEach(function (d) { node.dataset[d] = v[d]; });
        else if (k.slice(0, 2) === 'on' && typeof v === 'function') {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else if (v === true) node.setAttribute(k, '');
        else node.setAttribute(k, v);
      });
    }
    if (children != null) {
      (Array.isArray(children) ? children : [children]).forEach(function (c) {
        if (c == null) return;
        node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
      });
    }
    return node;
  };

  util.clear = function (node) { while (node.firstChild) node.removeChild(node.firstChild); return node; };

  util.escapeHtml = function (s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  };

  /* ---- inline SVG icons (no emoji anywhere in the UI) -------------------- */
  var ICONS = {
    shield: '<path d="M12 3l7 3v5c0 4.5-3 7.6-7 9-4-1.4-7-4.5-7-9V6l7-3z"/>',
    monitor: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
    packet: '<path d="M3 12h13M13 7l5 5-5 5"/><circle cx="20" cy="12" r="1.4"/>',
    server: '<rect x="4" y="4" width="16" height="7" rx="1.5"/><rect x="4" y="13" width="16" height="7" rx="1.5"/><path d="M7.5 7.5h.01M7.5 16.5h.01"/>',
    database: '<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6"/><path d="M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3"/>',
    reply: '<path d="M9 7l-5 5 5 5"/><path d="M4 12h11a5 5 0 015 5v1"/>',
    chevron: '<path d="M9 6l6 6-6 6"/>',
    lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    play: '<path d="M7 5l11 7-11 7z"/>',
    pause: '<rect x="7" y="5" width="3.5" height="14" rx="1"/><rect x="14" y="5" width="3.5" height="14" rx="1"/>',
    prev: '<path d="M15 6l-6 6 6 6"/><path d="M9 6v12"/>',
    next: '<path d="M9 6l6 6-6 6"/><path d="M15 6v12"/>',
    replay: '<path d="M4 12a8 8 0 108-8 8 8 0 00-6 2.7M4 4v4h4"/>',
    check: '<path d="M5 13l4 4L19 7"/>',
    alert: '<path d="M12 4l9 16H3z"/><path d="M12 10v5M12 18h.01"/>',
    bug: '<rect x="8" y="8" width="8" height="11" rx="4"/><path d="M9 6l1.5 2M15 6l-1.5 2M4 11h3M17 11h3M4 16h3M17 16h3M12 19v2"/>',
    key: '<circle cx="8" cy="14" r="4"/><path d="M11 11l9-9M16 4l3 3M14 6l2 2"/>',
    code: '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M13 6l-2 12"/>',
    flask: '<path d="M9 3h6M10 3v6L4.5 18A2 2 0 006.3 21h11.4a2 2 0 001.8-3L14 9V3"/><path d="M7.5 14h9"/>',
    eye: '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/>',
    list: '<path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/>',
    wrench: '<path d="M14.7 6.3a4 4 0 00-5.2 5.2L4 17l3 3 5.5-5.5a4 4 0 005.2-5.2l-2.5 2.5-2-2 2.5-2.5z"/>',
    gauge: '<path d="M4 18a8 8 0 1116 0"/><path d="M12 18l4-5"/><circle cx="12" cy="18" r="1.2"/>',
    fire: '<path d="M12 3c1 3-1 4-1 6a3 3 0 006 0c0 4-2.5 6-5 6"/><path d="M12 21a6 6 0 01-6-6c0-2 1-3 2-4 0 2 1 3 2 3 0-3 2-4 2-7 3 2 6 5 6 9a6 6 0 01-6 5z"/>',
    bolt: '<path d="M13 2L4 14h6l-1 8 9-12h-6z"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0116 0"/>',
    link: '<path d="M9 15l6-6M10 6l1-1a4 4 0 016 6l-1 1M14 18l-1 1a4 4 0 01-6-6l1-1"/>'
  };

  util.icon = function (name, cls) {
    var path = ICONS[name] || ICONS.shield;
    return '<svg class="' + (cls || 'ic') + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" ' +
      'stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + path + '</svg>';
  };

  /* ---- minimal syntax highlighter --------------------------------------- */
  var KEYWORDS = (
    'SELECT FROM WHERE AND OR NOT NULL INSERT UPDATE DELETE DROP ALTER CREATE TABLE INTO ' +
    'VALUES SET ORDER BY ASC DESC LIMIT OFFSET JOIN ON AS IN LIKE GRANT REVOKE USER PROCEDURE ' +
    'BEGIN END CALL DELIMITER IDENTIFIED PRIVILEGES FLUSH SHOW GRANTS VARCHAR INT IS SESSION ' +
    'echo print exit die function return if else foreach for while new try catch require_once ' +
    'header const var let true false null this default case switch break'
  ).split(/\s+/);
  var KW_RE = new RegExp('\\b(' + KEYWORDS.join('|') + ')\\b', 'g');

  // Highlight one already-HTML-escaped line. `lang` tunes the comment syntax.
  function highlightLine(escaped, lang) {
    var out = '';
    var i = 0;
    var n = escaped.length;
    function startsWith(s) { return escaped.substr(i, s.length) === s; }

    // line-level comment detection
    while (i < n) {
      // HTML comment <!-- ... -->
      if (startsWith('&lt;!--')) { out += '<span class="tok-com">' + escaped.slice(i) + '</span>'; break; }
      // // comment (php/js)
      if (startsWith('//')) { out += '<span class="tok-com">' + escaped.slice(i) + '</span>'; break; }
      // -- comment (sql)  (avoid matching decrement; fine for our snippets)
      if (startsWith('--')) { out += '<span class="tok-com">' + escaped.slice(i) + '</span>'; break; }
      // # comment (php/ini) — only when not part of &#...; entity
      if (escaped[i] === '#' && !/&#?\w*$/.test(out.slice(-6))) {
        out += '<span class="tok-com">' + escaped.slice(i) + '</span>'; break;
      }
      // ; comment for ini lang
      if (lang === 'ini' && escaped[i] === ';') { out += '<span class="tok-com">' + escaped.slice(i) + '</span>'; break; }

      // strings
      if (escaped[i] === "'" || escaped[i] === '"') {
        var q = escaped[i]; var j = i + 1;
        while (j < n && escaped[j] !== q) { if (escaped[j] === '\\') j++; j++; }
        var str = escaped.slice(i, Math.min(j + 1, n));
        out += '<span class="tok-str">' + str + '</span>';
        i = j + 1; continue;
      }
      // HTML entities (the line is already escaped, so quotes are &#39; / &quot;).
      // Handle them atomically so the number/word tokenizers can't split an entity.
      if (escaped[i] === '&') {
        if (startsWith('&#39;')) { // single-quoted string literal
          var sq = escaped.indexOf('&#39;', i + 5);
          var sqEnd = sq === -1 ? n : sq + 5;
          out += '<span class="tok-str">' + escaped.slice(i, sqEnd) + '</span>';
          i = sqEnd; continue;
        }
        if (startsWith('&quot;')) { // double-quoted string literal
          var k = escaped.indexOf('&quot;', i + 6);
          var end = k === -1 ? n : k + 6;
          out += '<span class="tok-str">' + escaped.slice(i, end) + '</span>';
          i = end; continue;
        }
        var em = /^&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);/.exec(escaped.slice(i));
        if (em) { out += em[0]; i += em[0].length; continue; }
      }
      // php variable $name
      if (escaped[i] === '$') {
        var m = /^\$[A-Za-z_]\w*/.exec(escaped.slice(i));
        if (m) { out += '<span class="tok-var">' + m[0] + '</span>'; i += m[0].length; continue; }
      }
      // placeholders :name
      if (escaped[i] === ':') {
        var pm = /^:[A-Za-z_]\w*/.exec(escaped.slice(i));
        if (pm) { out += '<span class="tok-var">' + pm[0] + '</span>'; i += pm[0].length; continue; }
      }
      // numbers
      var nm = /^\b\d+(\.\d+)?\b/.exec(escaped.slice(i));
      if (nm) { out += '<span class="tok-num">' + nm[0] + '</span>'; i += nm[0].length; continue; }
      // word — keyword or function call
      var wm = /^[A-Za-z_]\w*/.exec(escaped.slice(i));
      if (wm) {
        var word = wm[0];
        var after = escaped.slice(i + word.length);
        if (KEYWORDS.indexOf(word) !== -1) {
          out += '<span class="tok-kw">' + word + '</span>';
        } else if (/^\s*\(/.test(after)) {
          out += '<span class="tok-fn">' + word + '</span>';
        } else {
          out += word;
        }
        i += word.length; continue;
      }
      out += escaped[i]; i++;
    }
    return out;
  }
  util.highlightLine = highlightLine;

  /* Render a code block from {lang,title,code,hl,safe}. hl = array of 1-based
     line numbers to highlight (danger, or safe when `safe`). */
  util.renderCode = function (snippet) {
    if (!snippet) return util.el('div');
    var lang = snippet.lang || 'php';
    var hl = snippet.hl || [];
    var lines = String(snippet.code).replace(/\n$/, '').split('\n');

    var code = util.el('div', { class: 'code' + (snippet.safe ? ' is-safe' : '') });
    var head = util.el('div', { class: 'code-head' }, [
      util.el('span', { class: 'lang', text: lang.toUpperCase() }),
      snippet.title ? util.el('span', { text: '· ' + snippet.title }) : null
    ]);
    if (snippet.stateBadge) {
      head.appendChild(util.el('span', { class: 'code-state', html:
        '<span class="badge ' + (snippet.safe ? 'safe' : 'danger') + '"><span class="dot"></span>' +
        (snippet.safe ? 'BEZPEČNÉ' : 'ZRANITELNÉ') + '</span>' }));
    }
    code.appendChild(head);

    var pre = util.el('pre');
    lines.forEach(function (line, idx) {
      var ln = idx + 1;
      var cls = 'ln';
      if (hl.indexOf(ln) !== -1) cls += snippet.safe ? ' hl-safe' : ' hl';
      var row = util.el('div', { class: cls });
      row.appendChild(util.el('span', { class: 'num', text: String(ln) }));
      var src = util.el('span', { class: 'src' });
      src.innerHTML = highlightLine(util.escapeHtml(line), lang) || '&nbsp;';
      row.appendChild(src);
      pre.appendChild(row);
    });
    code.appendChild(pre);
    return code;
  };

  /* ---- request-model helpers (single source of truth for "what the browser
         sends" — shared by the DevTools panel AND the data-flow HTTP stage) --- */
  util.fullUrl = function (req) {
    var u = (req.scheme || 'https') + '://' + req.host + req.path;
    if (req.method === 'GET' && req.query && req.query.length) {
      u += '?' + req.query.map(function (p) { return p.name + '=' + encodeURIComponent(p.value); }).join('&');
    }
    return u;
  };

  // URL with the attacker-controlled query parts highlighted (for the flow)
  util.fullUrlHtml = function (req) {
    var u = util.escapeHtml((req.scheme || 'https') + '://' + req.host + req.path);
    if (req.method === 'GET' && req.query && req.query.length) {
      u += '?' + req.query.map(function (p) {
        var pair = util.escapeHtml(p.name) + '=' + util.escapeHtml(p.value);
        return p.tainted ? '<span class="taint">' + pair + '</span>' : pair;
      }).join('&');
    }
    return u;
  };

  // Compact request representation for the data-flow's HTTP stage.
  util.flowRequestHtml = function (req) {
    var out = '<strong>' + req.method + '</strong> ' + util.fullUrlHtml(req);
    if (req.method !== 'GET' && req.body && req.body.length) {
      out += '<br><span class="data-label">tělo:</span> ' + req.body.map(function (p) {
        var pair = util.escapeHtml(p.name) + '=' + util.escapeHtml(p.value);
        return p.tainted ? '<span class="taint">' + pair + '</span>' : pair;
      }).join('&');
    }
    if (req.cookie) {
      out += '<br><span class="data-label">Cookie:</span> ' + (req.cookie.attached
        ? '<span class="' + (req.cookie.danger ? 'taint' : '') + '">' + util.escapeHtml(req.cookie.value) + '</span>'
        : '<em>nepřiložena</em>');
    }
    return out;
  };

  /* ---- shared SVG packet stations definition (identical for all vulns) --- */
  SL.STATIONS = [
    { id: 'client', name: 'Klient', cls: 'st-client', icon: 'monitor' },
    { id: 'request', name: 'HTTP požadavek', cls: 'st-request', icon: 'packet' },
    { id: 'backend', name: 'Backend (PHP)', cls: 'st-backend', icon: 'server' },
    { id: 'database', name: 'Databáze', cls: 'st-database', icon: 'database' },
    { id: 'response', name: 'Odpověď', cls: 'st-response', icon: 'reply' }
  ];

  /* ---- top bar ----------------------------------------------------------- */
  SL.layout = SL.layout || {};
  SL.layout.topbar = function (onHome) {
    var bar = util.el('header', { class: 'app-topbar' }, [
      util.el('button', {
        class: 'app-brand', onClick: onHome,
        style: 'background:none;border:none;cursor:pointer;', 'aria-label': 'Domů'
      }, [
        util.el('span', { class: 'brand-mark', html: util.icon('flask', 'brand-mark') }),
        util.el('span', { text: 'Security Lab' }),
        util.el('span', { class: 'brand-sub', text: 'interaktivní laboratoř zranitelností' })
      ]),
      util.el('div', { class: 'topbar-spacer' }),
      util.el('div', { class: 'topbar-nav', html:
        util.icon('shield', 'ic') + '<span>Výuková simulace · vše běží lokálně v prohlížeči</span>' })
    ]);
    return bar;
  };

  /* ---- DASHBOARD --------------------------------------------------------- */
  SL.layout.renderDashboard = function (root, onOpen) {
    util.clear(root);
    var page = util.el('div', { class: 'page' });

    var c = SL.content.dashboard;
    var hero = util.el('section', { class: 'hero' }, [
      util.el('div', { class: 'eyebrow', text: c.eyebrow }),
      util.el('h1', { text: c.title }),
      util.el('p', { text: c.intro }),
      util.el('div', { class: 'hero-meta', html:
        '<span class="hm">' + util.icon('bug') + '<b>5</b> zranitelností</span>' +
        '<span class="hm">' + util.icon('eye') + 'Útok → tok dat → příčiny → náprava</span>' +
        '<span class="hm">' + util.icon('shield') + 'Bez serveru, bez reálné databáze</span>' })
    ]);
    page.appendChild(hero);

    page.appendChild(util.el('div', { class: 'dash-section-title', text: 'Vyberte scénář' }));

    var cards = util.el('div', { class: 'vuln-cards' });
    SL.vulns.forEach(function (v) {
      var prog = SL.progress.summary(v.id, v.fixes.length);
      var statusBadge = prog.secured
        ? '<span class="badge safe"><span class="dot"></span>Zabezpečeno</span>'
        : '<span class="badge danger"><span class="dot"></span>Zranitelné</span>';
      var card = util.el('button', { class: 'vcard', onClick: function () { onOpen(v.id); } }, [
        util.el('div', { class: 'vc-top' }, [
          util.el('div', { class: 'vc-ic', html: util.icon(v.icon) }),
          util.el('div', {}, [
            util.el('div', { class: 'vc-tag', text: 'Scénář ' + v.index + ' · ' + v.tag }),
            util.el('h3', { text: v.title })
          ])
        ]),
        util.el('p', { text: v.desc }),
        util.el('div', { class: 'vc-foot', html:
          statusBadge + '<span class="go">Otevřít ' + util.icon('arrow') + '</span>' })
      ]);
      cards.appendChild(card);
    });
    page.appendChild(cards);

    page.appendChild(util.el('div', { class: 'legend', html:
      '<span class="lg-item"><span class="sw" style="background:var(--danger)"></span>Zranitelný stav / útok prošel</span>' +
      '<span class="lg-item"><span class="sw" style="background:var(--safe)"></span>Zabezpečeno / útok zablokován</span>' +
      '<span class="lg-item"><span class="sw" style="background:var(--syn-tainted)"></span>Data pod kontrolou útočníka</span>' +
      '<span class="lg-item"><span class="sw" style="background:var(--accent)"></span>Aktivní stanice toku dat</span>' }));

    page.appendChild(util.el('footer', { class: 'site-footer', text: c.footer }));
    root.appendChild(page);
  };

  /* ---- SHARED VULN VIEW (the uniform skeleton) -------------------------- */
  SL.layout.renderVuln = function (root, vuln, onHome) {
    util.clear(root);
    var page = util.el('div', { class: 'page' });

    /* (1) HEADER STRIP */
    var statusWrap = util.el('div', { class: 'vh-status' });
    var header = util.el('section', { class: 'vuln-header' }, [
      util.el('a', { class: 'back-link', href: '#', onClick: function (e) { e.preventDefault(); onHome(); },
        html: util.icon('arrow') + 'Přehled' }),
      util.el('div', { class: 'vh-index', text: String(vuln.index).padStart(2, '0') }),
      util.el('div', { class: 'vh-text' }, [
        util.el('h1', { text: vuln.title }),
        util.el('div', { class: 'vh-desc', text: vuln.desc })
      ]),
      statusWrap
    ]);
    page.appendChild(header);

    /* (2) GRID: KLIENT (simulated browser) | SERVER (live PHP/SQL code) */
    var browserHost = util.el('div', { class: 'panel-body' });
    var browserPanel = util.el('section', { class: 'panel' }, [
      util.el('div', { class: 'panel-head', html:
        util.icon('monitor', 'panel-icon') + '<h2>Klient — simulovaný prohlížeč</h2>' +
        '<span class="panel-hint">' + vuln.scenarioHint + '</span>' }),
      browserHost
    ]);

    var serverHost = util.el('div', { class: 'panel-body' });
    var serverPanel = util.el('section', { class: 'panel' }, [
      util.el('div', { class: 'panel-head', html:
        util.icon('server', 'panel-icon') + '<h2>Server — běžící kód</h2>' +
        '<span class="panel-hint">Přepínejte zranitelný ↔ bezpečný kód a útok spusťte znovu</span>' }),
      serverHost
    ]);

    page.appendChild(util.el('div', { class: 'vuln-grid' }, [browserPanel, serverPanel]));

    /* (3) DATA FLOW (full width) */
    var flowMount = util.el('div', { class: 'flow' });
    page.appendChild(util.el('div', { class: 'flow-region' }, [
      util.el('section', { class: 'panel', style: 'overflow:hidden' }, [
        util.el('div', { class: 'panel-head', html:
          util.icon('packet', 'panel-icon') + '<h2>Tok dat</h2>' +
          '<span class="panel-hint">Krok po kroku sledujte cestu dat systémem</span>' }),
        flowMount
      ])
    ]));

    root.appendChild(page);

    /* ---- wire up the controller ---------------------------------------- */
    var controller = SL.createController(vuln, {
      browserHost: browserHost,
      serverHost: serverHost,
      flowMount: flowMount,
      statusWrap: statusWrap
    });
    controller.mount();
    return controller;
  };

})(SecurityLab);
