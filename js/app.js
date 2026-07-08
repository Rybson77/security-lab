/* ============================================================================
   app.js — router/bootstrap + the per-vulnerability controller that wires the
   simulated browser, the why-vulnerable cards, the remediation toggles, the
   data-flow engine, and the overall security status into the shared layout.
   Loaded LAST; runs on DOMContentLoaded.
   ========================================================================== */
var SecurityLab = (window.SecurityLab = window.SecurityLab || {});

(function (SL) {
  'use strict';
  var util = SL.util;
  var el = util.el;

  function paramRows(list) {
    return (list || []).map(function (p) {
      return '<div class="dt-row"><span class="dt-k">' + util.escapeHtml(p.name) + '</span>' +
        '<span class="dt-v' + (p.tainted ? ' taint' : '') + '">' + util.escapeHtml(p.value) + '</span></div>';
    }).join('') || '<div class="dt-empty">— žádné —</div>';
  }

  function headerRows(list) {
    return (list || []).map(function (h) {
      return '<div class="dt-row"><span class="dt-k">' + util.escapeHtml(h.name) + ':</span>' +
        '<span class="dt-v' + (h.danger ? ' taint' : h.dim ? ' dim' : '') + '">' + util.escapeHtml(h.value) + '</span></div>';
    }).join('');
  }

  function formMarkup(req) {
    // Build RAW markup (real quotes); renderDevtools escapes the whole block once.
    if (req.elementsMarkup) return req.elementsMarkup;
    var inputs = req.formInputs || (req.method === 'GET' ? req.query : req.body) || [];
    var lines = ['<form method="' + req.method + '" action="' + req.path + '">'];
    inputs.forEach(function (p) {
      lines.push('  <input type="' + (p.hidden ? 'hidden' : 'text') + '" name="' +
        p.name + '" value="' + p.value + '">');
    });
    lines.push('</form>');
    return lines.join('\n');
  }

  // Render the DevTools / Network inspector for a request model.
  // `clientExtra` (optional DOM) holds client-side code (e.g. validation JS) + controls.
  util.renderDevtools = function (req, onAttack, clientExtra) {
    var paramsTitle = req.method === 'GET' ? 'Parametry dotazu (query string)' : 'Data formuláře (payload)';
    var paramsList = req.method === 'GET' ? req.query : req.body;

    var panel = el('div', { class: 'devtools' });
    panel.innerHTML =
      '<div class="dt-bar"><span class="dt-tab active">Síť</span>' +
        '<span class="dt-name">' + util.escapeHtml(req.path.replace(/^.*\//, '') || '/') + '</span></div>' +
      '<div class="dt-body">' +
        '<div class="dt-sec"><h5>Obecné</h5>' +
          '<div class="dt-row"><span class="dt-k">Request URL</span><span class="dt-v">' + util.escapeHtml(util.fullUrl(req)) + '</span></div>' +
          '<div class="dt-row"><span class="dt-k">Request Method</span><span class="dt-v"><span class="dt-method m-' + req.method.toLowerCase() + '">' + req.method + '</span></span></div>' +
        '</div>' +
        '<div class="dt-sec"><h5>Hlavičky požadavku</h5>' + headerRows(req.headers) + '</div>' +
        '<div class="dt-sec"><h5>' + paramsTitle + '</h5>' + paramRows(paramsList) + '</div>' +
        (req.note ? '<div class="dt-sec"><h5>Poznámka</h5><div class="dt-note">' + req.note + '</div></div>' : '') +
        '<div class="dt-sec"><h5>' + util.escapeHtml(req.elementsTitle || 'HTML formuláře (Elements)') + '</h5><pre class="dt-form">' + util.escapeHtml(formMarkup(req)) + '</pre></div>' +
      '</div>';

    if (clientExtra) panel.appendChild(clientExtra);
    if (onAttack) {
      var btn = el('button', { class: 'btn attack block', type: 'button', style: 'margin-top:14px',
        onClick: onAttack, html: util.icon('bug') + 'Odeslat tento požadavek' });
      panel.appendChild(btn);
    }
    return panel;
  };

  /* ---- uniform simulated-browser chrome with Stránka / Síť toggle -------- */
  util.simBrowser = function (o) {
    var view = 'page';
    var pageView = el('div', { class: 'view-page' }, o.page);
    var dtView = el('div', { class: 'view-devtools', style: 'display:none' });

    function buildDt() {
      util.clear(dtView);
      if (o.requestModel) dtView.appendChild(
        util.renderDevtools(o.requestModel(), o.onAttack, o.clientExtra ? o.clientExtra() : null));
    }

    var tabPage = el('button', { class: 'chrome-tab active', type: 'button',
      html: util.icon('eye') + 'Stránka' });
    var tabNet = el('button', { class: 'chrome-tab', type: 'button',
      html: util.icon('code') + 'Síť' });

    function setView(v) {
      view = v;
      var onPage = v === 'page';
      tabPage.classList.toggle('active', onPage);
      tabNet.classList.toggle('active', !onPage);
      pageView.style.display = onPage ? '' : 'none';
      dtView.style.display = onPage ? 'none' : '';
      if (!onPage) buildDt();
    }
    tabPage.addEventListener('click', function () { setView('page'); });
    tabNet.addEventListener('click', function () { setView('devtools'); });

    var urlSpan = el('span', { class: 'url', html: o.url });
    var addr = el('div', { class: 'sim-address' }, [
      el('span', { class: 'lock', html: util.icon('lock', 'lock') }),
      urlSpan
    ]);
    var chrome = el('div', { class: 'sim-chrome' }, [
      el('div', { class: 'sim-dots', html: '<i></i><i></i><i></i>' }),
      addr,
      el('div', { class: 'chrome-tabs' }, [tabPage, tabNet])
    ]);
    var viewport = el('div', { class: 'sim-viewport' }, [pageView, dtView]);
    var browser = el('div', { class: 'sim-browser' }, [chrome, viewport]);

    // address-bar setter so a scenario can reflect the request URL on the page
    browser.setUrl = function (html) { urlSpan.innerHTML = html; };
    // show the page view (e.g. after firing an attack that updates the page)
    browser.showPage = function () { setView('page'); };
    // let the controller refresh DevTools when fixes toggle while it's open
    browser.refreshDevtools = function () { if (view === 'devtools') buildDt(); };
    // optional: re-render the page when fixes toggle (set by the scenario)
    browser.onRebuild = o.onRebuild || null;
    return browser;
  };

  /* ---- result banner helper --------------------------------------------- */
  function makeResultEl() {
    var elx = el('div', { class: 'sim-result', style: 'display:none' });
    return elx;
  }
  function setResult(elx, state, html) {
    elx.className = 'sim-result ' + (state || 'neutral');
    elx.style.display = '';
    elx.innerHTML = html;
  }

  /* ======================================================================
     CONTROLLER
     ====================================================================== */
  SL.createController = function (vuln, hosts) {
    var flow = new SL.FlowEngine(hosts.flowMount, {
      onFlawLink: function (flawId) { focusFlaw(flawId); }
    });

    var resultEl = makeResultEl();
    var lastContext = null;
    var browserNode = null;
    var compEls = {};       // fixId -> server-component element refs (per-fix mode)
    var secEls = {};        // fixId -> section element refs (cohesive-file mode)
    var progressFill, progressText;

    var api = {
      icon: util.icon,
      resultEl: resultEl,
      fixesApplied: function () { return SL.progress.appliedSet(vuln.id); },
      isApplied: function (fid) { return SL.progress.isApplied(vuln.id, fid); },
      setResult: function (state, html) { setResult(resultEl, state, html); },
      attack: function (context) { runAttack(context); }
    };

    function runAttack(context) {
      lastContext = context;
      var built = vuln.buildFlow(SL.progress.appliedSet(vuln.id), context);
      flow.load(built.steps);
      if (built.outcome) api.setResult(built.outcome.state, built.outcome.html);
    }

    function rebuildIfRan() {
      if (!lastContext) return;
      var prev = flow.index;
      var built = vuln.buildFlow(SL.progress.appliedSet(vuln.id), lastContext);
      flow.load(built.steps);
      flow.goto(Math.min(prev, built.steps.length - 1));
      if (built.outcome) api.setResult(built.outcome.state, built.outcome.html);
      if (browserNode && browserNode.onRebuild) browserNode.onRebuild();
    }

    /* ---- status / progress ---------------------------------------------- */
    function refreshStatus() {
      var sum = SL.progress.summary(vuln.id, vuln.fixes.length);
      util.clear(hosts.statusWrap);
      hosts.statusWrap.appendChild(el('span', {
        class: 'badge lg ' + (sum.secured ? 'safe' : 'danger'),
        html: '<span class="dot"></span>' + (sum.secured ? 'Zabezpečeno' : 'Zranitelné')
      }));
      if (progressFill) progressFill.style.width = Math.round(sum.ratio * 100) + '%';
      if (progressText) progressText.textContent = sum.applied + ' / ' + sum.total + ' opatření aktivní';
      if (browserNode && browserNode.refreshDevtools) browserNode.refreshDevtools();
    }

    // Anchor for the flow's "Zobrazit související chybu" link: scroll to the
    // server component that governs the given flaw and open its explanation.
    function focusFlaw(flawId) {
      var fx = vuln.fixes.filter(function (f) {
        return (f.appliesToFlawIds || []).indexOf(flawId) !== -1;
      })[0];
      if (!fx) return;
      var ref = secEls[fx.id] || compEls[fx.id];
      if (!ref) return;
      var box = ref.seg || ref.wrap;
      if (ref.note) ref.note.open = true;
      box.scrollIntoView({ behavior: 'smooth', block: 'center' });
      box.classList.remove('flash'); void box.offsetWidth; box.classList.add('flash');
    }

    /* ---- SERVER panel: one toggleable code component per fix ------------- */
    function beforeFlawOf(fx) {
      var fid = (fx.appliesToFlawIds || [])[0];
      return vuln.flaws.filter(function (f) { return f.id === fid; })[0] || null;
    }

    function renderComp(fx) {
      var c = compEls[fx.id];
      var on = SL.progress.isApplied(vuln.id, fx.id);
      var before = beforeFlawOf(fx);
      c.wrap.classList.toggle('on', on);
      c.input.checked = on;
      c.badge.className = 'badge ' + (on ? 'safe' : 'danger');
      c.badge.innerHTML = '<span class="dot"></span>' + (on ? 'Zabezpečeno' : 'Zranitelné');
      c.sub.textContent = on ? 'Aktivní ochrana — běží bezpečná varianta'
        : (before ? 'Zranitelné: ' + before.title : 'Běží zranitelná varianta');
      util.clear(c.codeHost);
      var snippet = on
        ? Object.assign({ safe: true }, fx.snippet)
        : (before && before.snippet ? before.snippet : fx.snippet);
      c.codeHost.appendChild(util.renderCode(snippet));
      c.nl.textContent = on ? 'Jak to chrání' : 'Proč je to zranitelné';
      c.noteBody.textContent = on ? fx.explanation : (before ? before.explanation : (fx.summary || ''));
    }

    function fixById(id) { return vuln.fixes.filter(function (f) { return f.id === id; })[0]; }

    function buildServer() {
      util.clear(hosts.serverHost);
      compEls = {}; secEls = {};
      if (vuln.serverFile) buildServerFile();
      else buildServerComps();
    }

    /* --- cohesive single-file server view (w3schools-style, copy-pastable) -- */
    function codeLine(num, line, lang) {
      var row = el('div', { class: 'ln' });
      row.appendChild(el('span', { class: 'num', text: String(num) }));
      var src = el('span', { class: 'src' });
      src.innerHTML = util.highlightLine(util.escapeHtml(line), lang) || '&nbsp;';
      row.appendChild(src);
      return row;
    }
    function assembleFile(file, applied) {
      var out = [];
      file.parts.forEach(function (p) {
        if (p.fixed) { p.fixed.forEach(function (l) { out.push(l); }); }
        else { (applied.indexOf(p.id) !== -1 ? p.secureLines : p.vulnLines).forEach(function (l) { out.push(l); }); }
      });
      return out.join('\n');
    }
    function buildServerFile() {
      util.clear(hosts.serverHost);
      secEls = {};
      var applied = SL.progress.appliedSet(vuln.id);
      var file = vuln.serverFile(applied);
      var lang = file.lang || 'php';

      var copyBtn = el('button', { class: 'cf-copy', type: 'button',
        html: util.icon('code') + 'Kopírovat', onClick: function () {
          var text = assembleFile(file, applied);
          var done = function () { copyBtn.innerHTML = util.icon('check') + 'Zkopírováno';
            setTimeout(function () { copyBtn.innerHTML = util.icon('code') + 'Kopírovat'; }, 1500); };
          if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, done);
          else done();
        } });
      var head = el('div', { class: 'code-head' }, [
        el('span', { class: 'lang', text: lang.toUpperCase() }),
        el('span', { text: '· ' + (file.filename || 'server') }),
        el('span', { style: 'flex:1' }),
        copyBtn
      ]);

      var body = el('div', { class: 'codefile-body' });
      var ln = 0;
      file.parts.forEach(function (part) {
        if (part.fixed) {
          part.fixed.forEach(function (line) { body.appendChild(codeLine(++ln, line, lang)); });
          return;
        }
        var fx = fixById(part.id);
        var on = applied.indexOf(part.id) !== -1;
        var before = beforeFlawOf(fx);

        var input = el('input', { type: 'checkbox', checked: on, 'aria-label': part.name,
          onChange: function () { onToggle(fx, input.checked); } });
        var sw = el('label', { class: 'switch', title: 'Přepnout zranitelný ↔ bezpečný kód' }, [
          input, el('span', { class: 'track' }), el('span', { class: 'thumb' })
        ]);
        var nl = el('span', { class: 'nl', text: on ? 'Jak to chrání' : 'Proč je to zranitelné' });
        var note = el('details', { class: 'srv-note cf-note' }, [
          el('summary', { class: 'srv-note-sum' }, [el('span', { class: 'chev', html: util.icon('chevron', 'chev') }), nl]),
          el('p', { class: 'srv-note-body', text: on ? (fx ? fx.explanation : '') : (before ? before.explanation : '') })
        ]);
        var bar = el('div', { class: 'cf-bar' }, [
          el('span', { class: 'cf-name', text: part.name }),
          el('span', { class: 'badge ' + (on ? 'safe' : 'danger'), html: '<span class="dot"></span>' + (on ? 'Bezpečné' : 'Zranitelné') }),
          el('span', { style: 'flex:1' }),
          sw
        ]);
        var seg = el('div', { class: 'cf-seg ' + (on ? 'secure' : 'vuln'), id: 'srv-' + vuln.id + '-' + part.id }, [bar]);
        (on ? part.secureLines : part.vulnLines).forEach(function (line) { seg.appendChild(codeLine(++ln, line, lang)); });
        seg.appendChild(note);
        body.appendChild(seg);
        secEls[part.id] = { seg: seg, input: input, note: note };
      });

      var codefile = el('div', { class: 'codefile' }, [head, body]);
      hosts.serverHost.appendChild(codefile);
      hosts.serverHost.appendChild(serverFooter());
    }

    function serverFooter() {
      progressFill = el('i');
      progressText = el('span', { text: '0 / ' + vuln.fixes.length + ' opatření aktivní' });
      return el('div', { class: 'srv-foot' }, [
        el('div', { class: 'remediation-progress' }, [
          progressText, el('div', { class: 'progress-bar' }, [progressFill])
        ]),
        el('button', { class: 'btn sm ghost', type: 'button', onClick: applyAll,
          html: util.icon('check') + 'Zabezpečit vše' }),
        el('button', { class: 'btn sm ghost', type: 'button', onClick: resetAll,
          html: util.icon('replay') + 'Reset' })
      ]);
    }

    /* --- per-fix component view (fallback for the other scenarios) --------- */
    function buildServerComps() {
      var list = el('div', { class: 'srv-list' });
      vuln.fixes.forEach(function (fx, i) {
        var input = el('input', { type: 'checkbox', 'aria-label': fx.title,
          onChange: function () { onToggle(fx, input.checked); } });
        var sw = el('label', { class: 'switch', title: 'Přepnout zranitelný ↔ bezpečný kód' }, [
          input, el('span', { class: 'track' }), el('span', { class: 'thumb' })
        ]);
        var badge = el('span', { class: 'badge danger', html: '<span class="dot"></span>Zranitelné' });
        var sub = el('div', { class: 'srv-sub' });
        var codeHost = el('div', { class: 'srv-code' });
        var nl = el('span', { class: 'nl' });
        var noteSum = el('summary', { class: 'srv-note-sum' }, [
          el('span', { class: 'chev', html: util.icon('chevron', 'chev') }), nl
        ]);
        var noteBody = el('p', { class: 'srv-note-body' });
        var note = el('details', { class: 'srv-note' }, [noteSum, noteBody]);
        var wrap = el('div', { class: 'srv-comp', id: 'srv-' + vuln.id + '-' + fx.id }, [
          el('div', { class: 'srv-head' }, [
            el('div', { class: 'srv-meta' }, [
              el('div', { class: 'srv-title', html: '<span class="srv-num">' + (i + 1) + '</span>' + util.escapeHtml(fx.title) }),
              sub
            ]),
            el('div', { class: 'srv-ctl' }, [badge, sw])
          ]),
          codeHost, note
        ]);
        list.appendChild(wrap);
        compEls[fx.id] = { wrap: wrap, input: input, badge: badge, sub: sub,
          codeHost: codeHost, nl: nl, noteBody: noteBody, note: note };
        renderComp(fx);
      });
      hosts.serverHost.appendChild(list);
      hosts.serverHost.appendChild(serverFooter());
    }

    // In cohesive-file mode a single toggle re-renders the whole file; in
    // component mode only the affected component re-renders.
    function applyServerView(changedFx) {
      if (vuln.serverFile) buildServerFile();
      else if (changedFx) renderComp(changedFx);
      else vuln.fixes.forEach(function (fx) { renderComp(fx); });
    }
    function onToggle(fx, on) {
      SL.progress.setApplied(vuln.id, fx.id, on);
      applyServerView(fx);
      refreshStatus();
      rebuildIfRan();
    }
    function applyAll() {
      vuln.fixes.forEach(function (fx) { SL.progress.setApplied(vuln.id, fx.id, true); });
      applyServerView();
      refreshStatus(); rebuildIfRan();
    }
    function resetAll() {
      SL.progress.reset(vuln.id);
      applyServerView();
      refreshStatus(); rebuildIfRan();
    }

    return {
      mount: function () {
        util.clear(hosts.browserHost);
        browserNode = vuln.scenario.build(hosts.browserHost, api);
        if (browserNode) hosts.browserHost.appendChild(browserNode);
        buildServer();
        flow._renderIdle();
        refreshStatus();
      }
    };
  };

  /* ======================================================================
     ROUTER / BOOTSTRAP
     ====================================================================== */
  function boot() {
    var appRoot = document.getElementById('app');
    var topbarHost = document.getElementById('topbar');

    function goHome() {
      window.location.hash = '';
      render();
    }
    function openVuln(id) {
      window.location.hash = '#/' + id;
      render();
    }

    util.clear(topbarHost);
    topbarHost.appendChild(SL.layout.topbar(goHome));

    function render() {
      var hash = window.location.hash || '';
      var m = hash.match(/^#\/(.+)$/);
      var vuln = m ? SL.getVuln(m[1]) : null;
      window.scrollTo(0, 0);
      if (vuln) SL.layout.renderVuln(appRoot, vuln, goHome);
      else SL.layout.renderDashboard(appRoot, openVuln);
    }

    window.addEventListener('hashchange', render);
    render();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})(SecurityLab);
