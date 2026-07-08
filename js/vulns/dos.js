/* ============================================================================
   vulns/dos.js — application-layer DoS. Same interactive model as the others:
   client (attack page + "Síť" with the attacker's client-side code) on the left,
   ONE cohesive copy-pastable search.php with per-section toggles on the right.
   Modes: legitimate search, asymmetric (limit=999999), flood (no rate limit),
   large body (no input-size limit), and Slowloris (low & slow, no timeout).
   The data-flow visualises resource meters maxing out or staying calm.
   ========================================================================== */
(function (SL) {
  'use strict';
  var util = SL.util, el = util.el, S = SL.snippets.dos, DB = SL.db;

  function fixTitle(id) {
    var f = SL.content.dos.fixes.filter(function (x) { return x.id === id; })[0];
    return f ? f.title : id;
  }
  function meters(cpu, mem, pool, latencyMs) {
    var latVal = Math.min(100, latencyMs / 600);
    var latDisp = latencyMs >= 1000 ? (latencyMs / 1000).toFixed(latencyMs >= 10000 ? 0 : 1) + ' s' : latencyMs + ' ms';
    return [
      { label: 'CPU', value: cpu, display: cpu + ' %' },
      { label: 'Paměť (RAM)', value: mem, display: mem + ' %' },
      { label: 'Fond DB spojení / vláken', value: pool, display: pool + ' %' },
      { label: 'Latence odezvy', value: latVal, display: latDisp }
    ];
  }

  var ATTACK_JS = {
    legit:
"// bezne vyhledavani v katalogu\nfetch('/search.php?q=sluchatka&limit=20').then(r => r.json());",
    asymmetric:
"// jediny drobny pozadavek, ale limit=999999\n// server nacte a serializuje celou tabulku (statisice radku)\nfetch('/search.php?q=a&limit=999999');",
    flood:
"// zahlceni opakovanim — bez rate limitu neomezene rychle\nfor (let i = 0; i < 100000; i++) {\n  fetch('/search.php?q=a&limit=1000');\n}",
    largebody:
"// obri vstup — server alokuje pamet umernou velikosti vstupu (bez horni hranice)\nconst huge = 'a'.repeat(200 * 1024 * 1024); // 200 MB textu\nfetch('/search.php', { method: 'POST', body: 'q=' + huge });",
    slowloris:
"// Low & slow — stovky spojeni, hlavicky po bajtech, nikdy nedokoncit\nfor (let i = 0; i < 500; i++) {\n  const s = openSocket('security-lab.cz', 443);\n  s.write('GET /search.php HTTP/1.1\\r\\n');\n  setInterval(() => s.write('X-a: b\\r\\n'), 9000); // tesne pred timeoutem\n}"
  };

  /* ---- request model ---------------------------------------------------- */
  function buildRequest(ctx) {
    var mode = ctx.mode || ctx.type || 'asymmetric';
    var cookie = { name: 'Cookie', value: DB.state.session.cookie + ' (platná relace)' };
    if (mode === 'largebody') {
      return {
        method: 'POST', scheme: 'https', host: 'security-lab.cz', path: '/search.php',
        contentType: 'application/x-www-form-urlencoded', query: [], body: [{ name: 'q', value: '(200 MB textu)', tainted: true }],
        headers: [{ name: 'Host', value: 'security-lab.cz' }, { name: 'Content-Length', value: '209715200', danger: true }, cookie],
        elementsTitle: 'Klientský kód útoku (běží v prohlížeči)', elementsMarkup: ATTACK_JS[mode]
      };
    }
    if (mode === 'slowloris') {
      return {
        method: 'GET', scheme: 'https', host: 'security-lab.cz', path: '/search.php',
        query: [{ name: 'q', value: 'a' }], body: [],
        headers: [{ name: 'Host', value: 'security-lab.cz' }, { name: 'X-a', value: 'b  (posíláno po bajtech, nedokončeno)', danger: true }, cookie],
        elementsTitle: 'Klientský kód útoku (běží v prohlížeči)', elementsMarkup: ATTACK_JS[mode]
      };
    }
    var limit = mode === 'legit' ? '20' : (ctx.limit != null ? String(ctx.limit) : (mode === 'asymmetric' ? '999999' : '1000'));
    var q = mode === 'legit' ? 'sluchatka' : 'a';
    return {
      method: 'GET', scheme: 'https', host: 'security-lab.cz', path: '/search.php',
      query: [{ name: 'q', value: q, tainted: mode !== 'legit' }, { name: 'limit', value: limit, tainted: mode !== 'legit' }], body: [],
      headers: [{ name: 'Host', value: 'security-lab.cz' }, cookie],
      elementsTitle: 'Klientský kód útoku (běží v prohlížeči)', elementsMarkup: ATTACK_JS[mode]
    };
  }

  /* ---- scenario --------------------------------------------------------- */
  function buildScenario(host, api) {
    var mode = 'asymmetric';
    var browser = null;
    var limitInput = el('input', { type: 'number', id: 'dos-limit', value: '999999' });
    var qInput = el('input', { type: 'text', id: 'dos-q', value: 'a' });
    function ctx() { return { mode: mode, q: qInput.value, limit: Number(limitInput.value) }; }

    var asymFields = el('div', {}, [
      el('div', { class: 'web-field' }, [el('label', { text: 'Hledaný výraz' }), qInput]),
      el('div', { class: 'web-field' }, [el('label', { text: 'Počet výsledků (limit)' }), limitInput,
        el('div', { class: 'web-hint', text: 'Endpoint přebírá počet výsledků přímo od klienta, bez horní hranice.' })])
    ]);
    var infoNote = el('div', { class: 'web-note' });
    var btn = el('button', { class: 'web-btn', type: 'button', style: 'margin-top:12px',
      onClick: function () { api.attack(ctx()); } });

    function refresh() {
      asymFields.style.display = (mode === 'asymmetric' || mode === 'legit') ? '' : 'none';
      var t = {
        legit: { i: 'Běžné vyhledávání — malý dotaz, rozumný počet výsledků.', b: 'Vyhledat' },
        asymmetric: { i: 'Jediný drobný požadavek s parametrem limit=999999 přiměje server načíst statisíce řádků.', b: 'Vyhledat / exportovat' },
        flood: { i: 'Bez omezení frekvence lze endpoint volat neomezeně rychle (statisíce požadavků).', b: 'Spustit flood (100 000×)' },
        largebody: { i: 'Bez limitu velikosti vstupu server alokuje paměť úměrnou velikosti vstupu (stovky MB textu v těle požadavku).', b: 'Odeslat obří vstup (200 MB)' },
        slowloris: { i: 'Low & slow: stovky spojení s hlavičkami po bajtech, které se nikdy nedokončí — zaplní fond vláken.', b: 'Spustit Slowloris (≈500 spojení)' }
      }[mode];
      infoNote.innerHTML = util.icon('bolt') + '<span>' + t.i + '</span>';
      infoNote.style.display = mode === 'asymmetric' || mode === 'legit' ? 'none' : '';
      btn.innerHTML = util.icon(mode === 'legit' ? 'eye' : 'bug') + t.b;
      if (browser) {
        browser.setUrl(mode === 'largebody' ? '<span class="ed">security-lab.cz</span>/search.php (POST)'
          : '<span class="ed">security-lab.cz</span>/search.php?q=a&limit=999999');
        if (browser.refreshDevtools) browser.refreshDevtools();
      }
    }
    function tab(lbl, mini, m) {
      var t = el('button', { class: 'web-tab' + (m === mode ? ' active' : ''), type: 'button',
        onClick: function () {
          mode = m;
          Array.prototype.forEach.call(host.querySelectorAll('.web-tab'), function (x) { x.classList.remove('active'); });
          t.classList.add('active'); refresh();
        } }, [el('span', { text: lbl }), el('span', { class: 'mini', text: mini })]);
      return t;
    }

    var page = el('div', { class: 'webpage', style: '--w-brand:#7c3aed' }, [
      el('div', { class: 'web-nav' }, [
        el('div', { class: 'web-logo', html: '<span class="lm">' + util.icon('gauge') + '</span>DataKatalog' }),
        el('div', { class: 'web-links' }, [el('span', { text: 'Produkty' }), el('span', { text: 'Export' }), el('span', { text: 'API' })]),
        el('div', { class: 'spacer' }),
        el('div', { class: 'web-acc', text: DB.state.productCount.toLocaleString('cs-CZ') + ' záznamů' })
      ]),
      el('div', { class: 'web-main' }, [
        el('div', { class: 'web-h', text: 'Vyhledávání v katalogu' }),
        el('div', { class: 'web-sub', text: 'Fulltextové vyhledávání a export produktů (aplikační vrstva L7).' }),
        el('div', { class: 'web-tabs' }, [
          tab('Legitimní', 'malý dotaz', 'legit'),
          tab('Asymetrické', 'limit=999999', 'asymmetric'),
          tab('Flood', 'bez rate limitu', 'flood'),
          tab('Obří vstup', 'bez limitu vstupu', 'largebody'),
          tab('Slowloris', 'low & slow', 'slowloris')
        ]),
        el('div', { class: 'web-card' }, [asymFields, infoNote, btn]),
        api.resultEl
      ])
    ]);

    function clientExtra() {
      return el('div', { class: 'dt-sec' }, [
        el('h5', { text: 'Proč projde firewallem (vrstva L7)' }),
        el('div', { class: 'dt-note', html: 'Požadavek je <strong>syntakticky validní</strong> a nese platnou relaci — ' +
          'infrastrukturní firewally ho nerozeznají od běžného provozu. Útok necílí na šířku pásma, ale na ' +
          '<strong>výpočetní zdroje aplikace</strong> (CPU, RAM, fond spojení).' })
      ]);
    }

    refresh();
    browser = util.simBrowser({
      url: '<span class="ed">security-lab.cz</span>/search.php?q=a&limit=999999',
      page: page,
      requestModel: function () { return buildRequest(ctx()); },
      onAttack: function () { api.attack(ctx()); },
      clientExtra: clientExtra
    });
    return browser;
  }

  /* ---- the COHESIVE, copy-pastable server file (search.php) ------------- */
  function serverFile(applied) {
    return {
      lang: 'php', filename: 'search.php',
      parts: [
        { fixed: ['<?php', '// search.php — vyhledavani / export produktu', '', 'session_start();', '',
          '// 1) Timeout databazoveho spojeni a dotazu'] },
        { id: 'timeout', name: 'Timeouty spojení a dotazu',
          vulnLines: ["// Zadny timeout — zaseknuty dotaz obsadi vlakno neomezene dlouho"],
          secureLines: [
            "$pdo->setAttribute(PDO::ATTR_TIMEOUT, 5);            // max 5 s na spojeni",
            "$pdo->exec('SET SESSION MAX_EXECUTION_TIME = 3000'); // max 3 s na dotaz"] },
        { fixed: ['', '// 2) Rate limiting'] },
        { id: 'ratelimit', name: 'Rate limiting',
          vulnLines: ["// Zadny limit frekvence — klient muze endpoint volat nekonecne rychle"],
          secureLines: [
            "if (!rate_limit_check('search', 10, 60)) {",
            "    http_response_code(429); header('Retry-After: 60'); exit('Prilis mnoho pozadavku.');",
            "}"] },
        { fixed: ['', '// 3) Validace a omezeni vstupu'] },
        { id: 'inputlimit', name: 'Validace a omezení vstupu',
          vulnLines: [
            "$q = $_REQUEST['q'] ?? '';                    // z GET i POST, bez omezeni velikosti",
            "$requested = (int) ($_GET['limit'] ?? 20);   // klient diktuje pocet vysledku"],
          secureLines: [
            "$q = trim($_REQUEST['q'] ?? '');",
            "if (mb_strlen($q) < 2 || mb_strlen($q) > 100) { http_response_code(413); exit('Neplatny vstup.'); }",
            "$requested = (int) ($_GET['limit'] ?? 20);",
            "if ($requested > 1000) { http_response_code(413); exit('Prilis velky rozsah.'); }"] },
        { fixed: ['', '// 4) Stránkování a pevny horni limit dotazu'] },
        { id: 'pagination', name: 'Stránkování a pevný limit',
          vulnLines: ["$limit = $requested;                    // bez horniho limitu — LIMIT 999999"],
          secureLines: ["$limit = max(1, min($requested, 50));   // pevny horni limit 50, neobejitelny"] },
        { fixed: [
          '', '// 5) Vykonani a serializace',
          '$sql = "SELECT id, name, price FROM products WHERE name LIKE ? LIMIT $limit";',
          "$stmt = $pdo->prepare($sql);",
          "$stmt->execute(['%' . $q . '%']);",
          "echo json_encode($stmt->fetchAll());", '?>'] }
      ]
    };
  }

  /* ---- buildFlow -------------------------------------------------------- */
  function buildFlow(applied, ctx) {
    ctx = ctx || {};
    var res = SL.backend.dosRequest(ctx, applied);
    var mode = res.mode, nf = res.blockedBy, down = res.success, mitigated = res.mitigated, legit = mode === 'legit';
    var reqHtml = util.flowRequestHtml(buildRequest({ mode: mode, limit: ctx.limit }));
    var steps = [];
    var M = meters(res.meters.cpu, res.meters.mem, res.meters.pool, res.meters.latency);

    var s0 = {
      legit: { d: '<code>fetch(\'/search.php?q=sluchatka&limit=20\')</code>', n: 'Uživatel běžně vyhledá — malý dotaz, rozumný počet výsledků.', f: null },
      asymmetric: { d: 'q=a&limit=<span class="taint">999999</span> &nbsp;(jediný drobný požadavek)', n: 'Útočník odešle jeden validní požadavek s extrémním parametrem <strong>limit</strong>. Asymetrie: minimální vstup, obří zátěž.', f: 'unboundedQuery' },
      flood: { d: '<span class="taint">for (i=0; i<100000; i++) fetch(\'/search.php?q=a\')</span>', n: 'JavaScript v prohlížeči volá endpoint neomezeně rychle — bez rate limitu server nestíhá.', f: 'noRateLimit' },
      largebody: { d: '<span class="taint">POST /search.php · tělo 200 MB (obří vstup)</span>', n: 'Útočník pošle obří vstup v těle požadavku — server alokuje paměť úměrnou jeho velikosti, bez horní hranice.', f: 'noInputLimit' },
      slowloris: { d: '<span class="taint">~500 spojení, hlavičky po bajtech, nedokončené</span>', n: 'Stovky „pomalých" spojení drží vlákna serveru otevřená — nikdy se nedokončí.', f: 'noTimeout' }
    }[mode];
    steps.push({ stage: 0, dataLabel: legit ? 'Běžný požadavek' : 'Klientský útok', data: { html: s0.d },
      note: s0.n, noteState: legit ? 'neutral' : 'danger', flaw: s0.f, meters: meters(7, 9, mode === 'slowloris' ? 20 : 10, 45) });

    steps.push({ stage: 1, dataLabel: 'Požadavek prochází firewallem', data: { html: reqHtml },
      note: 'Požadavek je syntakticky validní a nese platnou relaci — projde infrastrukturními firewally bez povšimnutí (L7 útok).',
      noteState: legit ? 'neutral' : 'danger', flaw: legit ? null : s0.f, meters: meters(9, 11, mode === 'slowloris' ? 45 : 12, mode === 'slowloris' ? 200 : 80) });

    // Stage 2 — BACKEND (rate limit / input validation)
    if (legit) {
      steps.push({ stage: 2, dataLabel: 'Zpracování na serveru', data: { html: 'Malý dotaz &rarr; rychlá odpověď' },
        note: 'Legitimní požadavek server obslouží okamžitě — zdroje zůstávají v klidu.', noteState: 'neutral', meters: meters(14, 16, 12, 70) });
    } else if (nf && !mitigated) {
      var map = {
        pagination: { snip: S.pagination, hl: [6, 7], code: 'Server ořízne LIMIT na <strong>50</strong> (MAX_RESULTS_PER_PAGE)',
          note: 'Klíčové <code>min($requested, 50)</code>: ať klient zadá cokoliv, server nikdy nevrátí víc než pevné maximum.' },
        inputlimit: { snip: S.validateInput, hl: mode === 'largebody' ? [5, 6, 7] : [8, 9, 10], code: mode === 'largebody' ? 'Vstup přesahuje 100 znaků &rarr; <strong>413 Request Entity Too Large</strong>' : 'limit=999999 přesahuje 1000 &rarr; <strong>413</strong>',
          note: 'Vstup překračující povolený rozsah/velikost je odmítnut dřív, než se spustí jakékoliv náročné zpracování.' },
        ratelimit: { snip: S.rateLimit, hl: [9, 10, 11], code: 'Po několika voláních &rarr; <strong>429 Too Many Requests</strong>',
          note: 'Rate limiting omezí počet volání v časovém okně a opakované spouštění nákladného endpointu zastaví.' },
        timeout: { snip: S.timeout, hl: [7, 8], code: 'Nedokončené spojení uzavřeno timeoutem',
          note: 'Spojení, které se v daném čase nedokončí, server sám uzavře a uvolní vlákno — Slowloris nemá jak držet vlákna.' }
      }[nf];
      steps.push({ stage: 2, dataLabel: 'Server uplatní obranné opatření', data: { html: map.code }, dataSafe: true,
        code: Object.assign({ title: 'search.php — ' + fixTitle(nf), safe: true, hl: map.hl }, map.snip),
        note: map.note, noteState: 'safe', fix: nf, fixLabel: fixTitle(nf), meters: meters(10, 12, 10, 45) });
    } else {
      var vulnMap = {
        asymmetric: { snip: S.unboundedQuery, hl: [4, 5, 6], code: 'LIMIT <span class="taint">' + res.requested.toLocaleString('cs-CZ') + '</span> — bez ověření',
          note: 'Aplikace bezmyšlenkovitě použije hodnotu limit z požadavku. Vlákno se chystá načíst statisíce řádků.' },
        flood: { snip: S.noRateLimit, hl: [3, 4], code: 'Každé z desetitisíců volání spustí dotaz',
          note: 'Bez sledování frekvence server obsluhuje flood požadavků, dokud nevyčerpá CPU a fond spojení.' },
        largebody: { snip: S.noInputLimit, hl: [3, 4], code: 'Server načítá 200 MB vstupu do paměti',
          note: 'Bez limitu velikosti server alokuje paměť úměrnou tělu — pár takových požadavků vyčerpá RAM.' },
        slowloris: { snip: S.noTimeout, hl: [3, 4], code: 'Každé spojení čeká na dokončení &rarr; <span class="taint">vlákna se plní</span>',
          note: 'Bez timeoutu server drží každé „pomalé" spojení a čeká na jeho dokončení — fond vláken se zaplňuje.' }
      }[mode];
      steps.push({ stage: 2, dataLabel: mitigated ? 'Server (timeout jen zmírní dopad)' : 'Server přebírá zátěž', data: { html: vulnMap.code },
        code: Object.assign({ title: 'search.php — zranitelné', hl: vulnMap.hl }, vulnMap.snip),
        note: mitigated ? 'Dotaz běží, ale po 3 s ho timeout ukončí — dopad je zmírněn, ne odstraněn. Pro plnou ochranu je nutné i stránkování/validace.' : vulnMap.note,
        noteState: mitigated ? 'warn' : 'danger', flaw: mitigated ? null : s0.f, fix: mitigated ? 'timeout' : null, fixLabel: mitigated ? fixTitle('timeout') : null,
        meters: meters(mitigated ? 55 : 68, mitigated ? 44 : 60, mitigated ? 50 : 72, mitigated ? 2500 : 9000) });
    }

    // Stage 3 — DATABÁZE / ZDROJE
    if (legit) {
      steps.push({ stage: 3, dataLabel: 'Databáze', data: { html: 'Vráceno ≤ 20 řádků — zanedbatelná zátěž' },
        note: 'Zdroje serveru zůstávají v bezpečných mezích.', noteState: 'neutral', meters: meters(13, 15, 11, 60) });
    } else if (down) {
      steps.push({ stage: 3, dataLabel: mode === 'slowloris' ? 'Fond vláken' : mode === 'largebody' ? 'Alokace paměti' : 'Databáze / CPU',
        data: { html: mode === 'asymmetric' ? 'Načteno <span class="taint">' + res.rowsTouched.toLocaleString('cs-CZ') + '</span> z ' + res.totalRows.toLocaleString('cs-CZ') + ' řádků &rarr; serializace do JSON'
          : mode === 'slowloris' ? '<span class="taint">~500 / 500</span> vláken obsazeno nedokončenými spojeními'
          : mode === 'largebody' ? '<span class="taint">RAM 100 %</span> — paměť vyčerpána obřím vstupem'
          : '<span class="taint">CPU 98 %</span> — floodem vyčerpán fond spojení' },
        note: mode === 'asymmetric' ? 'Server musí celou výseč tabulky načíst, zpracovat a serializovat v rámci jediného požadavku.'
          : mode === 'slowloris' ? 'Veškerá obslužná vlákna jsou obsazena — server nemá kapacitu přijmout nové spojení.'
          : 'Zdroje serveru jsou vyčerpány.', noteState: 'danger', flaw: s0.f, meters: M });
    } else {
      steps.push({ stage: 3, dataLabel: mode === 'slowloris' ? 'Fond zdrojů' : 'Databáze',
        data: { html: mitigated ? 'Dotaz po 3 s ukončen &rarr; vlákno uvolněno' : mode === 'asymmetric' ? 'Nejvýše <strong>' + (res.effectiveLimit || 50) + '</strong> řádků — zátěž zanedbatelná' : 'Zdroje v bezpečných mezích' },
        dataSafe: !mitigated, note: mitigated ? 'Timeout uvolnil vlákno, ale zátěž během těch 3 s proběhla — dopad omezen, ne odstraněn.' : 'Útok nedokáže vyvolat vyčerpání zdrojů.',
        noteState: mitigated ? 'warn' : 'safe', fix: nf, fixLabel: fixTitle(nf), meters: M });
    }

    // Stage 4 — ODPOVĚĎ (dostupnost)
    var outcome;
    if (legit) {
      steps.push({ stage: 4, dataLabel: 'Dostupnost služby', data: { html: '<strong>HTTP 200</strong> · odpověď do ' + (M[3].display) },
        note: 'Služba reaguje normálně — běžný provoz.', noteState: 'neutral', blocked: true, meters: M });
      outcome = { state: 'neutral', html: '<div class="sr-title">' + util.icon('check') + 'Služba reaguje normálně</div>' +
        'Legitimní požadavek obsloužen okamžitě — zdroje v klidu.' };
    } else if (down) {
      steps.push({ stage: 4, dataLabel: 'Dostupnost služby pro legitimní uživatele', data: { html: '<strong>HTTP 503 / timeout</strong> · legitimní uživatelé odmítnuti' },
        note: '<strong>Útok uspěl.</strong> Vyčerpáním zdrojů je služba nedostupná — odepření služby na aplikační vrstvě.',
        noteState: 'danger', flaw: s0.f, blocked: false, meters: M });
      outcome = { state: 'danger', html: '<div class="sr-title">' + util.icon('alert') + 'Služba nedostupná</div>' +
        ({ asymmetric: 'Jediný požadavek limit=999999 vyčerpal zdroje serveru.', flood: 'Flood požadavků vyčerpal CPU a fond spojení.', largebody: 'Obří vstup v těle požadavku vyčerpal paměť serveru.', slowloris: 'Slowloris zaplnil fond vláken — server odmítá legitimní uživatele.' }[mode]) };
    } else if (mitigated) {
      steps.push({ stage: 4, dataLabel: 'Dostupnost služby', data: { html: '<strong>Dotaz po 3 s ukončen</strong> · služba degradovaná, ale dostupná' },
        note: '<strong>Dopad omezen.</strong> Timeout zabránil úplnému zaseknutí vlákna; pro plnou ochranu je ale třeba i stránkování/validace vstupu.',
        noteState: 'warn', fix: 'timeout', fixLabel: fixTitle('timeout'), blocked: false, meters: M });
      outcome = { state: 'warn', html: '<div class="sr-title">' + util.icon('alert') + 'Dopad omezen (timeout)</div>' +
        'Timeout zabránil úplnému zaseknutí, ale zátěž proběhla. Přidejte stránkování / validaci vstupu.' };
    } else {
      steps.push({ stage: 4, dataLabel: 'Dostupnost služby', data: { html: '<strong>HTTP 200</strong> · služba reaguje normálně' }, dataSafe: true,
        note: '<strong>Útok zablokován.</strong> Uplatnilo se opatření: <em>' + util.escapeHtml(fixTitle(nf)) + '</em>. Zdroje zůstaly v bezpečných mezích.',
        noteState: 'safe', fix: nf, fixLabel: fixTitle(nf), blocked: true, meters: M });
      outcome = { state: 'safe', html: '<div class="sr-title">' + util.icon('shield') + 'Útok zablokován</div>' +
        'Zdroje serveru zůstaly v bezpečných mezích. Aktivní opatření: <code>' + util.escapeHtml(fixTitle(nf)) + '</code>.' };
    }

    return { steps: steps, outcome: outcome };
  }

  SL.composeVuln('dos', { index: 5, buildRequest: buildRequest, serverFile: serverFile,
    scenario: { build: buildScenario }, buildFlow: buildFlow });
})(SecurityLab);
