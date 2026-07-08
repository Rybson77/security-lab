/* ============================================================================
   vulns/bac-idor.js — Broken Access Control & IDOR. Same interactive model as
   SQLi/XSS/CSRF: client portal + "Síť" (client-side attack code) on the left,
   ONE cohesive copy-pastable account.php with per-section toggles on the right.
   Modes: legitimate, horizontal IDOR, vertical (force browsing), enumeration,
   and a direct API/AJAX call.
   ========================================================================== */
(function (SL) {
  'use strict';
  var util = SL.util, el = util.el, S = SL.snippets.bacidor;
  var DB = SL.db;

  function fixTitle(id) {
    var f = SL.content.bacidor.fixes.filter(function (x) { return x.id === id; })[0];
    return f ? f.title : id;
  }
  function initials(name) {
    return name.split(/\s+/).map(function (w) { return w.charAt(0); }).join('').slice(0, 2).toUpperCase();
  }

  var EVA_UUID = 'a3f8c21d-4b7e-4f2a-9c3e-1d8e7f6a5b4c';

  var ATTACK_JS = {
    legit:
"// bezne nacteni vlastniho uctu\nlocation.href = '/account.php?user_id=1024';",
    horizontal:
"// utocnik jen zmeni cislo v adresnim radku prohlizece\nlocation.href = '/account.php?user_id=1025';",
    leaked:
"// UUID neni tajne — unika ve sdilenych odkazech, Referer hlavicce, cache, logach.\n" +
"// Utocnik Evino UUID nejak ziskal (napr. z preposlaneho odkazu):\n" +
"const uuid = 'a3f8c21d-4b7e-4f2a-9c3e-1d8e7f6a5b4c';\n" +
"fetch('/account.php?id=' + uuid).then(r => r.json());",
    vertical:
"// admin akce zavolana primo, bez tlacitka v UI (force browsing)\nlocation.href = '/account.php?user_id=1025&action=delete';",
    enumerate:
"// projede vsechna ID a sesbira vsechny existujici ucty\nconst stolen = [];\nfor (let id = 1000; id < 9999; id++) {\n  fetch('/account.php?user_id=' + id)\n    .then(r => r.ok ? r.json() : null)\n    .then(u => u && stolen.push(u));\n}",
    api:
"// primo zavola JSON API endpoint, uplne mimo uzivatelske rozhrani\nfetch('/api/get-account.php?id=1025')\n  .then(r => r.json())\n  .then(data => console.log(data)); // osobni udaje ciziho uzivatele"
  };

  /* ---- request model ---------------------------------------------------- */
  function buildRequest(ctx) {
    var mode = ctx.mode || 'horizontal';
    var legit = mode === 'legit';
    var leaked = mode === 'leaked';
    var isApi = mode === 'api';
    var pname = (isApi || leaked) ? 'id' : 'user_id';
    var tid = leaked ? EVA_UUID : (ctx.targetId != null ? String(ctx.targetId) : (legit ? '1024' : '1025'));
    var query = [{ name: pname, value: tid, tainted: !legit }];
    if (mode === 'vertical') query.push({ name: 'action', value: 'delete', tainted: true });

    var headers = [{ name: 'Host', value: 'security-lab.cz' }];
    if (isApi || leaked) headers.push({ name: 'Accept', value: 'application/json', dim: true });
    if (leaked) headers.push({ name: 'Referer', value: 'https://mail.example.com/ (přeposlaný odkaz)', dim: true });
    headers.push({ name: 'Cookie', value: DB.state.session.cookie + ' (jan.novak · user_id=1024 · role=customer)' });

    return {
      method: 'GET', scheme: 'https', host: 'security-lab.cz',
      path: isApi ? '/api/get-account.php' : '/account.php',
      query: query, body: [], headers: headers,
      cookie: { value: DB.state.session.cookie, attached: true },
      elementsTitle: 'Klientský kód útoku (běží v prohlížeči)',
      elementsMarkup: ATTACK_JS[mode]
    };
  }

  /* ---- account cards (rendered on the page) ---------------------------- */
  function profileCard(user, danger) {
    var card = el('div', { class: 'web-card' });
    if (danger) card.appendChild(el('div', { class: 'web-result danger', html:
      '<div class="wr-title">' + util.icon('alert') + 'Neoprávněný přístup k cizímu účtu</div>' +
      'Zobrazujete soukromá data uživatele <code>' + util.escapeHtml(user.username) + '</code>, přestože jste ' +
      'přihlášen jako jan.novak. Klasický IDOR.' }));
    card.appendChild(el('div', { style: 'display:flex;align-items:center;gap:12px;margin' + (danger ? '-top:14px;margin' : '') + '-bottom:12px' }, [
      el('span', { class: 'web-avatar', style: 'width:42px;height:42px;font-size:15px', text: initials(user.name) }),
      el('div', {}, [
        el('div', { class: 'web-h', style: 'font-size:15px', text: user.name }),
        el('div', { class: 'web-muted', html: util.escapeHtml(user.username) + ' · user_id ' + user.user_id +
          ' · <span class="web-badge role">' + util.escapeHtml(user.role) + '</span>' })
      ])
    ]));
    card.appendChild(el('table', { class: 'web-table' }, [
      el('tr', { html: '<td class="k">E-mail</td><td>' + util.escapeHtml(user.email) + '</td>' }),
      el('tr', { html: '<td class="k">Telefon</td><td>' + util.escapeHtml(user.phone) + '</td>' }),
      el('tr', { html: '<td class="k">Číslo zákazníka</td><td>CZ-' + user.user_id + '</td>' })
    ]));
    return card;
  }
  function harvestCard(users) {
    var card = el('div', { class: 'web-card' }, [
      el('div', { class: 'web-result danger', html: '<div class="wr-title">' + util.icon('alert') +
        'Hromadný únik dat (enumerace)</div>Skript projel sekvenční ID a stáhl <strong>' + users.length +
        '</strong> účtů. V řádu minut lze takto exfiltrovat celou databázi.' })
    ]);
    var rows = el('div', { style: 'margin-top:12px' });
    users.forEach(function (u) {
      rows.appendChild(el('div', { class: 'web-row' }, [
        el('span', { class: 'web-avatar', style: 'width:26px;height:26px;font-size:10px', text: initials(u.name) }),
        el('div', { class: 'rt', html: '<strong>' + util.escapeHtml(u.name) + '</strong> · ' + util.escapeHtml(u.email) }),
        el('span', { class: 'web-badge', text: 'user_id ' + u.user_id })
      ]));
    });
    card.appendChild(rows);
    return card;
  }
  function deletedCard(id) {
    return el('div', { class: 'web-card' }, [el('div', { class: 'web-result danger', html:
      '<div class="wr-title">' + util.icon('alert') + 'Účet smazán</div>Administrátorská akce proběhla: účet ' +
      '<code>user_id=' + id + '</code> byl odstraněn běžným zákazníkem (vertikální eskalace).' })]);
  }
  function deniedCard(code, msg) {
    return el('div', { class: 'web-card' }, [el('div', { class: 'web-result safe', html:
      '<div class="wr-title">' + util.icon('shield') + code + '</div>' + msg })]);
  }

  /* ---- scenario --------------------------------------------------------- */
  function buildScenario(host, api) {
    var mode = 'horizontal';
    var lastCtx = null, browser = null;
    var idInput = el('input', { type: 'number', id: 'idor-id', value: '1025' });
    var idField = el('div', { class: 'web-field' }, [el('label', { text: 'Parametr user_id v URL' }), idInput]);
    var hint = el('div', { class: 'web-hint' });
    function ctx() {
      var tid = mode === 'legit' ? 1024 : mode === 'leaked' ? 1025 : Number(idInput.value);
      return { mode: mode, targetId: tid };
    }

    var me = DB.findUserByUserId(1024);
    var accTitle = el('div', { class: 'web-h', text: 'Můj účet' });
    var accSub = el('div', { class: 'web-sub', text: 'Přehled vašich osobních údajů.' });
    var accView = el('div', {}, profileCard(me, false));

    function renderResult(c) {
      var res = SL.backend.idorAccess(c, api.fixesApplied());
      var isApi = c.mode === 'api';
      var url = isApi ? '/api/get-account.php?id=' + c.targetId
        : c.mode === 'leaked' ? '/account.php?id=' + EVA_UUID
        : '/account.php?user_id=' + c.targetId + (c.mode === 'vertical' ? '&action=delete' : '');
      if (browser) browser.setUrl('<span class="ed">security-lab.cz</span>' + url);
      util.clear(accView);
      if (c.mode === 'legit') {
        accTitle.textContent = 'Můj účet'; accSub.textContent = 'Přehled vašich osobních údajů.';
        accView.appendChild(profileCard(res.data, false));
        return;
      }
      if (!res.success) {
        accTitle.textContent = 'Výsledek'; accSub.textContent = 'Přístup vyhodnotil server.';
        var e = res.blockedBy === 'uuid'
          ? { c: 'HTTP 400 — neplatný identifikátor', m: 'Server očekává UUID; sekvenční číslo neprojde formátem.' }
          : res.blockedBy === 'leastprivApp'
          ? { c: 'HTTP 403 — přístup odepřen', m: 'Nedostatečná oprávnění pro administrátorskou akci.' }
          : { c: 'HTTP 404 — nenalezeno', m: 'Požadovaný záznam nebyl nalezen (nepatří vám). Server nerozlišuje „neexistuje" od „není váš".' };
        accView.appendChild(deniedCard(e.c, e.m));
        return;
      }
      accTitle.textContent = 'Výsledek'; accSub.textContent = 'Server vrátil data.';
      if (c.mode === 'enumerate') accView.appendChild(harvestCard(res.harvested));
      else if (c.mode === 'vertical') accView.appendChild(deletedCard(c.targetId));
      else accView.appendChild(profileCard(res.data, true));
    }
    function fire() { var c = ctx(); lastCtx = c; api.attack(c); renderResult(c); if (browser) browser.showPage(); }

    function refresh() {
      idField.style.display = (mode === 'enumerate' || mode === 'legit' || mode === 'leaked') ? 'none' : '';
      hint.textContent = mode === 'horizontal' ? 'Jste přihlášen jako jan.novak (1024). Zkuste 1025 (účet Evy).'
        : mode === 'vertical' ? 'Admin akci vyvoláte přímo z URL (tlačítko v UI nevidíte).'
        : mode === 'api' ? 'API endpoint volaný AJAXem — úplně mimo UI.'
        : mode === 'leaked' ? 'Identifikátory jsou UUID (obrana zapnutá). Útočník ale Evino UUID získal ze sdíleného odkazu.' : '';
    }
    function tab(lbl, mini, m) {
      var t = el('button', { class: 'web-tab' + (m === mode ? ' active' : ''), type: 'button',
        onClick: function () {
          mode = m; lastCtx = null;
          Array.prototype.forEach.call(host.querySelectorAll('.web-tab'), function (x) { x.classList.remove('active'); });
          t.classList.add('active'); refresh();
          if (browser && browser.refreshDevtools) browser.refreshDevtools();
        } }, [el('span', { text: lbl }), el('span', { class: 'mini', text: mini })]);
      return t;
    }

    var page = el('div', { class: 'webpage', style: '--w-brand:#2563eb' }, [
      el('div', { class: 'web-nav' }, [
        el('div', { class: 'web-logo', html: '<span class="lm">' + util.icon('key') + '</span>KlientPortál' }),
        el('div', { class: 'web-links' }, [el('span', { text: 'Přehled' }), el('span', { text: 'Faktury' }), el('span', { text: 'Profil' })]),
        el('div', { class: 'spacer' }),
        el('div', { class: 'web-acc', html: '<span class="web-avatar">JN</span>jan.novak' })
      ]),
      el('div', { class: 'web-main' }, [
        accTitle, accSub, accView,
        el('div', { class: 'web-card', style: 'margin-top:12px' }, [
          el('div', { class: 'web-muted', style: 'margin-bottom:8px', text: 'Demonstrace útoku na řízení přístupu:' }),
          el('div', { class: 'web-tabs' }, [
            tab('Legitimní', 'vlastní účet', 'legit'),
            tab('Horizontální', 'cizí účet', 'horizontal'),
            tab('Vertikální', 'admin akce', 'vertical'),
            tab('Enumerace', 'sběr všech', 'enumerate'),
            tab('Únik UUID', 'sdílený odkaz', 'leaked'),
            tab('API / AJAX', 'mimo UI', 'api')
          ]),
          idField, hint,
          el('button', { class: 'web-btn', type: 'button', onClick: fire,
            html: util.icon('bug') + 'Odeslat požadavek' }),
          api.resultEl
        ])
      ])
    ]);

    // Client-side note: identity comes from the session, not the URL.
    function clientExtra() {
      return el('div', { class: 'dt-sec' }, [
        el('h5', { text: 'Identita: relace vs. parametr z URL' }),
        el('div', { class: 'dt-note', html: 'Přihlášená identita je <strong>user_id 1024 (customer)</strong> ' +
          '— ta je v relaci a nedá se zfalšovat. Parametr v URL ale míří jinam. Server nesmí věřit hodnotě z URL, ' +
          'musí identitu i oprávnění brát z relace.' }),
        el('div', { class: 'dt-row', html: '<span class="dt-k">$_SESSION[\'user_id\']</span><span class="dt-v">1024</span>' }),
        el('div', { class: 'dt-row', html: '<span class="dt-k">parametr v URL</span><span class="dt-v taint">' +
          (mode === 'legit' ? '1024' : util.escapeHtml(String(idInput.value))) + '</span>' })
      ]);
    }

    refresh();
    browser = util.simBrowser({
      url: '<span class="ed">security-lab.cz</span>/account.php?user_id=1025',
      page: page,
      requestModel: function () { return buildRequest(ctx()); },
      onAttack: fire,
      onRebuild: function () { if (lastCtx) renderResult(lastCtx); },
      clientExtra: clientExtra
    });
    return browser;
  }

  /* ---- the COHESIVE, copy-pastable server file (account.php) ------------ */
  function serverFile(applied) {
    return {
      lang: 'php', filename: 'account.php',
      parts: [
        { fixed: ['<?php', '// account.php — pristup k uctu klientskeho portalu', '',
          "session_start();",
          "if (!isset($_SESSION['user_id'])) { http_response_code(401); exit('Neprihlasen.'); }",
          "$sessionUser = (int) $_SESSION['user_id'];",
          "$isAdmin     = (($_SESSION['role'] ?? '') === 'admin');", '',
          '// 1) Identifikator objektu z URL'] },
        { id: 'uuid', name: 'Identifikátor objektu',
          vulnLines: ["$id = (int) ($_GET['user_id'] ?? 0);   // sekvencni cislo — snadno uhadnutelne"],
          secureLines: [
            "$id = $_GET['id'] ?? '';                 // verejny identifikator = UUID v4",
            "if (!preg_match('/^[0-9a-f-]{36}$/i', $id)) { http_response_code(400); exit('Neplatny id.'); }"] },
        { fixed: ['', '// 2) Autorizace podle role (admin akce vyzaduji opravneni)'] },
        { id: 'leastprivApp', name: 'Autorizace dle role',
          vulnLines: ["// Role se neoveruje — kazdy prihlaseny projde i na admin akci"],
          secureLines: [
            "if (($_GET['action'] ?? 'view') !== 'view' && !$isAdmin) {",
            "    http_response_code(403); exit('Nedostatecna opravneni.');",
            "}"] },
        { fixed: ['', '// 3) Overeni vlastnictvi zaznamu'] },
        { id: 'ownership', name: 'Autorizační kontrola (vlastnictví)',
          vulnLines: ["// Vlastnictvi se neoveruje — vrati se ucet podle ID z URL"],
          secureLines: [
            "// Uzivatel smi jen ke svemu uctu (admin ke vsem)",
            "if ($id !== $sessionUser && !$isAdmin) {",
            "    http_response_code(404); exit('Zaznam nenalezen.');",
            "}"] },
        { fixed: [
          '', '// 4) Provedeni akce',
          "if (($_GET['action'] ?? 'view') === 'delete') {",
          "    $pdo->prepare('DELETE FROM users WHERE user_id = ?')->execute([$id]);",
          "    exit('Ucet smazan.');",
          "}",
          "$stmt = $pdo->prepare('SELECT user_id, name, email, phone FROM users WHERE user_id = ?');",
          "$stmt->execute([$id]);",
          "echo json_encode($stmt->fetch());", '?>'] }
      ]
    };
  }

  /* ---- buildFlow -------------------------------------------------------- */
  function buildFlow(applied, ctx) {
    ctx = ctx || {};
    var res = SL.backend.idorAccess(ctx, applied);
    var mode = res.mode, nf = res.blockedBy, tid = res.targetId;
    var legit = mode === 'legit';
    var steps = [];
    var reqHtml = util.flowRequestHtml(buildRequest({ mode: mode, targetId: tid }));

    // Stage 0 — KLIENT
    var s0 = {
      legit: { d: '<code>location = "/account.php?user_id=1024"</code>', n: 'Uživatel si zobrazí svůj vlastní účet — běžná akce.' },
      horizontal: { d: 'account.php?user_id=<span class="taint">' + tid + '</span> &nbsp;(vlastní je 1024)',
        n: 'Útočník v adresním řádku změní <strong>user_id</strong> ze svého (1024) na cizí (' + tid + '). Žádné nástroje nejsou potřeba.' },
      leaked: { d: 'account.php?id=<span class="taint">' + EVA_UUID + '</span>',
        n: 'Identifikátory jsou <strong>UUID</strong> (obrana „Náhrada za UUID" zapnutá). Útočník ale Evino UUID ' +
          'získal — UUID není tajné, uniká ve sdílených odkazech, hlavičce Referer, cache prohlížeče nebo v logách.' },
      vertical: { d: '<span class="taint">account.php?user_id=' + tid + '&action=delete</span>',
        n: 'Běžný zákazník zadá přímo adresu administrátorské akce. To, že tlačítko v UI nevidí, není řízením přístupu (force browsing).' },
      enumerate: { d: '<span class="taint">for (id=1000; id<9999; id++) fetch(\'/account.php?user_id=\'+id)</span>',
        n: 'JavaScript v prohlížeči projede všechna sekvenční ID a sesbírá odpovědi — automatizovaný výčtový útok.' },
      api: { d: '<span class="taint">fetch(\'/api/get-account.php?id=' + tid + '\')</span>',
        n: 'Útočník volá JSON API endpoint přímo, úplně mimo uživatelské rozhraní. API endpointy bývají na autorizaci zapomenuty.' }
    }[mode];
    steps.push({ stage: 0, dataLabel: legit ? 'Vlastní účet' : 'Manipulace na klientovi', data: { html: s0.d },
      note: s0.n, noteState: legit ? 'neutral' : 'danger', flaw: legit ? null : (mode === 'vertical' ? 'roleOnly' : mode === 'api' ? 'noApiAuth' : mode === 'enumerate' ? 'sequentialId' : mode === 'leaked' ? 'exposedId' : 'noOwnership') });

    // Stage 1 — HTTP POŽADAVEK
    steps.push({ stage: 1, dataLabel: 'Požadavek se session přihlášeného uživatele', data: { html: reqHtml },
      note: 'Identita v relaci patří uživateli <strong>1024 (customer)</strong>' + (legit ? ' a míří na jeho vlastní účet.'
        : ', ale parametr v URL míří na <strong>' + tid + '</strong>. Otázka: ověří server oprávnění?'),
      noteState: legit ? 'neutral' : 'danger', flaw: legit ? null : 'noOwnership' });

    // Stage 2 — BACKEND
    if (legit) {
      steps.push({ stage: 2, dataLabel: 'Autorizace na serveru', data: { html: 'user_id z URL = session (1024) &rarr; <strong>povoleno</strong>' },
        note: 'Požadavek míří na vlastní účet — všechny kontroly projdou. Obrany nebrání legitimnímu přístupu.', noteState: 'neutral' });
    } else if (!nf) {
      var vulnCode = mode === 'vertical' ? S.roleOnly : mode === 'api' ? S.noApiAuth : S.noOwnership;
      steps.push({ stage: 2, dataLabel: 'Autorizace na serveru',
        data: { html: mode === 'vertical' ? 'Role se neověřuje &rarr; <strong>admin akce povolena</strong> zákazníkovi'
          : mode === 'leaked' ? 'UUID <span class="taint">' + EVA_UUID.slice(0, 13) + '…</span> je platné &rarr; SELECT vrátí účet <strong>(bez ověření vlastnictví)</strong>'
          : 'SELECT … WHERE user_id = <span class="taint">' + tid + '</span> &nbsp;<strong>(bez ověření vlastnictví)</strong>' },
        code: Object.assign({ title: 'account.php — zranitelné', hl: mode === 'vertical' ? [4, 7, 8] : [6, 7, 8] }, vulnCode),
        note: mode === 'vertical' ? 'Server neověří roli volajícího — destruktivní akci provede i běžný uživatel.'
          : mode === 'leaked' ? 'UUID prošlo (je platné), ale server <strong>neověří vlastnictví</strong>. Nepředvídatelnost ' +
            'UUID nic nezmění — kdo ho jednou získá, projde. Proto <strong>UUID není autorizace</strong> — je to jen ztížení ' +
            'hádání (security through obscurity), ne uznávaná obrana.'
          : 'Dotaz vyhledá záznam <strong>jen podle ID z URL</strong> a neptá se, zda patří přihlášenému uživateli.',
        noteState: 'danger', flaw: mode === 'vertical' ? 'roleOnly' : mode === 'leaked' ? 'exposedId' : 'noOwnership' });
    } else {
      var map = {
        ownership: { snip: S.ownership, hl: [8, 9, 10], code: mode === 'vertical' ? 'kontrola vlastnictví/role &rarr; 403' : 'WHERE … AND user_id = 1024 (ze session) &rarr; 0 řádků',
          note: 'Dotaz kombinuje ID objektu s ID uživatele ze session (nebo ověří vlastnictví). Cizí záznam se vyhodnotí, jako by neexistoval.' },
        uuid: { snip: S.uuid, hl: [3, 4, 5], code: 'sekvenční ' + tid + ' neprojde formátem UUID &rarr; 400',
          note: 'Identifikátory jsou nepředvídatelné UUID — útočník nemůže platné ID uhodnout ani iterovat. (Pozor: kdo UUID získá, projde — nutná je i kontrola vlastnictví.)' },
        leastprivApp: { snip: S.leastPrivApp, hl: [10, 11, 12], code: 'authorize(\'user.manage\') &rarr; role customer &rarr; 403',
          note: 'Centralizovaná funkce authorize() ověří oprávnění role před zpracováním. Běžný zákazník admin akci neprovede.' }
      }[nf];
      steps.push({ stage: 2, dataLabel: 'Autorizace na serveru', data: { html: '<strong>' + map.code + '</strong>' }, dataSafe: true,
        code: Object.assign({ title: 'account.php — ' + fixTitle(nf), safe: true, hl: map.hl }, map.snip),
        note: map.note, noteState: 'safe', fix: nf, fixLabel: fixTitle(nf) });
    }

    // Stage 3 — DATABÁZE
    if (res.success && !legit) {
      steps.push({ stage: 3, dataLabel: 'Operace v databázi',
        data: { html: mode === 'enumerate' ? 'Vráceno <span class="taint">' + res.harvested.length + ' záznamů</span> (iterací přes ID)'
          : mode === 'vertical' ? 'DELETE FROM users WHERE user_id = <span class="taint">' + tid + '</span> &rarr; smazáno'
          : 'Vrácen řádek: <span class="taint">' + util.escapeHtml(res.data.username + ' · ' + res.data.email) + '</span>' },
        note: mode === 'enumerate' ? 'Databáze vrátí data všech uživatelů — hromadný únik.'
          : mode === 'vertical' ? 'Destruktivní příkaz proběhne — cizí účet je smazán.'
          : 'Databáze vrátí citlivá data cizího uživatele.',
        noteState: 'danger', flaw: mode === 'enumerate' ? 'sequentialId' : mode === 'vertical' ? 'roleOnly' : 'noOwnership' });
    } else if (legit) {
      steps.push({ stage: 3, dataLabel: 'Operace v databázi', data: { html: 'Vrácen vlastní účet (user_id 1024).' },
        note: 'Databáze vrátí data přihlášeného uživatele.', noteState: 'neutral' });
    } else {
      steps.push({ stage: 3, dataLabel: 'Operace v databázi', data: { html: '<strong>Žádný výsledek / neprovedeno</strong>' }, dataSafe: true,
        note: 'Datová vrstva nevrátí ani neprovede nic — přístup byl zamítnut dřív.', noteState: 'safe', fix: nf, fixLabel: fixTitle(nf) });
    }

    // Stage 4 — ODPOVĚĎ
    var outcome;
    if (legit) {
      steps.push({ stage: 4, dataLabel: 'Odpověď serveru', data: { html: '<strong>HTTP 200</strong> · zobrazen vlastní účet' },
        note: 'Legitimní přístup k vlastnímu účtu proběhl normálně — zapnuté obrany mu nebrání.', noteState: 'neutral', blocked: true });
      outcome = { state: 'neutral', html: '<div class="sr-title">' + util.icon('check') + 'Vlastní účet zobrazen</div>' +
        'Přístup k vlastnímu účtu — normální provoz. Obrany proti IDOR legitimní přístup neblokují.' };
    } else if (res.success) {
      var m4 = mode === 'horizontal'
        ? { t: 'Cizí účet zpřístupněn', h: 'Zobrazena data uživatele <code>' + util.escapeHtml(res.data.username) + '</code> (user_id ' + tid + ').' }
        : mode === 'api'
        ? { t: 'Cizí data přes API', h: 'API vrátilo osobní údaje uživatele <code>' + util.escapeHtml(res.data.username) + '</code> přímým voláním.' }
        : mode === 'enumerate'
        ? { t: 'Hromadný únik dat', h: 'Enumerací staženo <code>' + res.harvested.length + '</code> účtů. Takto lze exfiltrovat celou databázi.' }
        : mode === 'leaked'
        ? { t: 'UUID nestačilo', h: 'Přístup k účtu <code>' + util.escapeHtml(res.data.username) + '</code> přes získané UUID prošel — ' +
            'UUID není autorizace. Zablokuje to jedině kontrola vlastnictví.' }
        : { t: 'Admin akce provedena', h: 'Účet <code>user_id=' + tid + '</code> byl smazán běžným zákazníkem.' };
      steps.push({ stage: 4, dataLabel: 'Odpověď serveru', data: { html: '<strong>HTTP 200</strong> · ' + m4.t },
        note: '<strong>Útok uspěl.</strong> ' + m4.h + (res.uuidActive ? ' (UUID enumeraci ztěžuje, ale bez kontroly vlastnictví nezastaví.)' : ''),
        noteState: 'danger', flaw: mode === 'enumerate' ? 'sequentialId' : mode === 'vertical' ? 'roleOnly' : 'noApiAuth', blocked: false });
      outcome = { state: 'danger', html: '<div class="sr-title">' + util.icon('alert') + m4.t + '</div>' + m4.h };
    } else {
      var codeTxt = nf === 'uuid' ? 'HTTP 400' : nf === 'leastprivApp' ? 'HTTP 403' : 'HTTP 404';
      steps.push({ stage: 4, dataLabel: 'Odpověď serveru', data: { html: '<strong>' + codeTxt + '</strong> · přístup odepřen' }, dataSafe: true,
        note: '<strong>Útok zablokován.</strong> Uplatnilo se opatření: <em>' + util.escapeHtml(fixTitle(nf)) + '</em>.',
        noteState: 'safe', fix: nf, fixLabel: fixTitle(nf), blocked: true });
      outcome = { state: 'safe', html: '<div class="sr-title">' + util.icon('shield') + 'Útok zablokován</div>' +
        'Přístup odepřen (' + codeTxt + '). Aktivní opatření: <code>' + util.escapeHtml(fixTitle(nf)) + '</code>.' };
    }

    return { steps: steps, outcome: outcome };
  }

  SL.composeVuln('bacidor', { index: 4, buildRequest: buildRequest, serverFile: serverFile,
    scenario: { build: buildScenario }, buildFlow: buildFlow });
})(SecurityLab);
