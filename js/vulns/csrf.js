/* ============================================================================
   vulns/csrf.js — Cross-Site Request Forgery. Same interactive model as SQLi/XSS:
   Client (attacker page + "Síť" with the attacker's client-side code) on the
   left, ONE cohesive copy-pastable transfer.php with per-section toggles on the
   right. Three modes: forged GET (<img>), forged POST (auto-submit form), and a
   legitimate transfer from the bank itself (to show the defenses don't block it).
   ========================================================================== */
(function (SL) {
  'use strict';
  var util = SL.util, el = util.el, S = SL.snippets.csrf;
  var DB = SL.db;

  function fixTitle(id) {
    var f = SL.content.csrf.fixes.filter(function (x) { return x.id === id; })[0];
    return f ? f.title : id;
  }

  /* ---- request model (the exact request the browser will send) --------- */
  function buildRequest(ctx, applied) {
    var mode = ctx.mode || 'get';
    var legit = mode === 'legit';
    var method = mode === 'get' ? 'GET' : 'POST';
    var samesite = (applied || []).indexOf('samesite') !== -1;
    var to = legit ? 'kamarad' : 'utocnik';
    var amount = legit ? '1500' : '100000';

    var params = [
      { name: 'to', value: to, tainted: !legit },
      { name: 'amount', value: amount, tainted: !legit }
    ];
    if (legit) params.push({ name: 'csrf', value: 'a1b2c3d4e5f6a7b8', hidden: true });

    var headers = [{ name: 'Host', value: 'bank.com' }];
    if (method === 'POST') headers.push({ name: 'Content-Type', value: 'application/x-www-form-urlencoded' });
    if (legit) {
      headers.push({ name: 'Origin', value: 'https://bank.com' });
      headers.push({ name: 'Referer', value: 'https://bank.com/prevod' });
      headers.push({ name: 'Cookie', value: DB.state.session.cookie + ' (relace uživatele)' });
    } else {
      headers.push({ name: 'Origin', value: 'https://utocnik.cz', danger: true });
      headers.push({ name: 'Referer', value: 'https://utocnik.cz/akce.html', danger: true });
      headers.push(samesite
        ? { name: 'Cookie', value: '(nepřiložena — SameSite=Strict)', dim: true }
        : { name: 'Cookie', value: DB.state.session.cookie + ' (relace oběti)', danger: true });
    }

    var elementsMarkup = legit
      ? '<!-- bank.com/prevod — legitimni formular s CSRF tokenem -->\n' +
        '<form action="/transfer.php" method="POST">\n' +
        '  <input type="hidden" name="csrf" value="a1b2c3d4e5f6a7b8">\n' +
        '  <input name="to" value="kamarad">\n  <input name="amount" value="1500">\n' +
        '  <button>Odeslat prevod</button>\n</form>'
      : method === 'GET'
      ? '<!-- utocnik.cz — skryty obrazek spusti GET pozadavek s cookie obeti -->\n' +
        '<img src="https://bank.com/transfer.php?to=utocnik&amount=100000" width="0" height="0">'
      : '<!-- utocnik.cz — skryty formular se po nacteni sam odesle -->\n' +
        '<body onload="document.forms[0].submit()">\n' +
        '  <form action="https://bank.com/transfer.php" method="POST">\n' +
        '    <input type="hidden" name="to" value="utocnik">\n' +
        '    <input type="hidden" name="amount" value="100000">\n  </form>\n</body>';

    return {
      method: method, scheme: 'https', host: 'bank.com', path: '/transfer.php',
      contentType: method === 'POST' ? 'application/x-www-form-urlencoded' : null,
      query: method === 'GET' ? params : [],
      body: method === 'POST' ? params : [],
      headers: headers,
      elementsTitle: legit ? 'Legitimní formulář (bank.com)' : 'Kód útočníkovy stránky (utocnik.cz)',
      elementsMarkup: elementsMarkup,
      cookie: { value: DB.state.session.cookie, attached: legit ? true : !samesite, danger: !legit && !samesite }
    };
  }

  /* ---- scenario ---------------------------------------------------------- */
  function buildScenario(host, api) {
    var mode = 'get';
    var browser = null;
    function ctx() { return { mode: mode }; }

    var titleEl = el('div', { class: 'web-h' });
    var subEl = el('div', { class: 'web-sub' });
    var banner = el('div', { class: 'web-note' });
    var spinnerCard = el('div', { class: 'web-card', style: 'text-align:center;margin-top:12px' }, [
      titleEl, subEl, el('div', { class: 'web-spinner' }),
      el('p', { class: 'web-muted', style: 'font-size:11.5px',
        text: 'Přepněte na záložku „Síť" a uvidíte, jaký požadavek se na pozadí odešle na banku.' })
    ]);
    var btn = el('button', { class: 'web-btn', type: 'button', style: 'margin-top:12px',
      onClick: function () { api.attack(ctx()); } });

    function refresh() {
      var legit = mode === 'legit';
      if (browser) {
        browser.setUrl(legit ? '<span class="ed">bank.com</span>/prevod' : '<span class="ed">utocnik.cz</span>/akce.html');
        if (browser.refreshDevtools) browser.refreshDevtools();
      }
      page.style.setProperty('--w-brand', legit ? '#047857' : '#dd5a1a');
      if (legit) {
        titleEl.textContent = 'Internetové bankovnictví';
        subEl.textContent = 'bank.com · nový převod';
        banner.innerHTML = util.icon('user') + '<span>Jste přihlášen ve své bance a odesíláte ' +
          '<strong>legitimní</strong> převod 1 500 Kč kamarádovi. Požadavek nese CSRF token.</span>';
        spinnerCard.style.display = 'none';
        btn.innerHTML = util.icon('arrow') + 'Odeslat převod';
      } else {
        titleEl.textContent = 'Gratulujeme, vyhráli jste!';
        subEl.textContent = 'utocnik.cz · „Načítám výhru…"';
        banner.innerHTML = util.icon('user') + '<span>Oběť je v jiné záložce přihlášena v <code>bank.com</code> ' +
          '(cookie <code>' + util.escapeHtml(DB.state.session.cookie) + '</code>) a omylem otevře tuto stránku.</span>';
        spinnerCard.style.display = '';
        btn.innerHTML = util.icon('bug') + 'Oběť navštíví útočníkovu stránku';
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

    var page = el('div', { class: 'webpage', style: '--w-brand:#dd5a1a' }, [
      el('div', { class: 'web-nav' }, [
        el('div', { class: 'web-logo', html: '<span class="lm">' + util.icon('bolt') + '</span>Akce &amp; Banka' }),
        el('div', { class: 'spacer' }),
        el('div', { class: 'web-acc', text: 'demo' })
      ]),
      el('div', { class: 'web-main' }, [
        el('div', { class: 'web-tabs' }, [
          tab('Útok GET', 'skrytý <img>', 'get'),
          tab('Útok POST', 'auto-formulář', 'post'),
          tab('Legitimní převod', 'z banky', 'legit')
        ]),
        banner, spinnerCard, btn,
        el('div', { class: 'web-hint', style: 'margin-top:10px',
          text: 'Tip: kód útočníkovy stránky (včetně JS) a přiloženou cookie najdete v záložce „Síť".' }),
        api.resultEl
      ])
    ]);

    // Client-side mechanism note (all attacker JS lives on the client).
    function clientExtra() {
      var samesite = api.fixesApplied().indexOf('samesite') !== -1;
      var legit = mode === 'legit';
      var attached = legit ? true : !samesite;
      return el('div', { class: 'dt-sec' }, [
        el('h5', { text: 'Prohlížeč oběti — automatické přikládání cookie' }),
        el('div', { class: 'dt-note', html: legit
          ? 'Legitimní požadavek jde z <code>bank.com</code> (same-origin) a nese session cookie i CSRF token.'
          : 'Prohlížeč přikládá session cookie ke <strong>každému</strong> požadavku na <code>bank.com</code> — ' +
            'i k tomuto podvrženému z <code>utocnik.cz</code>. To je jádro CSRF.' }),
        el('div', { class: 'dt-row', html: '<span class="dt-k">Cookie na bank.com</span>' +
          (attached
            ? '<span class="dt-v ' + (legit ? '' : 'taint') + '">' + util.escapeHtml(DB.state.session.cookie) + '</span>'
            : '<span class="dt-v dim">nepřiložena (SameSite=Strict)</span>') })
      ]);
    }

    refresh();
    browser = util.simBrowser({
      url: '<span class="ed">utocnik.cz</span>/akce.html',
      page: page,
      requestModel: function () { return buildRequest(ctx(), api.fixesApplied()); },
      onAttack: function () { api.attack(ctx()); },
      clientExtra: clientExtra
    });
    return browser;
  }

  /* ---- the COHESIVE, copy-pastable server file (transfer.php) ----------- */
  function serverFile(applied) {
    return {
      lang: 'php', filename: 'transfer.php',
      parts: [
        { fixed: ['<?php', '// transfer.php — bankovni prevod (operace menici stav)', ''] },
        { fixed: ['// 1) Session cookie'] },
        { id: 'samesite', name: 'Atribut SameSite',
          vulnLines: [
            "session_set_cookie_params(['samesite' => 'None']);  // cookie i pri cross-site",
            "session_start();"],
          secureLines: [
            "session_set_cookie_params(['samesite' => 'Strict', 'secure' => true]);",
            "session_start();"] },
        { fixed: ['', "if (!isset($_SESSION['user_id'])) { http_response_code(401); exit('Neprihlasen.'); }",
          '', '// 2) Povolena HTTP metoda'] },
        { id: 'httpmethod', name: 'Povolená HTTP metoda',
          vulnLines: ["// Endpoint prijima GET i POST — stav lze zmenit i pres <img>"],
          secureLines: [
            "if ($_SERVER['REQUEST_METHOD'] !== 'POST') {",
            "    http_response_code(405); header('Allow: POST'); exit('Jen POST.');",
            "}"] },
        { fixed: ['', '// 3) Overeni puvodu pozadavku'] },
        { id: 'origin', name: 'Kontrola Origin / Referer',
          vulnLines: ["// Puvod pozadavku se neoveruje"],
          secureLines: [
            "$origin = parse_url($_SERVER['HTTP_ORIGIN'] ?? '', PHP_URL_HOST);",
            "if ($origin !== 'bank.com') { http_response_code(403); exit('Cizi puvod.'); }"] },
        { fixed: ['', '// 4) Overeni CSRF tokenu'] },
        { id: 'token', name: 'CSRF token (Synchronizer Token)',
          vulnLines: ["// Zadny token — staci platna session cookie (to je ta chyba)"],
          secureLines: [
            "if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['csrf'] ?? '')) {",
            "    http_response_code(403); exit('Neplatny CSRF token.');",
            "}"] },
        { fixed: [
          '', '// 5) Provedeni prevodu',
          "$to = $_REQUEST['to']; $amount = (int) $_REQUEST['amount'];",
          "$pdo->prepare('UPDATE accounts SET balance = balance - ? WHERE user_id = ?')",
          "    ->execute([$amount, $_SESSION['user_id']]);",
          "echo 'Prevod proveden.';", '?>'] }
      ]
    };
  }

  /* ---- buildFlow -------------------------------------------------------- */
  function buildFlow(applied, ctx) {
    ctx = ctx || {};
    var res = SL.backend.csrfTransfer(ctx, applied);
    var m = res.method, legit = res.legit, nf = res.blockedBy;
    var reqHtml = util.flowRequestHtml(buildRequest({ mode: res.mode }, applied));
    var steps = [];
    var kc = (res.amount).toLocaleString('cs-CZ');

    // Stage 0 — KLIENT
    steps.push({
      stage: 0, dataLabel: legit ? 'Uživatel odešle převod' : 'Útočníkova stránka v prohlížeči oběti',
      data: legit
        ? { html: 'Klik na <strong>Odeslat převod</strong> · ' + kc + ' Kč → kamarád' }
        : m === 'GET'
        ? { html: '&lt;img src="<span class="taint">https://bank.com/transfer.php?to=utocnik&amount=100000</span>"&gt;' }
        : { html: '&lt;body onload="document.forms[0].submit()"&gt; … skrytý formulář na <span class="taint">bank.com/transfer.php</span>' },
      note: legit
        ? 'Uživatel provede běžný převod přímo ve své bance — legitimní akce z <code>bank.com</code>.'
        : m === 'GET'
        ? 'Stránka útočníka obsahuje neviditelný <strong>&lt;img&gt;</strong> mířící na bankovní endpoint. Prohlížeč ' +
          'ho „načte jako obrázek" a tím odešle GET požadavek — bez jediného řádku JavaScriptu.'
        : 'Stránka obsahuje <strong>skrytý formulář</strong>, který se po načtení sám odešle JavaScriptem — oběť nic nepotvrdí.',
      noteState: legit ? 'neutral' : 'danger', flaw: legit ? null : (m === 'GET' ? 'getState' : 'noToken')
    });

    // Stage 1 — HTTP POŽADAVEK
    var cookieWithheld = (nf === 'samesite');
    steps.push({
      stage: 1, dataLabel: legit ? 'Legitimní požadavek na bank.com' : 'Cross-site požadavek na bank.com',
      data: { html: reqHtml },
      dataSafe: cookieWithheld || legit,
      note: legit
        ? 'Požadavek jde z <code>bank.com</code>, nese platnou session cookie <strong>i CSRF token</strong> — vše legitimní.'
        : cookieWithheld
        ? '<strong>SameSite=Strict</strong> zařídí, že prohlížeč session cookie ke cross-site požadavku vůbec ' +
          'nepřiloží. Server ho uvidí jako nepřihlášený.'
        : 'Prohlížeč k požadavku <strong>automaticky přiloží platnou session cookie</strong> oběti — ale ' +
          '<strong>bez</strong> CSRF tokenu a s <code>Origin: utocnik.cz</code>.',
      noteState: legit ? 'neutral' : (cookieWithheld ? 'safe' : 'danger'),
      fix: cookieWithheld ? 'samesite' : null, fixLabel: cookieWithheld ? fixTitle('samesite') : null,
      flaw: (legit || cookieWithheld) ? null : 'cookieOnly'
    });

    // Stage 2 — BACKEND
    if (legit) {
      steps.push({ stage: 2, dataLabel: 'Zpracování na serveru banky',
        data: { html: 'Session platná, Origin = bank.com, CSRF token souhlasí &rarr; <strong>vše ověřeno</strong>' },
        note: 'Legitimní požadavek projde všemi kontrolami (session, Origin, token) — server převod provede. ' +
          'Obrany nebrání legitimním akcím.', noteState: 'neutral' });
    } else if (!nf) {
      steps.push({ stage: 2, dataLabel: 'Zpracování na serveru banky',
        data: { html: 'Session platná &rarr; <strong>převod proveden</strong> bez ověření úmyslu' },
        code: Object.assign({ title: 'transfer.php — zranitelné', hl: [6, 7, 8, 9] }, S.cookieOnly),
        note: 'Server ověří <strong>pouze přítomnost platné session</strong> a požadavek vykoná. Nedokáže odlišit ' +
          'záměrnou akci uživatele od podvrženého požadavku.', noteState: 'danger', flaw: 'cookieOnly' });
    } else if (nf === 'samesite') {
      steps.push({ stage: 2, dataLabel: 'Zpracování na serveru banky',
        data: { html: 'Bez cookie &rarr; <strong>401 Neautentizováno</strong>' }, dataSafe: true,
        code: Object.assign({ title: 'session cookie — SameSite', safe: true, hl: [1] }, S.sameSite),
        note: 'Bez přiložené session cookie server požadavek vyhodnotí jako nepřihlášený a stavovou operaci neprovede.',
        noteState: 'safe', fix: 'samesite', fixLabel: fixTitle('samesite') });
    } else {
      var map = {
        httpmethod: { snip: S.httpMethod, hl: [3, 4, 5, 6], code: '405 Method Not Allowed',
          note: 'Endpoint odmítá metodu GET pro stavovou operaci — útok přes &lt;img&gt; je tím zcela vyloučen. ' +
            '(POST varianta by ale prošla, proto nestačí sama.)' },
        origin: { snip: S.originCheck, hl: [1, 2], code: '403 — Origin: utocnik.cz ≠ bank.com',
          note: 'Server porovná hlavičku Origin s vlastní doménou. Požadavek z <code>utocnik.cz</code> je odmítnut.' },
        token: { snip: S.token, hl: [16, 17], code: '403 — chybí platný CSRF token',
          note: 'Server vyžaduje tajný token, který útočník z cizí domény nezná (brání Same-Origin Policy) a nemůže ' +
            'ho do požadavku vložit.' }
      }[nf];
      steps.push({ stage: 2, dataLabel: 'Zpracování na serveru banky',
        data: { html: '<strong>' + map.code + '</strong> — požadavek odmítnut' }, dataSafe: true,
        code: Object.assign({ title: 'transfer.php — ' + fixTitle(nf), safe: true, hl: map.hl }, map.snip),
        note: map.note, noteState: 'safe', fix: nf, fixLabel: fixTitle(nf) });
    }

    // Stage 3 — DATABÁZE
    steps.push({
      stage: 3, dataLabel: 'Stav účtu v databázi',
      data: res.success
        ? { html: 'UPDATE accounts … <span class="' + (legit ? '' : 'taint') + '">- ' + kc + ' Kč</span> &rarr; ' +
            (legit ? 'kamarád' : 'útočník') + ' · zůstatek ' + res.newBalanceVictim.toLocaleString('cs-CZ') + ' Kč' }
        : { html: 'Žádná změna · zůstatek ' + DB.account('jan.novak').balance.toLocaleString('cs-CZ') + ' Kč' },
      dataSafe: !res.success && !legit,
      note: res.success
        ? (legit ? 'Proběhne zamýšlený převod uživatele.' : 'Z účtu oběti je odepsáno 100 000 Kč ve prospěch útočníka — bez jejího vědomí.')
        : 'Stav účtu zůstává nezměněn. Podvržený požadavek se k zápisu vůbec nedostal.',
      noteState: res.success ? (legit ? 'neutral' : 'danger') : 'safe',
      flaw: (res.success && !legit) ? 'cookieOnly' : null,
      fix: (!res.success) ? nf : null, fixLabel: (!res.success) ? fixTitle(nf) : null
    });

    // Stage 4 — ODPOVĚĎ
    var outcome;
    if (legit) {
      steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
        data: { html: '<strong>HTTP 200</strong> · převod ' + kc + ' Kč kamarádovi proveden' },
        note: 'Legitimní převod proběhl normálně — zapnuté obrany (token, SameSite, Origin) mu nijak nebrání.',
        noteState: 'neutral', blocked: true });
      outcome = { state: 'neutral', html: '<div class="sr-title">' + util.icon('check') + 'Legitimní převod proběhl</div>' +
        'Uživatel odeslal ' + kc + ' Kč ze své banky — normální provoz. Obrany proti CSRF legitimní akce neblokují.' };
    } else if (res.success) {
      steps.push({ stage: 4, dataLabel: 'Odpověď (oběť nic nevidí)',
        data: { html: '<strong>HTTP 200</strong> · převod ' + kc + ' Kč na účet „utocnik"' },
        note: '<strong>Útok uspěl.</strong> CSRF je „slepý útok" — útočník odpověď nečte, ale akce proběhla. Stejnou ' +
          'technikou lze změnit e-mail či heslo a převzít účet.', noteState: 'danger', flaw: 'noToken', blocked: false });
      outcome = { state: 'danger', html: '<div class="sr-title">' + util.icon('alert') + 'Podvržený převod proběhl</div>' +
        'Z účtu oběti odesláno <code>' + kc + ' Kč</code> útočníkovi přes ' + (m === 'GET' ? 'GET / &lt;img&gt;' : 'POST / auto-formulář') + '.' };
    } else {
      steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
        data: { html: '<strong>Požadavek odmítnut</strong> — žádná akce neproběhla' }, dataSafe: true,
        note: '<strong>Útok zablokován.</strong> Uplatnilo se opatření: <em>' + util.escapeHtml(fixTitle(nf)) + '</em>. ' +
          'Tentýž podvržený požadavek nyní neuspěje.', noteState: 'safe', fix: nf, fixLabel: fixTitle(nf), blocked: true });
      outcome = { state: 'safe', html: '<div class="sr-title">' + util.icon('shield') + 'Útok zablokován</div>' +
        'Převod neproběhl. Aktivní opatření: <code>' + util.escapeHtml(fixTitle(nf)) + '</code>.' };
    }

    return { steps: steps, outcome: outcome };
  }

  SL.composeVuln('csrf', { index: 3, buildRequest: buildRequest, serverFile: serverFile,
    scenario: { build: buildScenario }, buildFlow: buildFlow });
})(SecurityLab);
