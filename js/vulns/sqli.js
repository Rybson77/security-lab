/* ============================================================================
   vulns/sqli.js — SQL Injection: login-bypass tautology  ' OR 1=1 --
   Reference module: scenario (login form), the 5-stage data flow with tainted
   tracking, and the secure-mode contrast when fixes are applied.
   ========================================================================== */
(function (SL) {
  'use strict';
  var util = SL.util, el = util.el, S = SL.snippets.sqli;

  var DEFAULT_PAYLOAD = "' OR 1=1 --";

  // Client-side validation (runs in the browser; NOT real protection).
  var CLIENT_JS =
"// validace.js — bezi v prohlizeci uzivatele, NENI to ochrana serveru\n" +
"function validateInput() {\n" +
"  const u = document.getElementById('username').value;\n" +
"  // Deny-list: odmitne nektere znaky a slova\n" +
"  if (u.includes(\"'\") || u.includes(';') || u.toLowerCase().includes('or')) {\n" +
"    alert('Vstup obsahuje nepripustne znaky!');\n" +
"    return false;   // formular se neodesle\n" +
"  }\n" +
"  return true;\n" +
"}\n" +
"// pouziti:  <form onsubmit=\"return validateInput()\"> ... </form>";

  function fixTitle(id) {
    var f = SL.content.sqli.fixes.filter(function (x) { return x.id === id; })[0];
    return f ? f.title : id;
  }

  /* ---- request model: the single source of truth for what is sent -------- */
  function buildRequest(ctx) {
    var u = ctx.username != null ? ctx.username : DEFAULT_PAYLOAD;
    var p = ctx.password != null ? ctx.password : 'x';
    return {
      method: 'POST', scheme: 'https', host: 'eshop-priklad.cz', path: '/login.php',
      contentType: 'application/x-www-form-urlencoded',
      query: [],
      body: [
        { name: 'username', value: u, tainted: true },
        { name: 'password', value: p }
      ],
      headers: [
        { name: 'Host', value: 'eshop-priklad.cz' },
        { name: 'Content-Type', value: 'application/x-www-form-urlencoded' },
        { name: 'Origin', value: 'https://eshop-priklad.cz' },
        { name: 'Cookie', value: '(žádná — uživatel zatím není přihlášen)', dim: true }
      ],
      cookie: null
    };
  }

  var DROP_PAYLOAD = "admin'; DROP TABLE users; --";
  var ERROR_PAYLOAD = "' AND extractvalue(1,version())-- ";

  // The thesis' client-side deny-list: blocks values containing ' ; or "or".
  function clientBlocks(u) {
    u = String(u);
    return u.indexOf("'") !== -1 || u.indexOf(';') !== -1 || u.toLowerCase().indexOf('or') !== -1;
  }

  /* ---- scenario: realistic admin login page + interactive client ------- */
  function buildScenario(host, api) {
    var userInput = el('input', { type: 'text', id: 'sqli-user', value: DEFAULT_PAYLOAD,
      autocomplete: 'off', spellcheck: 'false' });
    var passInput = el('input', { type: 'password', id: 'sqli-pass', value: 'x', autocomplete: 'off' });
    var clientJs = true;
    // The attack "mode" is auto-detected from the payload the user submits.
    function ctx() {
      var u = userInput.value;
      var mode = /drop\s+table/i.test(u) ? 'drop'
        : /extractvalue|updatexml|version\s*\(|@@version|convert\s*\(/i.test(u) ? 'error' : 'login';
      return { username: u, password: passInput.value, clientJs: clientJs, mode: mode };
    }

    function chip(label, val) {
      return el('button', { class: 'payload-chip', type: 'button',
        onClick: function () { userInput.value = val; passInput.value = 'x'; userInput.focus(); },
        html: util.icon('bolt') + util.escapeHtml(label) });
    }
    function legitChip(label, uname, pw) {
      return el('button', { class: 'payload-chip legit', type: 'button',
        onClick: function () { userInput.value = uname; passInput.value = pw; },
        html: util.icon('user') + util.escapeHtml(label) });
    }

    var page = el('div', { class: 'webpage', style: '--w-brand:#4f46e5' }, [
      el('div', { class: 'web-nav' }, [
        el('div', { class: 'web-logo', html: '<span class="lm">' + util.icon('database') + '</span>ShopAdmin' }),
        el('div', { class: 'spacer' }),
        el('div', { class: 'web-acc', text: 'Administrace · v2.4' })
      ]),
      el('div', { class: 'web-main' }, [
        el('div', { class: 'web-card', style: 'max-width:420px;margin:0 auto' }, [
          el('h2', { class: 'web-h', text: 'Přihlášení do administrace' }),
          el('p', { class: 'web-sub', text: 'Zadejte své přihlašovací údaje.' }),
          el('div', { class: 'web-field' }, [el('label', { text: 'Uživatelské jméno' }), userInput]),
          el('div', { class: 'web-field' }, [el('label', { text: 'Heslo' }), passInput]),
          el('div', { class: 'payload-row' }, [
            el('span', { class: 'payload-label', text: 'Útočné payloady (vloží se do pole jména):' }),
            chip("' OR 1=1 --", "' OR 1=1 --"),
            chip("admin' --", "admin' --"),
            chip("DROP TABLE", DROP_PAYLOAD),
            chip("chyba: verze DB", ERROR_PAYLOAD)
          ]),
          el('div', { class: 'payload-row' }, [
            el('span', { class: 'payload-label', text: 'Platné přihlášení:' }),
            legitChip("pepa / pepa123", 'pepa', 'pepa123')
          ]),
          el('button', { class: 'web-btn', type: 'button',
            onClick: function () { api.attack(ctx()); },
            html: util.icon('bug') + 'Přihlásit se' }),
          el('div', { class: 'web-hint', style: 'margin-top:10px',
            text: 'Tip: klientskou JS validaci a její kód najdete v záložce „Síť" tohoto prohlížeče.' }),
          api.resultEl
        ])
      ])
    ]);

    // Client-side code (form's JS validation) + the JS on/off toggle live in the
    // browser's "Síť" (DevTools) view — because they run in the client, not the server.
    function clientExtra() {
      var jsInput = el('input', { type: 'checkbox', checked: clientJs, 'aria-label': 'JavaScript' });
      jsInput.addEventListener('change', function () { clientJs = jsInput.checked; tg.querySelector('.dt-tg-state').className = 'dt-tg-state ' + (clientJs ? 'on' : 'off'); tg.querySelector('.dt-tg-state').textContent = clientJs ? 'ZAPNUTO' : 'VYPNUTO'; });
      var tg = el('div', { class: 'dt-toggle' }, [
        el('div', { class: 'dt-tg-text', html: '<b>JavaScript v prohlížeči</b> — spouští klientskou validaci níže' }),
        el('span', { class: 'dt-tg-state ' + (clientJs ? 'on' : 'off'), text: clientJs ? 'ZAPNUTO' : 'VYPNUTO' }),
        el('label', { class: 'switch' }, [jsInput, el('span', { class: 'track' }), el('span', { class: 'thumb' })])
      ]);
      var sec = el('div', { class: 'dt-sec' }, [
        el('h5', { text: 'Klientský JavaScript (validace formuláře)' }),
        tg,
        util.renderCode({ lang: 'js', title: 'běží v prohlížeči — deny-list', code: CLIENT_JS })
      ]);
      return sec;
    }

    return util.simBrowser({
      url: '<span class="ed">eshop-priklad.cz</span>/login.php',
      page: page,
      requestModel: function () { return buildRequest(ctx()); },
      onAttack: function () { api.attack(ctx()); },
      clientExtra: clientExtra
    });
  }

  /* ---- the COHESIVE, copy-pastable server file (login.php) -------------- */
  function serverFile(applied) {
    var on = function (id) { return applied.indexOf(id) !== -1; };
    return {
      lang: 'php', filename: 'login.php',
      parts: [
        { fixed: ['<?php', '// login.php — zpracovani prihlasovaciho formulare', ''] },
        { fixed: ['// 1) Pripojeni k databazi'] },
        { id: 'leastpriv', name: 'DB účet',
          vulnLines: [
            "$dsn = 'mysql:host=localhost;dbname=app;charset=utf8mb4';",
            "// Ucet 'root' ma i prava DROP/ALTER/FILE — zbytecne velky dopad",
            "$pdo = new PDO($dsn, 'root', 'tajne_heslo');"],
          secureLines: [
            "$dsn = 'mysql:host=localhost;dbname=app;charset=utf8mb4';",
            "// Vyhrazeny ucet jen s SELECT/INSERT/UPDATE/DELETE (zadny DROP)",
            "$pdo = new PDO($dsn, 'webapp_user', 'silne_heslo');"] },
        { fixed: ['', '// 2) Nacteni a osetreni vstupu'] },
        { id: 'validate', name: 'Validace vstupu',
          vulnLines: [
            "$username = $_POST['username'] ?? '';   // bez jakekoli kontroly",
            "$password = $_POST['password'] ?? '';"],
          secureLines: [
            "$username = $_POST['username'] ?? '';",
            "$password = $_POST['password'] ?? '';",
            "// Allow-list: jmeno smi mit jen pismena, cislice, . _ -",
            "if (!preg_match('/^[A-Za-z0-9._-]{1,32}$/', $username)) {",
            "    http_response_code(400);",
            "    exit('Neplatne uzivatelske jmeno.');",
            "}"] },
        { fixed: ['', '// 3) Vyhledani uzivatele'] },
        { id: 'prepared', name: 'Parametrizace dotazu',
          vulnLines: [
            "// Konkatenace vstupu primo do SQL — vstup se stava kodem",
            "$sql  = \"SELECT * FROM users",
            "         WHERE username = '$username' AND password = '$password'\";",
            "$user = $pdo->query($sql)->fetch();",
            "$ok   = (bool) $user;"],
          secureLines: [
            "// Prepared statement: SQL struktura a data oddelene",
            "// (alternativa: stored procedura  CALL GetUserByUsername(:u))",
            "$stmt = $pdo->prepare('SELECT * FROM users WHERE username = :u');",
            "$stmt->execute([':u' => $username]);",
            "$user = $stmt->fetch();",
            "$ok   = $user && password_verify($password, $user['password_hash']);"] },
        { fixed: ['', '// 4) Odpoved a osetreni chyb'] },
        { id: 'errors', name: 'Chybové hlášky',
          vulnLines: [
            "if ($ok) {",
            "    echo 'Prihlasen jako ' . $user['username'];",
            "} else {",
            "    // Verbose chyba prozradi dotaz, tabulku i verzi DBMS",
            "    echo 'SQL chyba: ' . print_r($pdo->errorInfo(), true);",
            "}"],
          secureLines: [
            "try {",
            "    echo $ok ? 'Prihlasen jako ' . htmlspecialchars($user['username'])",
            "             : 'Neplatne prihlasovaci udaje.';",
            "} catch (Throwable $e) {",
            "    error_log($e->getMessage());   // detail jen do logu serveru",
            "    http_response_code(500);",
            "    exit('Doslo k chybe, zkuste to prosim pozdeji.');",
            "}"] },
        { fixed: ['?>'] }
      ]
    };
  }

  /* ---- buildFlow: client-side gate → server (login / DROP) ------------- */
  function buildFlow(applied, ctx) {
    ctx = ctx || {};
    var mode = ctx.mode || 'login';
    var clientJs = ctx.clientJs !== false;
    var res = SL.backend.sqliLogin(ctx, applied);
    var u = res.input.username, p = res.input.password;
    var reqHtml = util.flowRequestHtml(buildRequest({ username: u, password: p }));

    // ---- CLIENT-SIDE GATE: the JS deny-list (security theatre) ----------
    if (clientJs && clientBlocks(u)) {
      return {
        steps: [
          { stage: 0, dataLabel: 'Hodnota zadaná do pole „Uživatelské jméno"',
            data: [{ t: u, taint: true }],
            note: 'Útočník zadá payload do formuláře.', noteState: 'warn', flaw: 'clientDeny' },
          { stage: 0, dataLabel: 'Klientská JS validace (deny-list)',
            data: { html: 'validateInput() zachytí znak <span class="taint">\' / ; / or</span> &rarr; ' +
              '<strong>alert("Vstup obsahuje nepřípustné znaky!")</strong> &rarr; odeslání zrušeno' },
            code: Object.assign({ title: 'klient (JavaScript) — falešná ochrana', hl: [5, 6, 7, 8] }, S.clientValidation),
            note: 'JavaScript v prohlížeči payload zachytil a formulář neodeslal. <strong>Není to ale ochrana ' +
              'serveru</strong> — útočník JavaScript jednoduše vypne (přepínač „JavaScript", curl, Burp) a požadavek ' +
              'pošle přímo. Vypněte přepínač <strong>JavaScript</strong> v prohlížeči a zkuste útok znovu.',
            noteState: 'warn', flaw: 'clientDeny' }
        ],
        outcome: { state: 'warn', html: '<div class="sr-title">' + util.icon('alert') +
          'Zablokováno klientskou validací</div>Payload zachytil JavaScript v prohlížeči. <strong>To není ' +
          'skutečná ochrana</strong> — vypněte přepínač „JavaScript" a útok projde, protože backend je stále zranitelný.' }
      };
    }

    var steps = [];
    var isDrop = mode === 'drop';
    var isError = mode === 'error';
    var uEsc = util.escapeHtml(u);

    // ---- LEGITIMATE login (valid or invalid credentials, no injection) ----
    if (res.legit || res.invalidCreds) {
      var qLine = res.structural
        ? util.escapeHtml(res.templateQuery)
        : "SELECT * FROM users WHERE username = '" + uEsc + "' AND password = '&hellip;'";
      steps.push({ stage: 0, dataLabel: 'Přihlašovací údaje', data: [{ t: u }],
        note: res.legit ? 'Uživatel zadá <strong>platné</strong> jméno a heslo — běžné použití aplikace, žádný útok.'
          : 'Uživatel zadá jméno a heslo (bez injekčních znaků).', noteState: 'neutral' });
      steps.push({ stage: 1, dataLabel: 'HTTP požadavek odeslaný na server', data: { html: reqHtml },
        note: 'Požadavek s přihlašovacími údaji putuje na server.', noteState: 'neutral' });
      steps.push({ stage: 2, dataLabel: res.structural ? 'Šablona dotazu (parametrizace)' : 'Sestavený SQL dotaz',
        data: { html: qLine },
        note: 'Server vyhledá uživatele. U běžného jména bez metaznaků je výsledek stejný bez ohledu na zvolený ' +
          'způsob sestavení dotazu.', noteState: 'neutral' });
      if (res.legit) {
        steps.push({ stage: 3, dataLabel: 'Vyhodnocení v databázi',
          data: { html: 'Nalezen uživatel <strong>' + uEsc + '</strong>, heslo odpovídá &rarr; <strong>1 řádek</strong>' },
          note: 'Databáze vrátí odpovídající účet.', noteState: 'neutral' });
        steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
          data: { html: '<strong>HTTP 200</strong> · Přihlášen jako <strong>' + uEsc + '</strong> (' + util.escapeHtml(res.asRole) + ')' },
          note: '<strong>Legitimní přihlášení proběhlo v pořádku.</strong> Takto vypadá normální provoz aplikace — ' +
            'správné jméno a heslo, žádný útok.', noteState: 'safe', blocked: true });
        return { steps: steps, outcome: { state: 'safe', html: '<div class="sr-title">' + util.icon('check') +
          'Přihlášení úspěšné</div>Legitimní uživatel <code>' + uEsc + '</code> (' + util.escapeHtml(res.asRole) +
          ') se přihlásil správným heslem — normální provoz aplikace.' } };
      }
      steps.push({ stage: 3, dataLabel: 'Vyhodnocení v databázi',
        data: { html: 'Žádný odpovídající účet (špatné jméno nebo heslo) &rarr; <strong>0 řádků</strong>' },
        note: 'Databáze nevrátí žádný odpovídající záznam.', noteState: 'neutral' });
      steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
        data: { html: '<strong>Přihlášení zamítnuto</strong> · Neplatné přihlašovací údaje' },
        note: 'Neplatné jméno nebo heslo — přihlášení zamítnuto. Normální, očekávané chování.', noteState: 'neutral', blocked: true });
      return { steps: steps, outcome: { state: 'neutral', html: '<div class="sr-title">' + util.icon('user') +
        'Neplatné údaje</div>Jméno nebo heslo nesouhlasí — přihlášení zamítnuto (běžné chování aplikace).' } };
    }

    // Stage 0 — KLIENT (injection)
    steps.push({
      stage: 0, dataLabel: 'Hodnota zadaná do pole „Uživatelské jméno"',
      data: [{ t: u, taint: true }],
      note: isDrop
        ? 'Útočník zkouší <strong>destruktivní</strong> injekci: apostrofem ukončí řetězec, středníkem připojí ' +
          'samostatný příkaz <strong>DROP TABLE users</strong> a <strong>--</strong> zakomentuje zbytek.'
        : isError
        ? 'Útočník vloží <strong>error-based</strong> payload — funkce <code>extractvalue()</code> vyvolá chybu, ' +
          'jejíž text obsahuje výsledek vnořeného dotazu (verzi databáze).'
        : 'Útočník místo jména zadá <strong>' + uEsc + '</strong>. Apostrof předčasně ukončí řetězec, zbytek ' +
          'payloadu obejde kontrolu hesla.' + (clientJs ? '' : ' (Klientská JS validace je vypnutá.)'),
      noteState: 'danger', flaw: 'clientDeny'
    });

    // Stage 1 — HTTP POŽADAVEK
    steps.push({
      stage: 1, dataLabel: 'HTTP požadavek odeslaný na server',
      data: { html: reqHtml },
      note: 'Požadavek putuje přímo na server — klientská JS validace už nemá žádný vliv. Tentýž požadavek ' +
        'vidíte v záložce <strong>Síť</strong> simulovaného prohlížeče.',
      noteState: 'danger', flaw: 'clientDeny'
    });

    // Stage 2 — BACKEND (PHP)
    if (res.structural) {
      steps.push({
        stage: 2, dataLabel: 'Šablona dotazu (parametrizace)',
        data: [{ t: res.templateQuery }],
        code: Object.assign({ title: 'backend (PHP) — bezpečné', safe: true, hl: [9, 10, 11] },
          res.neutralizingFix === 'stored' ? S.storedProc : S.prepared),
        note: 'Backend pošle databázi <strong>odděleně</strong> nejprve strukturu dotazu se zástupným symbolem ' +
          '<code>:username</code> a teprve poté hodnotu. Payload se nikdy nestane součástí SQL kódu' +
          (isDrop ? ' — středník ani DROP nemají jak změnit strukturu.' : '.'),
        noteState: 'safe', fix: res.neutralizingFix, fixLabel: fixTitle(res.neutralizingFix)
      });
    } else if (res.validated) {
      steps.push({
        stage: 2, dataLabel: 'Serverová validace vstupu (allow-list)',
        data: { html: '<span class="taint">' + util.escapeHtml(u) + '</span> &rarr; ' +
          '<strong>400 Bad Request</strong> — obsahuje nepřípustné znaky' },
        code: Object.assign({ title: 'backend (PHP) — validace', safe: true, hl: [3, 4, 5, 6, 7] }, S.inputValidation),
        note: 'Allow-list validace na serveru přijme jen očekávaný formát. Payload s apostrofem a středníkem je ' +
          'odmítnut dřív, než se sestaví jakýkoliv dotaz.',
        noteState: 'safe', fix: 'validate', fixLabel: fixTitle('validate')
      });
    } else {
      steps.push({
        stage: 2, dataLabel: 'Sestavený SQL dotaz (konkatenace)',
        data: { html: 'SELECT * FROM users WHERE username = \'<span class="taint">' + util.escapeHtml(u) +
          '</span>\' AND password = \'' + util.escapeHtml(p) + '\'' },
        code: Object.assign({ title: 'backend (PHP) — zranitelné', hl: [5, 6, 7] }, S.concatLogin),
        note: 'Backend sestaví dotaz prostou konkatenací — vstup útočníka se stává <strong>součástí SQL kódu</strong>. ' +
          (isDrop ? 'Středník odděluje druhý, samostatný příkaz DROP TABLE.' : 'Databáze nemá jak odlišit instrukci vývojáře od dat uživatele.'),
        noteState: 'danger', flaw: 'concat'
      });
    }

    // Stage 3 — DATABÁZE
    if (!res.injectionWorks) {
      steps.push({
        stage: 3, dataLabel: 'Vyhodnocení v databázi',
        data: { html: res.structural
          ? 'username svázáno jako <strong>data</strong> &rarr; <strong>0 řádků</strong>' + (isDrop ? ', DROP se nevykoná' : '')
          : '<strong>Dotaz se nevykonal</strong> — zamítnuto už ve validaci' },
        dataSafe: true,
        note: res.structural
          ? 'Databáze bere payload doslova jako hledané jméno — tautologie ani DROP se nikdy nevyhodnotí jako SQL.'
          : 'K databázi se útočníkův vstup vůbec nedostal.',
        noteState: 'safe', fix: res.neutralizingFix, fixLabel: fixTitle(res.neutralizingFix)
      });
    } else if (isDrop) {
      if (res.leastPriv) {
        steps.push({
          stage: 3, dataLabel: 'Vyhodnocení v databázi',
          data: { html: 'SELECT proběhl, pak <span class="taint">DROP TABLE users</span> &rarr; ' +
            '<strong>ERROR 1142: DROP command denied to user \'webapp_user\'@\'localhost\'</strong>' },
          code: Object.assign({ title: 'oprávnění účtu — least privilege', safe: true, hl: [3, 4, 5] }, S.leastPriv),
          note: 'Injekce sice prošla, ale aplikační účet <strong>nemá právo DROP</strong>. Databáze destruktivní ' +
            'příkaz odmítne. Data jsou ale stále čitelná — least privilege omezuje dopad, neodstraní příčinu.',
          noteState: 'warn', fix: 'leastpriv', fixLabel: fixTitle('leastpriv')
        });
      } else {
        steps.push({
          stage: 3, dataLabel: 'Vyhodnocení v databázi',
          data: { html: '<span class="taint">DROP TABLE users;</span> &rarr; <strong>Query OK</strong> — tabulka odstraněna' },
          code: Object.assign({ title: 'DB účet — nadměrná práva (root)', hl: [2, 3] }, S.overPrivileged),
          note: 'Účet má práva <strong>roota</strong>, takže databáze příkaz vykoná. <strong>Celá tabulka ' +
            'users je nenávratně smazána.</strong>',
          noteState: 'danger', flaw: 'overPriv'
        });
      }
    } else if (isError) {
      steps.push({
        stage: 3, dataLabel: 'Vyhodnocení v databázi',
        data: { html: 'extractvalue() dostane neplatný XPATH &rarr; databáze vyvolá chybu:<br>' +
          '<span class="taint">' + util.escapeHtml(res.leakInfo.message) + '</span>' },
        note: 'Vnořený dotaz <code>version()</code> se vyhodnotí a jeho výsledek databáze vloží do textu chybové ' +
          'hlášky (error-based injection). Chyba teď obsahuje citlivou informaci — verzi DBMS.',
        noteState: 'danger', flaw: 'concat'
      });
    } else {
      steps.push({
        stage: 3, dataLabel: 'Vyhodnocení v databázi',
        data: { html: "WHERE <span class=\"taint\">'' OR 1=1</span> -- ' AND password = '...'<br>" +
          '&rarr; podmínka je <strong>vždy pravdivá</strong>, kontrola hesla je zakomentována' },
        note: 'Tautologie <strong>1=1</strong> učiní WHERE pravdivou bez ohledu na jméno i heslo; <strong>--</strong> ' +
          'odřízne kontrolu hesla. Databáze vrátí první záznam — účet <code>admin</code>.' +
          (res.verbose ? ' <strong>Verbose chyby</strong> by navíc útočníkovi prozradily strukturu dotazu a verzi DBMS.' : ''),
        noteState: 'danger', flaw: 'concat'
      });
    }

    // Stage 4 — ODPOVĚĎ
    var outcome;
    if (isDrop) {
      if (!res.injectionWorks) {
        steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
          data: { html: '<strong>DROP zablokován</strong> — injekce je neúčinná' }, dataSafe: true,
          note: '<strong>Útok zablokován.</strong> Bez funkční injekce se destruktivní příkaz nedostane do databáze. ' +
            'Opatření: <em>' + util.escapeHtml(fixTitle(res.neutralizingFix)) + '</em>.',
          noteState: 'safe', fix: res.neutralizingFix, fixLabel: fixTitle(res.neutralizingFix), blocked: true });
        outcome = { state: 'safe', html: '<div class="sr-title">' + util.icon('shield') + 'DROP zablokován</div>' +
          'Injekce je neúčinná (' + util.escapeHtml(fixTitle(res.neutralizingFix)) + '), tabulka users je v bezpečí.' };
      } else if (res.leastPriv) {
        steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
          data: { html: '<strong>DROP zamítnut databází</strong> (least privilege)' },
          note: '<strong>Dopad omezen.</strong> Destruktivní DROP databáze zamítla. Pozor — injekce stále funguje, ' +
            'útočník může číst data; pro skutečnou opravu přidejte Prepared Statements nebo validaci.',
          noteState: 'warn', fix: 'leastpriv', fixLabel: fixTitle('leastpriv'), blocked: false });
        outcome = { state: 'warn', html: '<div class="sr-title">' + util.icon('alert') + 'DROP zamítnut (least privilege)</div>' +
          'Databáze destruktivní příkaz odmítla, ale <strong>injekce stále funguje</strong> — data jsou čitelná. Přidejte parametrizaci.' };
      } else {
        steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
          data: { html: '<strong>HTTP 500</strong> · Table \'app_db.users\' doesn\'t exist · aplikace nefunkční' },
          note: '<strong>Katastrofa.</strong> Tabulka users byla smazána — kompletní ztráta dat a výpadek služby. ' +
            'Umožnil to nadměrně privilegovaný DB účet (root).',
          noteState: 'danger', flaw: 'overPriv', blocked: false });
        outcome = { state: 'danger', html: '<div class="sr-title">' + util.icon('alert') + 'Tabulka users smazána</div>' +
          'Injekce přes účet s právy roota spustila <code>DROP TABLE users</code> — nenávratná ztráta dat.' };
      }
    } else if (isError) {
      if (!res.injectionWorks) {
        steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
          data: { html: '<strong>Neplatné přihlašovací údaje</strong> — žádná chyba, žádný únik' }, dataSafe: true,
          note: '<strong>Útok zablokován.</strong> Payload se dostane do databáze jen jako neškodná data, žádná chyba ' +
            'nevznikne. Opatření: <em>' + util.escapeHtml(fixTitle(res.neutralizingFix)) + '</em>.',
          noteState: 'safe', fix: res.neutralizingFix, fixLabel: fixTitle(res.neutralizingFix), blocked: true });
        outcome = { state: 'safe', html: '<div class="sr-title">' + util.icon('shield') + 'Únik zablokován</div>' +
          'Injekce je neúčinná (' + util.escapeHtml(fixTitle(res.neutralizingFix)) + '), chyba se nevyvolá.' };
      } else if (res.verbose) {
        steps.push({ stage: 4, dataLabel: 'Odpověď serveru — chyba vypsaná do prohlížeče',
          data: { html: 'die(print_r($pdo-&gt;errorInfo())) vypíše útočníkovi:<br>' +
            '<span class="taint">Array ( [0] =&gt; 42000 [1] =&gt; 1105 [2] =&gt; ' + util.escapeHtml(res.leakInfo.message) + ' )</span><br>' +
            '<span class="taint">SQL: ' + util.escapeHtml(res.leakInfo.query) + '</span>' },
          code: Object.assign({ title: 'odpověď (PHP) — verbose chyba', hl: [3, 4] }, S.verboseError),
          note: '<strong>Únik informací.</strong> Verbose chybová hláška vypíše přímo do prohlížeče <strong>verzi ' +
            'databáze (' + util.escapeHtml(res.leakInfo.dbms) + ')</strong>, název tabulky i <strong>celý SQL dotaz</strong>. ' +
            'To útočníkovi umožní připravit cílenější útok (error-based extrakce dat).',
          noteState: 'danger', flaw: 'verbose', blocked: false });
        outcome = { state: 'danger', html: '<div class="sr-title">' + util.icon('alert') + 'Únik přes chybovou hlášku</div>' +
          'Verbose chyba vypsala do frontendu <code>' + util.escapeHtml(res.leakInfo.dbms) + '</code>, tabulku ' +
          '<code>users</code> i celý dotaz. Zapněte „Generické chybové hlášky".' };
      } else {
        steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
          data: { html: '<strong>Došlo k chybě. Zkuste to prosím později.</strong> (generická hláška)' }, dataSafe: true,
          note: '<strong>Únik zablokován.</strong> Chyba sice vznikla, ale backend ji zachytil a uživateli ukázal jen ' +
            'generickou hlášku — verze DBMS ani dotaz neuniknou. Pozn.: injekce jako taková stále funguje, přidejte i parametrizaci.',
          noteState: 'safe', fix: 'errors', fixLabel: fixTitle('errors'), blocked: true });
        outcome = { state: 'safe', html: '<div class="sr-title">' + util.icon('shield') + 'Únik zablokován</div>' +
          'Generická chybová hláška skryla detaily — error-based extrakce selhala. (Pro plnou ochranu přidejte i parametrizaci.)' };
      }
    } else if (res.success) {
      var caps = '';
      if (res.canDrop) caps = ' Účet má práva <strong>roota</strong> — útočník může spustit i destruktivní příkazy ' +
        '(zkuste payload <em>DROP TABLE</em>).';
      else if (res.leastPriv) caps = ' Účet má omezená práva (least privilege), takže DROP by neprošel — rozsah další ' +
        'škody je omezen, samotné obejití přihlášení to ale nezastaví.';
      if (res.verbose) caps += ' Verbose chyby navíc prozrazují strukturu backendu.';
      steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
        data: { html: '<strong>HTTP 200</strong> · Přihlášení úspěšné jako <span class="taint">admin</span>' },
        note: '<strong>Útok uspěl.</strong> Útočník je přihlášen jako administrátor, aniž by znal heslo.' + caps,
        noteState: 'danger', flaw: 'concat', blocked: false });
      outcome = { state: 'danger', html: '<div class="sr-title">' + util.icon('alert') + 'Autentizace obejita</div>' +
        'Přihlášen jako <code>admin</code> bez znalosti hesla payloadem <code>' + util.escapeHtml(u) + '</code>.' +
        (res.canDrop ? ' Účet roota umožňuje i <code>DROP TABLE</code>.' : '') };
    } else {
      steps.push({ stage: 4, dataLabel: 'Odpověď serveru',
        data: { html: '<strong>Přihlášení zamítnuto</strong> · Neplatné přihlašovací údaje' }, dataSafe: true,
        note: '<strong>Útok byl zablokován.</strong> Tentýž payload neuspěje — opatření: <em>' +
          util.escapeHtml(fixTitle(res.neutralizingFix)) + '</em>.',
        noteState: 'safe', fix: res.neutralizingFix, fixLabel: fixTitle(res.neutralizingFix), blocked: true });
      outcome = { state: 'safe', html: '<div class="sr-title">' + util.icon('shield') + 'Útok zablokován</div>' +
        'Přihlášení zamítnuto. Aktivní opatření: <code>' + util.escapeHtml(fixTitle(res.neutralizingFix)) + '</code>.' };
    }

    return { steps: steps, outcome: outcome };
  }

  SL.composeVuln('sqli', { index: 1, buildRequest: buildRequest, serverFile: serverFile,
    scenario: { build: buildScenario }, buildFlow: buildFlow });
})(SecurityLab);
