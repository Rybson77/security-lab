/* ============================================================================
   data/content.cs.js — all Czech UI strings, plus the per-vulnerability flaw
   ("Typické chyby v kódu nebo návrhu") and fix ("Implementace preventivních
   opatření") content, derived faithfully from the thesis. Each flaw/fix carries
   a `snippetKey` pointing into SecurityLab.snippets; fixes carry `appliesTo`
   (flaw ids the fix resolves). Logic lives elsewhere — this file is content.
   ========================================================================== */
var SecurityLab = (window.SecurityLab = window.SecurityLab || {});

SecurityLab.content = {
  dashboard: {
    eyebrow: 'Bezpečnost webových aplikací',
    title: 'Security Lab — interaktivní laboratoř zranitelností',
    intro: 'Doprovodná aplikace k bakalářské práci. Pro každou z pěti zranitelností ' +
      'můžete spustit útok na záměrně zranitelný simulovaný systém, sledovat krok za ' +
      'krokem tok dat, pochopit proč je zranitelný, a postupným zapínáním opatření jej ' +
      'zabezpečit — a vidět, jak tentýž útok nakonec selže. Vše běží lokálně v prohlížeči, ' +
      'bez serveru a bez reálné databáze.',
    footer: 'Security Lab · výuková simulace · žádný skutečný server, databáze ani spuštění PHP. ' +
      'Zobrazený PHP/SQL kód pochází z bakalářské práce a slouží jako referenční materiál.'
  },

  /* ===================== 1 · SQL INJECTION ============================== */
  sqli: {
    title: 'SQL Injection',
    tag: 'A05 · Injection',
    icon: 'database',
    desc: 'Obejití autentizace tautologií — payload ' + "' OR 1=1 -- " + 'v přihlašovacím formuláři.',
    scenarioHint: 'Přihlašovací formulář',
    flaws: [
      { id: 'concat', snippetKey: 'concatLogin',
        title: 'Dynamické skládání dotazů konkatenací řetězců',
        explanation: 'Uživatelský vstup tvoří přímou součást výsledného SQL příkazu. Databázový ' +
          'server nemá jak rozlišit, která část řetězce je instrukce vývojáře a která data od ' +
          'uživatele — chybí strukturální hranice mezi kódem a daty. To je kořenová příčina celé třídy SQLi.' },
      { id: 'clientDeny', snippetKey: 'clientValidation',
        title: 'Spoléhání na klientskou validaci a filtraci deny-list',
        explanation: 'Validace v JavaScriptu je jako primární obrana bezcenná — útočník ji obejde ' +
          'přímým HTTP požadavkem (curl, Burp). Deny-list zakázaných znaků je navíc obejitelný ' +
          'obfuskací (alternativní syntaxe, kódování, komentáře uvnitř klíčových slov).' },
      { id: 'manualEscape', snippetKey: 'manualEscape',
        title: 'Spoléhání na ruční escapování jako primární obranu',
        explanation: 'Escapování (addslashes) selhává u některých vícebajtových znakových sad, ' +
          'nechrání identifikátory ani čísla, a je spolehlivé jen tehdy, je-li bezchybně aplikováno ' +
          'u každého vstupu. Jediné opomenutí tvoří plně funkční zranitelnost.' },
      { id: 'overPriv', snippetKey: 'overPrivileged',
        title: 'Nadměrná oprávnění databázového účtu',
        explanation: 'Běží-li aplikace pod účtem s právy DROP/ALTER/FILE, dopad úspěšné injekce ' +
          'dalece přesáhne únik dat — útočník může mazat tabulky, měnit schéma nebo číst soubory na serveru.' },
      { id: 'verbose', snippetKey: 'verboseError',
        title: 'Verbose chybové hlášky',
        explanation: 'Detailní chyby databáze v prohlížeči prozrazují syntaxi dotazu, názvy tabulek, ' +
          'verzi DBMS i cesty k souborům — klíčový předpoklad pro error-based injection. Uživateli patří ' +
          'jen generická hláška.' }
    ],
    fixes: [
      { id: 'validate', snippetKey: 'inputValidation', appliesTo: ['clientDeny', 'manualEscape'],
        title: 'Normalizace, validace a sanitizace vstupních dat',
        summary: 'Allow-list na straně serveru — první vrstva obrany.',
        explanation: 'Vstup je normalizován do kanonické formy a ověřen proti allow-listu (co je ' +
          'přípustné), nikoliv deny-listu. Probíhá výhradně na serveru. Je to vrstva obrany do hloubky — ' +
          'nenahrazuje strukturální řešení, ale ve zdejší simulaci payload s metaznaky odmítne.' },
      { id: 'prepared', snippetKey: 'prepared', appliesTo: ['concat', 'manualEscape'],
        title: 'Parametrizace dotazu (Prepared Statements)',
        summary: 'Primární a nejrobustnější obrana proti SQLi.',
        explanation: 'SQL struktura a data se serveru předají odděleně: nejdřív se zkompiluje šablona se ' +
          'zástupnými symboly, pak se dosadí hodnoty výhradně jako data. Databáze vždy rozliší kód a data ' +
          'bez ohledu na obsah vstupu. Rovnocennou alternativou je stored procedura volaná s parametrem ' +
          '(CALL GetUserByUsername(:u)).' },
      { id: 'errors', snippetKey: 'genericError', appliesTo: ['verbose'],
        title: 'Generické chybové hlášky (skrytí detailů)',
        summary: 'Detaily chyby do logu, uživateli jen obecná hláška.',
        explanation: 'Nezachycené výjimky a verbose hlášky prozrazují útočníkovi strukturu dotazu, názvy ' +
          'tabulek a verzi DBMS — vstupní bránu pro error-based injection. Detail musí zůstat na serveru ' +
          '(v logu), uživateli patří jen generická hláška bez technických podrobností.' },
      { id: 'leastpriv', snippetKey: 'leastPriv', appliesTo: ['overPriv'],
        title: 'Princip nejnižšího oprávnění (Least Privilege)',
        summary: 'Minimalizuje dopad, pokud by primární obrana selhala.',
        explanation: 'Aplikační účet dostane jen oprávnění SELECT/INSERT/UPDATE/DELETE — nikdy DROP, ' +
          'ALTER, FILE ani administrátorská práva. I při úspěšné injekci je rozsah škody striktně omezen.' }
    ]
  },

  /* ===================== 2 · XSS ======================================= */
  xss: {
    title: 'Cross-Site Scripting (XSS)',
    tag: 'A05 · Injection',
    icon: 'code',
    desc: 'Stored XSS — recenze s <script>, který ukradne session cookie administrátora.',
    scenarioHint: 'Recenze e-shopu',
    flaws: [
      { id: 'directOutput', snippetKey: 'directOutput',
        title: 'Přímý výpis uživatelského vstupu do HTML bez escapování',
        explanation: 'Aplikace vloží hodnotu z formuláře, URL nebo databáze do HTML bez transformace. ' +
          'Prohlížeč narazí na značky a skript v datech a vykoná je — chová se přesně dle specifikace. ' +
          'Chybí hranice mezi strukturou dokumentu a datovým obsahem.' },
      { id: 'wrongContext', snippetKey: 'wrongContext',
        title: 'Záměna výstupního kontextu — escapování nesprávnou metodou',
        explanation: 'Každý kontext (HTML tělo, atribut, JavaScript blok, URL) má vlastní nebezpečné ' +
          'znaky. htmlspecialchars() ochrání HTML tělo, ale uvnitř <script> bloku neposkytuje ochranu — ' +
          'apostrof a středník zůstanou funkční a skript je spustitelný.' },
      { id: 'dangerousDom', snippetKey: 'dangerousDom',
        title: 'Použití nebezpečných DOM API na straně klienta',
        explanation: 'Sinky jako innerHTML, document.write() a eval() interpretují řetězec jako HTML ' +
          'nebo kód. Vstoupí-li do nich data od uživatele (URL fragment, referrer, API), vzniká ' +
          'DOM-based XSS zcela na straně klienta. Bezpečnou náhradou je textContent.' },
      { id: 'denyList', snippetKey: 'denyList',
        title: 'Spoléhání na deny-list filtraci',
        explanation: 'Blokování tagu <script> je obejitelné event handlery (onerror, onload, ontoggle…), ' +
          'rozdělením klíčových slov komentářem nebo HTML entitami. Deny-list je křehký; spolehlivá je ' +
          'jen allow-list filtrace.' },
      { id: 'noHttpOnly', snippetKey: 'noHttpOnly',
        title: 'Chybějící příznak HttpOnly na session cookies',
        explanation: 'Bez HttpOnly je session cookie čitelná z JavaScriptu — tedy i ze skriptu, který útočník ' +
          'vložil přes XSS injection. Jediný řádek pak stačí k odeslání tokenu na server útočníka a převzetí relace.' }
    ],
    fixes: [
      { id: 'sanitize', snippetKey: 'inputSanitize', appliesTo: ['denyList'],
        title: 'Normalizace, validace a sanitizace vstupních dat',
        summary: 'Allow-list a strip_tags() tam, kde HTML není očekáváno.',
        explanation: 'Vstup je normalizován, zbaven HTML tagů (strip_tags) a ověřen proti allow-listu. ' +
          'Pro bohatý HTML obsah se používá DOMPurify. Sanitizace ale nikdy nenahrazuje output encoding.' },
      { id: 'encode', snippetKey: 'outputEncoding', appliesTo: ['directOutput', 'wrongContext'],
        title: 'Kontextové escapování výstupu — Output Encoding',
        summary: 'Primární a nejúčinnější obrana proti XSS.',
        explanation: 'Escapování se provádí těsně před výstupem a metodou odpovídající kontextu: ' +
          'htmlspecialchars() pro HTML, json_encode() pro JavaScript, urlencode() pro URL. Nedůvěryhodný ' +
          'vstup se pak zobrazí jako data, nikdy se nevykoná jako kód.' },
      { id: 'csp', snippetKey: 'csp', appliesTo: ['dangerousDom'],
        title: 'Content Security Policy (CSP)',
        summary: 'Doplňková vrstva — blokuje inline i externí skripty.',
        explanation: 'Hlavička CSP s script-src \'self\' zakáže inline JavaScript i načítání skriptů z ' +
          'cizích domén. I při přehlédnuté XSS zranitelnosti tak prohlížeč spuštění vloženého skriptu (injection) zablokuje.' },
      { id: 'httponly', snippetKey: 'httpOnly', appliesTo: ['noHttpOnly'],
        title: 'Příznaky HttpOnly a Secure + bezpečná DOM API',
        summary: 'Eliminuje přímou krádež session cookie.',
        explanation: 'HttpOnly zpřístupní cookie jen přes HTTP(S), nikoliv přes document.cookie; Secure ji ' +
          'pošle jen přes HTTPS. Útočníkův skript pak token nepřečte. Klientský kód zároveň používá ' +
          'bezpečné sinky (textContent místo innerHTML).' }
    ]
  },

  /* ===================== 3 · CSRF ===================================== */
  csrf: {
    title: 'Cross-Site Request Forgery (CSRF)',
    tag: 'Broken Access Control',
    icon: 'link',
    desc: 'Podvržený bankovní převod z útočníkovy stránky — varianta GET (<img>) i POST (auto-formulář).',
    scenarioHint: 'Internetové bankovnictví',
    flaws: [
      { id: 'cookieOnly', snippetKey: 'cookieOnly',
        title: 'Spoléhání na cookies jako jediný důkaz autentizace',
        explanation: 'Prohlížeč přikládá session cookie ke každému požadavku na doménu automaticky — i k ' +
          'tomu vyvolanému cizí stránkou. Server, který ověřuje jen přítomnost platné session, neumí odlišit ' +
          'záměrnou akci uživatele od podvrženého požadavku.' },
      { id: 'getState', snippetKey: 'getState',
        title: 'Použití metody GET pro operace měnící stav',
        explanation: 'Stavovou operaci přes GET lze spustit pouhým tagem <img>, <a> nebo skrytým <iframe> — ' +
          'bez formuláře i JavaScriptu. Porušuje to navíc sémantiku HTTP, podle níž je GET bezpečný a idempotentní.' },
      { id: 'noToken', snippetKey: 'noToken',
        title: 'Absence CSRF tokenů',
        explanation: 'Bez tajné hodnoty, kterou prohlížeč nepřikládá automaticky, může útočník zreplikovat ' +
          'jakýkoliv formulář — všechny jeho parametry jsou předvídatelné nebo viditelné ve zdrojovém kódu stránky.' },
      { id: 'badSameSite', snippetKey: 'badSameSite',
        title: 'Chybějící nebo nesprávně nakonfigurovaný atribut SameSite',
        explanation: 'Cookie bez SameSite (nebo SameSite=None) prohlížeč přikládá ke všem cross-site ' +
          'požadavkům, čímž útočník získává volný přístup k plné funkci session.' },
      { id: 'noOrigin', snippetKey: 'noOrigin',
        title: 'Absence ověření hlaviček Origin a Referer',
        explanation: 'Hlavičky Origin a Referer u cross-site požadavku prozrazují cizí původ. Aplikace, ' +
          'která je vůbec nekontroluje, přichází o doplňkovou obrannou vrstvu.' }
    ],
    fixes: [
      { id: 'token', snippetKey: 'token', appliesTo: ['noToken', 'cookieOnly'],
        title: 'Synchronizer Token Pattern (CSRF token)',
        summary: 'Primární a nejspolehlivější obrana proti CSRF.',
        explanation: 'Server vloží do formuláře náhodný token uložený v session a při zpracování jej ověří ' +
          '(časově konstantním hash_equals). Útočník token z cizí domény nepřečte (Same-Origin Policy), takže ' +
          'jej do podvrženého požadavku nemůže zahrnout.' },
      { id: 'samesite', snippetKey: 'sameSite', appliesTo: ['badSameSite', 'cookieOnly'],
        title: 'Atribut SameSite na session cookies',
        summary: 'Nativní ochrana prohlížeče na úrovni přenosu cookie.',
        explanation: 'SameSite=Strict zabrání odeslání session cookie při jakémkoliv cross-site požadavku. ' +
          'Je to doplněk, nikoliv náhrada CSRF tokenu — kombinace obou poskytuje robustní vícevrstvou ochranu.' },
      { id: 'origin', snippetKey: 'originCheck', appliesTo: ['noOrigin'],
        title: 'Ověření hlaviček Origin a Referer',
        summary: 'Doplňkový filtr porovnávající původ s vlastní doménou.',
        explanation: 'Server porovná Origin (případně Referer) s očekávanou doménou a požadavky z cizího ' +
          'původu odmítne. Kvůli možné absenci hlaviček nesmí jít o jedinou ani primární vrstvu ochrany.' },
      { id: 'httpmethod', snippetKey: 'httpMethod', appliesTo: ['getState'],
        title: 'Správné použití HTTP metod',
        summary: 'GET jen pro čtení; stavové operace přes POST/PUT/DELETE.',
        explanation: 'Odmítnutím metody GET u stavového endpointu (405 Method Not Allowed) zmizí celá ' +
          'kategorie útoků přes <img>, <link> a skrytý <iframe>, které jsou omezeny na GET.' }
    ]
  },

  /* ===================== 4 · BAC / IDOR =============================== */
  bacidor: {
    title: 'Broken Access Control & IDOR',
    tag: 'A01 · Broken Access Control',
    icon: 'key',
    desc: 'Manipulace s identifikátorem — čtení cizího účtu (horizontální) a vynucené procházení k admin funkci (vertikální).',
    scenarioHint: 'Klientský portál',
    flaws: [
      { id: 'noOwnership', snippetKey: 'noOwnership',
        title: 'Absence serverové autorizační kontroly při každém požadavku',
        explanation: 'Aplikace ověří, že je uživatel přihlášen, ale neptá se, zda mu daný záznam patří. ' +
          'Změnou id v URL útočník přečte cizí data; systematickou iterací (id=1..N) exfiltruje záznamy všech uživatelů.' },
      { id: 'sequentialId', snippetKey: 'sequentialId',
        title: 'Sekvenční a předvídatelné identifikátory objektů',
        explanation: 'Sekvenční auto-increment ID extrémně snižuje bariéru pro útočníka: rozsah platných ' +
          'hodnot je triviálně odhadnutelný a spojitý. Prozrazuje navíc obchodní informace (počet záznamů, aktivitu).' },
      { id: 'exposedId', snippetKey: 'exposedId',
        title: 'Přímé vystavení interních databázových identifikátorů',
        explanation: 'Primární klíče jsou interní implementační detail. Jejich vystavení v URL či API ' +
          'odpovědích předává klientovi informaci o struktuře backendu. Veřejné identifikátory mají být nepředvídatelné.' },
      { id: 'roleOnly', snippetKey: 'roleOnly',
        title: 'Chybějící kontrola role u operací měnících stav (vertikální eskalace)',
        explanation: 'Endpoint ověří jen to, že je uživatel přihlášen — ne však jeho roli. Každý běžný ' +
          'uživatel tak pouhým doplněním parametru (např. &action=delete) provede administrátorskou operaci, ' +
          'třeba smazání cizího účtu. Role a vlastnictví jsou dvě nezávislé kontroly; žádná nenahrazuje druhou.' },
      { id: 'noApiAuth', snippetKey: 'noApiAuth',
        title: 'Absence autorizační kontroly u API a AJAX endpointů',
        explanation: 'API a AJAX endpointy bývají opomenuty, přestože je útočník může volat přímo bez UI. ' +
          'Chybí-li autorizace, získá přímý přístup k datům. Autorizace musí být konzistentní napříč celou aplikací.' }
    ],
    fixes: [
      { id: 'ownership', snippetKey: 'ownership', appliesTo: ['noOwnership', 'noApiAuth'],
        title: 'Serverová autorizační kontrola ověřující vlastnictví záznamu',
        summary: 'Dotaz kombinuje ID záznamu s ID uživatele ze session.',
        explanation: 'Identita pochází vždy ze serverové session, nikdy z URL. Dotaz vyhledá záznam jen v ' +
          'datech přihlášeného uživatele (… AND user_id = :user_id). Nepatří-li mu, výsledek je prázdný a aplikace ' +
          'vrátí jednotnou hlášku 404 — útočník se nedozví, zda záznam existuje.' },
      { id: 'uuid', snippetKey: 'uuid', appliesTo: ['sequentialId', 'exposedId'],
        title: 'Náhrada sekvenčních identifikátorů za nepředvídatelné (UUID)',
        summary: 'Doplňková vrstva — ztěžuje výčtový útok.',
        explanation: 'UUID v4 (128bitový náhodný identifikátor) činí systematickou enumeraci výpočetně ' +
          'neproveditelnou. Je to ale doplněk, nikoliv náhrada autorizace — kdo UUID legitimně získá, projde, ' +
          'pokud autorizační podmínka chybí.' },
      { id: 'leastprivApp', snippetKey: 'leastPrivApp', appliesTo: ['roleOnly', 'noApiAuth'],
        title: 'Princip nejnižšího oprávnění na aplikační úrovni',
        summary: 'Centralizovaná autorizace; role mají jen nezbytná práva.',
        explanation: 'Všechny přístupové kontroly procházejí jedinou funkcí authorize(). Role disponují pouze ' +
          'právy nezbytnými pro svou funkci; běžný uživatel tak admin akci (user.manage) neprovede ani přímým přístupem k URL.' }
    ]
  },

  /* ===================== 5 · DoS / DDoS =============================== */
  dos: {
    title: 'DoS a DDoS (aplikační vrstva)',
    tag: 'L7 · Resource Exhaustion',
    icon: 'gauge',
    desc: 'Aplikační DoS — Slowloris (low & slow) a asymetrické vyčerpání zdrojů dotazem limit=999999.',
    scenarioHint: 'Vyhledávací endpoint',
    flaws: [
      { id: 'unboundedQuery', snippetKey: 'unboundedQuery',
        title: 'Neomezené databázové dotazy bez stránkování a horního limitu',
        explanation: 'Přebírá-li endpoint počet výsledků přímo od klienta (nebo žádný limit nemá), jediný ' +
          'validní požadavek limit=999999 přiměje server načíst a serializovat statisíce řádků. Asymetrie mezi ' +
          'minimálním vstupem a obří zátěží je charakteristickým rysem L7 útoků.' },
      { id: 'noRateLimit', snippetKey: 'noRateLimit',
        title: 'Absence omezení frekvence požadavků (rate limiting)',
        explanation: 'Bez sledování frekvence může klient opakovat nákladný endpoint neomezeně rychle a ' +
          'vyčerpat zdroje. Nejnebezpečnější je u přihlašování, obnovy hesla, exportů a odesílání e-mailů.' },
      { id: 'noInputLimit', snippetKey: 'noInputLimit',
        title: 'Neomezená velikost a komplexita vstupů',
        explanation: 'Bez limitu velikosti těla požadavku, délky řetězce či počtu parametrů server alokuje ' +
          'paměť úměrnou vstupu bez horní hranice. Útočník odešle obří tělo požadavku (stovky MB) a vyčerpá paměť.' },
      { id: 'noTimeout', snippetKey: 'noTimeout',
        title: 'Absence timeoutů na databázová spojení a zpracování',
        explanation: 'Dotaz bez maximálního času běhu může blokovat vlákno neomezeně dlouho. Absence HTTP ' +
          'timeoutu navíc přímo umožňuje Slowloris — server čeká na záměrně nedokončený požadavek.' },
      { id: 'syncHeavy', snippetKey: 'syncHeavy',
        title: 'Synchronní zpracování výpočetně nákladných operací',
        explanation: 'Nákladná operace (generování PDF, hromadné e-maily) běžící synchronně v rámci jednoho ' +
          'požadavku blokuje vlákno po celou dobu. Dostatek souběžných požadavků vlákna vyčerpá. Řešením jsou asynchronní fronty.' }
    ],
    fixes: [
      { id: 'inputlimit', snippetKey: 'validateInput', appliesTo: ['noInputLimit'],
        title: 'Validace a omezení vstupů pro DoS context',
        summary: 'Maximální velikost a počet pro každý vstupní bod.',
        explanation: 'Každý endpoint má definovánu maximální velikost požadavku, délku pole a počet položek; ' +
          'překročení se odmítne (413 / 415). Limity platí i na úrovni php.ini (post_max_size, max_input_vars…).' },
      { id: 'ratelimit', snippetKey: 'rateLimit', appliesTo: ['noRateLimit', 'syncHeavy'],
        title: 'Rate limiting na úrovni aplikace',
        summary: 'Limit počtu požadavků v posuvném časovém okně.',
        explanation: 'Sleduje se počet požadavků klienta v časovém okně; při překročení se vrací 429 Too Many ' +
          'Requests s hlavičkou Retry-After. Limity se kalibrují podle reálného chování legitimních uživatelů.' },
      { id: 'pagination', snippetKey: 'pagination', appliesTo: ['unboundedQuery'],
        title: 'Stránkování a pevné limity databázových dotazů',
        summary: 'Počet záznamů určuje vždy server, ne klient.',
        explanation: 'Klíčové je min($requested, MAX_RESULTS_PER_PAGE): ať klient zadá cokoliv, server nikdy ' +
          'nevrátí víc než pevné maximum. Konstantu nelze obejít parametrem požadavku.' },
      { id: 'timeout', snippetKey: 'timeout', appliesTo: ['noTimeout', 'syncHeavy'],
        title: 'Timeouty na databázová spojení a zpracování požadavků',
        summary: 'Žádný požadavek neobsadí vlákno neomezeně dlouho.',
        explanation: 'PDO::ATTR_TIMEOUT a MAX_EXECUTION_TIME omezí dobu navázání spojení i běhu dotazu; HTTP ' +
          'timeout uzavře nedokončené spojení. Spolu eliminují zaseknuté dotazy i Slowloris.' }
    ]
  }
};
