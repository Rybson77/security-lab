# Security Lab — interaktivní laboratoř webových zranitelností

> Praktická část bakalářské práce o bezpečnosti webových aplikací. Interaktivní výuková
> aplikace, která na pěti reálných zranitelnostech ukazuje **jak útok probíhá**, **kudy tečou
> data** a **jak správně nasazená opatření útok zastaví**.

![Bez buildu](https://img.shields.io/badge/build-žádný-brightgreen)
![Vanilla JS](https://img.shields.io/badge/JavaScript-vanilla-yellow)
![Běží z file://](https://img.shields.io/badge/běží%20z-file%3A%2F%2F-blue)
![Bez frameworků](https://img.shields.io/badge/framework-žádný-lightgrey)
![Jazyk UI](https://img.shields.io/badge/UI-Čeština-blue)
![Typ](https://img.shields.io/badge/součást-bakalářské%20práce-informational)

---

## O projektu

**Security Lab** je samostatná webová aplikace, která doprovází bakalářskou práci a slouží jako
její praktická, „hmatatelná" část. Místo statického popisu zranitelností umožňuje uživateli
každou zranitelnost **sám vyzkoušet** v bezpečném simulovaném prostředí a na vlastní oči vidět
rozdíl mezi zranitelným a zabezpečeným kódem.

Pro každou zranitelnost uživatel projde stejnou **výukovou smyčkou**:

1. **Útok** — spustí útok na záměrně zranitelný systém a sleduje, jak uspěje.
2. **Tok dat** — krok za krokem sleduje cestu svého vstupu systémem
   (Klient → HTTP požadavek → Backend → Databáze → Odpověď) s vyznačením dat pod kontrolou útočníka.
3. **Proč je to zranitelné** — rozbalovací karty s typickými chybami v kódu i návrhu.
4. **Náprava** — přepínači zapne bezpečnostní opatření; tentýž útok pak **selže** a stav se
   přepne na *Zabezpečeno*.

Vše běží **výhradně lokálně v prohlížeči** — žádný server, žádná databáze, žádné spuštění PHP,
žádné síťové připojení. „Backend" i „databáze" jsou věrně simulovány v JavaScriptu.

---

## Demonstrované zranitelnosti

| # | Zranitelnost | Kategorie | Ukázková aplikace |
|---|--------------|-----------|-------------------|
| 1 | **SQL Injection** | Injection | Přihlašovací formulář (`login.php`) |
| 2 | **Cross-Site Scripting (Stored XSS)** | Injection | Recenze e-shopu (`recenze.php`) |
| 3 | **Cross-Site Request Forgery (CSRF)** | Broken Access Control | Internetové bankovnictví (`transfer.php`) |
| 4 | **Broken Access Control & IDOR** | Broken Access Control | Klientský portál (`account.php`) |
| 5 | **DoS / DDoS (aplikační vrstva)** | Resource Exhaustion (L7) | Vyhledávací endpoint (`search.php`) |

Každá zranitelnost nabízí několik **scénářů** (různé payloady a vektory útoku, včetně
legitimního provozu pro kontrast) a několik **přepínatelných opatření**, jejichž kombinace mění
výsledek útoku.

---

## Jak to spustit

Není potřeba žádná instalace ani build. Stačí otevřít vstupní soubor aplikace v prohlížeči:

```bash
# macOS
open security-lab/index.html
```

Případně soubor `security-lab/index.html` jen otevřete dvojklikem.

> Volitelně lze obsah servírovat i přes libovolný statický server
> (`npx serve security-lab`, `python3 -m http.server` apod.), ale **není to nutné** — aplikace
> je záměrně navržena tak, aby fungovala přímo z `file://` bez jakékoli infrastruktury.

---

## Struktura repozitáře

```text
Security Lab/
├── security-lab/                 # ← SAMOTNÁ APLIKACE (otevři index.html)
│   ├── index.html                #    vstupní bod: dashboard + router
│   ├── css/                      #    tmavý „lab" motiv (theme / layout / components)
│   ├── js/
│   │   ├── app.js                #    router + kontrolér jedné zranitelnosti
│   │   ├── layout.js             #    sdílený skeleton, util, ikony, zvýrazňovač kódu
│   │   ├── engine/               #    simulace: databáze, backend, tok dat, postup
│   │   ├── vulns/                #    5 modulů zranitelností (sqli, xss, csrf, bac-idor, dos)
│   │   └── data/                 #    kódové snippety + české texty UI
│   ├── PROGRESS.md               #    stav buildu (checklist)
│   └── README.md                 #    PODROBNÁ technická dokumentace aplikace
│
├── kody.txt                      # přehled všech kódů a scénářů (podklad pro psaní práce)
├── Takhle.docx                   # text bakalářské práce (zdroj odborného obsahu)
├── SECURITY_LAB_MEGAPROMPT.md    # zadání a specifikace aplikace
└── README.md                     # tento soubor
```

Podrobný rozpad architektury aplikace (jednotlivé soubory, jak spolu moduly komunikují, jednotný
tvar modulu zranitelnosti) najdeš v [`security-lab/README.md`](security-lab/README.md).

---

## Vazba na bakalářskou práci

Veškerý odborný obsah aplikace (scénáře útoků, typické chyby, ukázkový kód i bezpečná opatření)
vychází z kapitoly **„Analýza vybraných hrozeb a jejich dopadů"** bakalářské práce.

| Část v aplikaci                 | Zdroj v práci                                              |
|---------------------------------|-----------------------------------------------------------|
| Scénář útoku                    | *Reálný scénář a demonstrační příklad*                    |
| Karty „Proč je to zranitelné"   | *Typické chyby v kódu nebo návrhu*                        |
| Přepínače „Náprava"             | *Implementace preventivních opatření a bezpečných postupů* |
| Zobrazený PHP / SQL kód         | code bloky u jednotlivých zranitelností                   |

---

## Technické zásady a omezení

Aplikace záměrně dodržuje sadu tvrdých omezení, aby byla maximálně přenositelná a bezpečná:

- **Pouze HTML / CSS / vanilla JavaScript** — žádné frameworky, žádný build, žádné závislosti.
- **Žádný skutečný backend ani databáze** — „server" a „databáze" jsou simulovány v JS
  (`js/engine/`). Zobrazený PHP/SQL kód je referenční materiál z práce; jeho chování je v JS
  věrně napodobeno.
- **Běh z `file://`** — aplikace funguje po otevření souboru bez serveru. Proto se nepoužívají
  ES moduly (`import`/`export`), ale klasické `<script>` tagy registrující se do globálního
  objektu `window.SecurityLab`.
- **Stav pouze v paměti** — stav simulace (databáze, relace, aplikovaná opatření) žije po dobu
  relace, aby aplikace fungovala i v sandboxovaných kontextech.
- **Přístupnost** — respektuje `prefers-reduced-motion` (animace toku dat jsou nahrazeny
  okamžitými přechody).
- Konzistentní tmavý „lab" motiv, veškeré texty rozhraní v češtině.

---

## Bezpečnostní upozornění

Jde o **výukovou simulaci**. Zobrazený zranitelný kód slouží k pochopení a demonstraci chyb —
**nikdy jej nepoužívejte v produkci**. Žádný útok se v aplikaci neděje doopravdy; vše probíhá
lokálně v prohlížeči nad simulovanými daty.

---

*Součást bakalářské práce o bezpečnosti webových aplikací.*
