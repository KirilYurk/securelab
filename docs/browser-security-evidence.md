# Докази безпеки браузера (DEL-01)

**Рівень:** відмінний («Відмінно»). Паролі, значення cookie/token та export browser storage тут не записані.

## Стенд і Git-стан

**Середовище:**
- Windows 10, .NET SDK 10.0.404, PostgreSQL 18.4 (Docker Compose);
- браузери: Google Chrome 158 (вікна alice/morgan) і вбудований Chromium 156 (Claude desktop) — для синтетичного Reporter, CORS-probe і CSP;
- API — `http://localhost:5080` (Development); probe-origin — `http://localhost:4173` (дозволений) і `http://localhost:4174` (контроль), `py -3 -m http.server … --directory demonstrations/cors-probe`.

**Receipt `.scaffolds/lab-05.json`:**
- release `lab-05-start-v1`, inherits `v0.4.0`;
- base_commit `42ed6724b06969f14586db4888aa603ef166a978`;
- entry_parent `356ab2423cfe2c5e8a537f805ca58c2563ed685c`.

entry_parent ≠ base_commit, бо після тегу `v0.4.0` у `main` був коміт звіту ЛР 4 «Record lab 4 hashes». Гілку `lab/5-browser-xss` створено від `main`, щоб не втратити цей звіт і зберегти fast-forward у `main`. Інсталятор перевіряє лише, що `v0.4.0` — предок HEAD.

**Коміти:**

| Коміт | Зміст |
|---|---|
| `1ddc67b` | vulnerable: scaffold |
| `aeaeeda` | seed маркера коментаря (клієнт ще вразливий) |
| `b798c33` | **fixed** — безпечний рендер |
| `40acb18` | CORS |
| `238ddec` | CSP report-only |
| `4f0325a` | CSP enforcement + тести заголовків |

Тег `v0.5.0` — на коміті з документацією ЛР 5; `main` fast-forward. Передавання — GitHub `KirilYurk/securelab` і bundle.

**Механізм сеансу** (Application → Cookies → `http://localhost:5080`, без Value): `.AspNetCore.Identity.Application`, Domain `localhost`, Path `/`, HttpOnly ✓, SameSite `Lax`, Secure — ні (локальний HTTP), Expires — Session.

## Гіпотеза й REG-XSS-01

**Карта Description** — `docs/source-to-sink.md`.

**Гіпотеза:** значення з `textarea description` (`browser-lab.html`) зберігається в `incidents.description`, повертається через `IncidentDetailsResponse.description` і передається в `#description.innerHTML` як HTML-розмітка. Тому за умови, що в описі є HTML-подібний рядок з обробником події, браузер може інтерпретувати дані як код, а не як звичайний текст.

**Передумови:**
- `dotnet run --project src/SecureLab.Api -- --reset-database` і `dotnet run --project src/SecureLab.Api` (пароль seed — лише змінна середовища);
- вхід на `/auth-lab.html`;
- маркер — точний рядок з `resources/lab05-marker.txt`;
- створення — форма `browser-lab.html` «Створити й прочитати»;
- читання — «Guid інциденту» → «Прочитати»;
- перевірка в Console — `document.querySelector("#lab05-marker-target").getAttribute("data-lab05-marker")`.

| Спостереження | До fix (`1ddc67b`/`aeaeeda`) | Після fix (`b798c33`+) | Посилання на доказ |
|---|---|---|---|
| Значення в БД/API | `description` = рядок маркера | **той самий** рядок (сире значення не змінювалось) | `evidence/lr05/reg-xss-01-description.txt`; тест `MarkerDescription_IsStoredAndReturnedUnchanged` |
| DOM основного Description | `<img src="x" onerror="…">` у `#description`; значок битого зображення; запит до `/x` | один вузол `#text`, `childElementCount = 0`, маркер видно як текст | `reg-xss-01-description.txt`; знімки `lr05-u02`, `lr05-u05` |
| Дія marker | `'executed'` (і після перезавантаження без нового вводу — stored) | `null` | те саме; `lr05-u03` (до), `lr05-u05` |
| Апостроф/лапки, 5 < 7, Unicode, HTML-like | — | `Користувач O'Brien написав "терміново"`, `5 < 7 і 9 > 3`, `Київ — Ω`, `<b>жирний</b> текст` показано дослівно, один текстовий вузол | DOM-тест «5 positive strings shown literally» (`lr05-u06`) |
| Довжина за правилами ЛР 2 | — | 3900 × «А» (ліміт 4000) — 201 і повний текст | той самий DOM-тест |
| Вікно Morgan: GET і перевірка marker; контроль Bob | Alice створює `f003d14f…`, Morgan (інкогніто) — GET 200, `'executed'` | Morgan — GET 200, маркер текстом | `lr05-u03`, `lr05-u05` |

Контроль Bob у браузері не виконувався. Bob не бачить інцидентів Alice — 404 за політикою ЛР 4, тести `A03_…` / `A10_…` (`Lab04AccessTests.cs`). Тому Bob — не свідок XSS, а лише перевірка доступу.

**Finding.** Stored + DOM-based XSS у `browser-lab.html`.

- **Актив:** сеанс і дії користувача, який переглядає картку (Analyst Morgan бачить усі інциденти); дані на сторінці.
- **Передумови:** автентифікований Reporter може створити інцидент; інший користувач з правом Read відкриває його картку.
- **Першопричина:** `browser-lab.js` передавав недовірені `current.description` і `comment.text` у `innerHTML`, тобто в HTML-парсер. Валідація на сервері тут ні до чого: символи `<` і `>` у описі легітимні.
- **Вплив на стенді:** код з даних виконався у вікні іншого користувача (Morgan); маркер змінив атрибут сторінки.
- **Виправлення:** єдиний helper `renderText(element, text)` → `replaceChildren(document.createTextNode(text))` для обох полів. Ні фільтрів тегів, ні sanitizer, ні зміни даних.
- **Retest:** маркер — текст, `null`, DOM-тест PASS.
- **Залишковий ризик:**
  - інші клієнти, які колись виведуть ці поля через HTML sink;
  - сторонній скрипт Scalar (`/scalar`, лише Development, виключений із CSP);
  - CSP не замінює безпечний sink.

**Повторювана REG-XSS-01:** reset → вхід alice → створити інцидент з маркером → прочитати → `null` і маркер текстом. Негативний контроль — той самий сценарій на `1ddc67b` дає `'executed'`.

## CORS і REG-CORS-01

**Прогноз** (до зміни policy):

| Сценарій | Чи доходить request до API? | Чи може JavaScript прочитати response? | Чому |
|---|---|---|---|
| same-origin 5080 → API | так | так | той самий origin — CORS не застосовується |
| simple GET 4173 → API | так | ні (до policy) / так (після) | простий запит браузер надсилає; читання — лише з ACAO для origin |
| simple GET 4174 → API | так | ні | 4174 не в policy — ACAO немає |
| curl/.http → API | так | не застосовується | CORS — механізм браузера; curl його не виконує |
| preflighted 4173 → API | OPTIONS — так; GET — лише після дозволу | так (після policy) | нестандартний заголовок → спершу OPTIONS |

**Policy:** `Program.cs:34–43` — лише Development, `WithOrigins("http://localhost:4173")`, `WithMethods("GET")`, `WithHeaders("X-Lab-Cors-Probe")`, `AllowCredentials()`. `UseRouting` + `UseCors` — рядки 88–91, перед автентифікацією.

| Клієнт / простий запит | До policy (`b798c33`) | Fixed state (`40acb18`+) | Status, ACAO, Console / доказ |
|---|---|---|---|
| Same-origin 5080 | 200, читається | 200, читається | сторінки `/`, `/browser-lab.html` працюють |
| Allowed 4173 | `TypeError: Failed to fetch`; запит дійшов, ACAO немає | `{status: 200, body: '{"status":"ready"}'}` | `ACAO: http://localhost:4173`, `ACAC: true`; `evidence/lr05/cors-before-browser.txt`, `reg-cors-01-browser.txt` |
| Disallowed 4174 | `TypeError` | `TypeError`, «No 'Access-Control-Allow-Origin' header…» | ACAO немає |
| Direct HTTP / curl | 200, без `Access-Control-*` | 4173 — ACAO + ACAC; 4174 — без `Access-Control-*`; обидва 200 | `cors-before-curl.txt`, `reg-cors-01-curl.txt` |

**REG-CORS-01** — дві фактичні HTTP-відповіді (`curl.exe -sS -D - -o NUL -H "Origin: …" http://localhost:5080/health`):
- 4173 → `200`, `Access-Control-Allow-Origin: http://localhost:4173`, `Access-Control-Allow-Credentials: true`, nosniff, no-referrer;
- 4174 → `200` без жодного `Access-Control-*`.

Те саме перевіряє автотест `Cors_AllowsOnlyExactDevelopmentProbeOrigin`.

**Порядок middleware:** з 4173 `fetch("/api/incidents")` без cookie → **401**, а не CORS-помилка. CORS не підміняє автентифікацію.

**Browser vs direct HTTP:** сервер відповідає обом однаково. Різниця лише в тому, що браузер віддає відповідь JavaScript іншого origin тільки за дозволом ACAO. curl не має «чужого JavaScript», тому читає все.

## Додатково для Добре та Відмінно

**Другий flow IncidentComment.Text:**
- public seed-коментар `30000000-0000-0000-0000-000000000005` до …0001 (Alice, автор Morgan);
- до: `'executed'` і `<img>` у `#comments` (`lr05-u01`);
- після: маркер текстом, `null` (`lr05-u04`).

Єдиний helper `renderText` (`browser-lab.js:9–10`) викликається для description (20) і для кожного коментаря (21–22).

**Preflight:**
- з 4173 — `OPTIONS /health → 204` з `Access-Control-Allow-Origin/Methods: GET/Headers: X-Lab-Cors-Probe/Credentials`, далі `GET 200`;
- з 4174 — `OPTIONS → 204` без `Access-Control-*`, фактичний GET не надсилається.

**Cookie-дослід** (синтетичний Reporter, вхід на 5080; cookie SameSite=Lax спільна для `localhost`, порт не входить у site):
- 4173 «GET» → `200: [ … власний інцидент … ]`;
- 4174 → браузер не віддав відповідь, але журнал API показує **друге виконання** `GetListAsync`. Запит із cookie виконано на сервері: CORS не захищає від CSRF;
- без `AllowCredentials()` (тимчасово, не комічено) → «…'Access-Control-Allow-Credentials' … is '' which must be 'true'…»;
- без входу → 401.

Кінцевий `AllowCredentials()` — лише в Development policy для 4173.

**Review XSS / CORS / CSRF / authorization:**
- **XSS** — дані виконуються як код у нашому origin. Захист: безпечний sink (+ CSP як другий шар).
- **CORS** — дозвіл іншому origin **читати** відповіді; не обмежує надсилання й не є авторизацією.
- **CSRF** — інший сайт змушує браузер надіслати автентифікований запит. Захищає SameSite (частково) і anti-forgery (ЛР 6), а не CORS.
- **Authorization** — що дозволено суб'єкту над ресурсом (ЛР 4). Жоден з механізмів вище її не замінює.

**CSP:**

| Директива CSP | Фактичні ресурси застосунку | Обране джерело / причина |
|---|---|---|
| default-src | `index.html`, `browser-lab.html`, `auth-lab.html` з 5080 | `'self'` — усе з власного origin; fallback для решти |
| script-src | `app.js`, `browser-lab.js`, `auth-lab.js`, `api-fetch.js` (зовнішні файли, без inline) | успадковує `'self'`; `unsafe-inline` не потрібен |
| style-src | `styles.css`, `auth-lab.css` (без inline-стилів) | успадковує `'self'` |
| connect-src | `fetch` лише до `/api/*` на 5080 | успадковує `'self'`; probe 4173 не додається |
| img-src | зображень немає | `'self'`; маркерний `<img src=x>` тепер узагалі не створюється |
| frame-ancestors | вбудовування не потрібне | `'none'` — захист від clickjacking (не успадковується від default-src, тому задано окремо) |

**Місце зміни:** наявний middleware заголовків, `Program.cs:62–80` (не другий middleware, не appsettings). Виняток — `/scalar` лише в Development.

**Enforcement:**
- document `200`;
- рівно один `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'` на `/`, `/browser-lab.html`, `/auth-lab.html`, `/api/incidents`;
- три сторінки без повідомлень CSP;
- кероване порушення `new Image().src = "http://localhost:4173/x.png"` → «…violates … "default-src 'self'" … The action has been blocked.» (`evidence/lr05/csp-enforced-headers.txt`).

Автотест `Responses_CarryEnforcedCspAndHardeningHeaders`.

| Header / control | Фактичне значення | Ризик і межа захисту / policy rationale |
|---|---|---|
| X-Content-Type-Options | `nosniff` | браузер не «вгадує» тип: JSON чи текст не виконається як скрипт або стиль; не захищає від XSS у HTML-контексті |
| Referrer-Policy | `no-referrer` | URL з Guid інцидентів не витікає в заголовку Referer на інші сайти; не приховує дані від самого сервера |
| frame-ancestors | `'none'` (у CSP) | сторінки не вбудовуються у `<iframe>` чужого сайту (clickjacking); `X-Frame-Options` не додано — CSP-директива його замінює |

## Додатково для Відмінно

**DOM-тест** `tests/browser/description-dom.js` (Console на `/browser-lab.html`, після входу й перезавантаження):
- **vulnerable `1ddc67b`/`aeaeeda`**, вбудований Chromium 156 — базова версія тесту → `FAIL: Text changed`;
- **fixed `b798c33`+**:
  - Chrome 158 (alice) — `PASS: persisted description…`, `PASS: repeated render… without duplication`, `PASS: 2 comments rendered as plain text (incl. marker)`, `PASS: 5 positive strings shown literally` (`lr05-u06`);
  - вбудований Chromium (синтетичний Reporter) — PASS, comments SKIP (інцидент …0001 невидимий).

**CSP report-only → enforcement:**
- коміт `238ddec` — `Content-Security-Policy-Report-Only`: порушення в Console «…The policy is report-only…», запит **надіслано**;
- коміт `4f0325a` — `Content-Security-Policy`: «…The action has been blocked.», запит **не надіслано**;
- в обох режимах три сторінки потоку без повідомлень (`csp-report-only-headers.txt`, `csp-enforced-headers.txt`).

**safe-url.js** (`evidence/lr05/safe-url-check.txt`): `https://example.com/a`, `http://localhost:5080/incidents/1`, null, null, null, `http://localhost:5080/incidents/1`, null — збігається з очікуваними 7 рядками.

**Різні правила виведення:**
- текст — `textContent`/`createTextNode`;
- атрибут — `setAttribute` зі статичною назвою;
- URL — перевірка схеми (`new URL` + allowlist http/https), бо `javascript:` — валідний текст, але небезпечний URL;
- JavaScript-контекст — дані не вставляються взагалі.

Детальніше й про ризик стороннього скрипту — у `docs/report-lab-05.md`.
