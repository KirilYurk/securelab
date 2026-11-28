# Звіт WEB ЛР 5

- Автор/група: ____________________ (заповнити).
- Спільний сценарій 2-A, профіль A: «Stored XSS у description/comment; безпечний list/details render».
- **Рівень: відмінний («Відмінно»).**
- ОС: Windows 10. Браузери: Google Chrome 158 і вбудований Chromium 156 (Claude desktop).

## Для всіх рівнів

### DEL-01

Карта — `docs/source-to-sink.md`; докази — `docs/browser-security-evidence.md` і `docs/evidence/lr05/`.

| До | Першопричина | Fix | Retest | Залишковий ризик |
|---|---|---|---|---|
| Маркер з `resources/lab05-marker.txt` в описі (і seed-коментарі) виконувався: `'executed'`, `<img>` у DOM, запит до `/x`. Alice зберегла → **Morgan** відкрив → виконалось у його вікні (stored + DOM-based) | `browser-lab.js` передавав недовірені `description` і `comments[].text` у `innerHTML` (HTML-парсер) | єдиний helper `renderText` → `replaceChildren(createTextNode(text))` для обох полів; дані не змінено, sanitizer і фільтрів немає | маркер — текст, `null`, DOM-тест PASS (vulnerable — FAIL), 5 позитивних рядків дослівно | інші майбутні клієнти/sink-и; сторонній скрипт Scalar (поза CSP у Development); CSRF до ЛР 6 |

### DEL-02

- **Scaffold:** release `lab-05-start-v1`, base_commit `42ed6724b06969f14586db4888aa603ef166a978` (`v0.4.0`), entry_parent `356ab24` (звіт ЛР 4 у `main`).
- **Коміти:**
  - vulnerable — `1ddc67b` «lab5: install scaffold lab-05-start-v1 (vulnerable state)»;
  - seed — `aeaeeda`;
  - **fixed** — `b798c33` «lab5: render description and comments as text, not HTML»;
  - CORS — `40acb18`;
  - CSP report-only — `238ddec`;
  - CSP enforcement — `4f0325a`.
- **Тег `v0.5.0`** «Lab 5 browser security verified» — на коміті з документацією ЛР 5, після фінального retest; `main` — fast-forward до нього.
- **Передавання:** remote https://github.com/KirilYurk/securelab (гілка `lab/5-browser-xss`, тег `v0.5.0`, `main`) і перевірений bundle.
- **Перевірки:**
  - `dotnet build SecureLab.sln -c Release` → 0 Warning(s), 0 Error(s);
  - `dotnet test tests/SecureLab.Api.Tests -c Release` → **Passed 106, Failed 0**: 96 тестів ЛР 1–4 + 10 нових `Lab05BrowserSecurityTests` — немає HTML-sink у клієнтах, маркер зберігається без змін, seed-маркер у JSON, CSP і заголовки, CORS для 4173/4174.

### DEL-03 — контрольні питання

1. **Чому значення з БД лишається недовіреним?** БД зберігає те, що прийшло від користувачів. Запис у «свою» базу не робить рядок безпечним HTML. Довіра визначається не місцем зберігання, а контекстом виведення.
2. **Source, перетворення і sink у моєму потоці.** Textarea `description` → POST JSON → `CreateIncidentRequest.Description` (Trim, довжина) → `incidents.description` → `IncidentDetailsResponse.description` → `response.json()` → було `#description.innerHTML`, стало текстовий вузол (`docs/source-to-sink.md`).
3. **Stored, reflected, DOM-based.**
   - Stored — шкідливі дані зберігаються на сервері й виконуються в інших користувачів.
   - Reflected — повертаються одразу з того самого запиту (параметр URL → сторінка).
   - DOM-based — небезпечне перетворення відбувається в клієнтському JS.
   - Мій випадок — stored (у БД, виконалось у Morgan) і водночас DOM-based (sink — `innerHTML` у `browser-lab.js`).
4. **Чому блокування `<script>` не працює.** Маркер узагалі без `<script>`: `<img onerror>`. Є десятки тегів і обробників, кодувань, регістрів. Чорний список завжди неповний і ще й ламає легітимний текст.
5. **textContent vs sanitizer.** `textContent` ніколи не розбирає HTML — дані завжди текст. Sanitizer розбирає HTML і видаляє «небезпечне», дозволяючи частину розмітки. Він потрібен лише тоді, коли форматований HTML — вимога. У 2-A такої вимоги немає, тож правильний вибір — текст.
6. **Чому не regex-sanitizer.** HTML не регулярна мова. Браузер виправляє некоректну розмітку, і regex легко обходиться вкладенням, кодуванням чи нестандартними атрибутами. Надійний sanitizer — це повноцінний HTML-парсер (наприклад, DOMPurify), а не регулярний вираз.
7. **Три частини origin.** Схема + хост + порт: `http://localhost:4173` ≠ `http://localhost:5080`, бо порти різні.
8. **Preflight.**
   - Надсилає браузер, не JavaScript: `OPTIONS` з `Origin`, `Access-Control-Request-Method`, `Access-Control-Request-Headers` для «непростого» запиту (тут — заголовок `X-Lab-Cors-Probe`).
   - Сервер відповідає `Access-Control-Allow-Origin/Methods/Headers` (і `Credentials`).
   - Лише після дозволу браузер надсилає фактичний запит.
9. **Хто оголошує і хто виконує CORS.** Оголошує сервер (заголовки `Access-Control-*`, policy в `Program.cs`). Виконує браузер: вирішує, чи віддати відповідь JavaScript та чи надсилати запит після preflight.
10. **Чому curl читає те, чого не може браузер.** CORS захищає користувача браузера від чужого JavaScript у його сеансі. curl — не браузер, «чужого скрипту» там немає, тому обмеження до нього не застосовується. Сервер відповідає однаково.
11. **CORS — не авторизація й не захист від CSRF.**
    - Без cookie з дозволеного origin — 401 (авторизація окремо).
    - З недозволеного 4174 запит із cookie **виконався на сервері** (журнал), лише відповідь не віддали JS.
    - Від CSRF захищають SameSite і anti-forgery (ЛР 6).
12. **Чому wildcard і credentials несумісні.** `Access-Control-Allow-Origin: *` з cookie дозволив би будь-якому сайту читати відповіді від імені користувача. Тому браузер відхиляє таку комбінацію, а ASP.NET навіть не стартує з `AllowAnyOrigin` + `AllowCredentials`.
13. **Межі CSP.** CSP обмежує, звідки завантажуються й виконуються ресурси, і блокує інлайн-обробники (маркер `onerror` теж). Але CSP:
    - не виправляє небезпечний sink;
    - не допомагає, якщо шкідливий код прийде з дозволеного джерела;
    - має винятки (тут — Scalar у Development);
    - може бути послаблена `unsafe-inline`.

    Це другий шар, а не заміна безпечного DOM.
14. **nosniff, Referrer-Policy, frame-ancestors.**
    - `nosniff` — браузер не вгадує MIME-тип (JSON не стане скриптом).
    - `no-referrer` — URL з Guid не витікає в Referer.
    - `frame-ancestors 'none'` — сторінку не можна вбудувати в чужий iframe (clickjacking).

**Власні рішення:**
- **Сире значення зберігається без змін.** Кодування на вході зіпсувало б дані для інших споживачів (API, звіти) і все одно не захистило б від іншого sink.
- **Валідацію ЛР 2 не посилено.** Заборона `<`/`>` зламала б легітимний текст («5 < 7»), а безпечний sink усуває причину.
- **Гілку створено від `main`, а не від тегу `v0.4.0`.** Інакше втратився б коміт зі звітом ЛР 4 і `main` не просувався б fast-forward.

## Додатково для Добре та Відмінно

- **IncidentComment.Text** — другий потік у `docs/source-to-sink.md`: seed-коментар `…0005`, до `'executed'`, після — текст.
- **Safe helper** — `renderText` (`browser-lab.js:9–10`), один для обох полів.
- **Preflight** 4173/4174, **cookie-дослід** (4174 виконано сервером, відповідь не віддано; без `AllowCredentials` — помилка), **CSP enforcement** і **заголовки** — у `docs/browser-security-evidence.md`.
- **Review XSS / CORS / CSRF / authorization:**
  - XSS — код у нашому origin, захист — безпечний sink (+ CSP);
  - CORS — дозвіл читати іншому origin, не захист;
  - CSRF — підробка надсилання, захист — SameSite / anti-forgery (ЛР 6);
  - авторизація — права над ресурсом (ЛР 4).
- **Обґрунтування policy:**
  - CORS — лише Development, один точний origin, лише GET і один заголовок;
  - CSP — лише `'self'` без `unsafe-inline`, бо сторінки не мають inline-коду.

## Додатково для Відмінно

- **DOM-тест** `tests/browser/description-dom.js`:
  - vulnerable `1ddc67b` — FAIL «Text changed» (вбудований Chromium 156);
  - fixed `b798c33` — 4×PASS у Chrome 158 від імені alice, включно з comments, повторним render без дублювання і 5 позитивними рядками.
- **CSP:** report-only (`238ddec`, порушення записано, запит надіслано) → enforcement (`4f0325a`, «The action has been blocked»).
- **Правила виведення за контекстом** (перевірено `safe-url.js`, 7 очікуваних рядків):
  - текст — `textContent`;
  - атрибут — `setAttribute` зі статичною назвою;
  - URL — перевірка схеми allowlist http/https, бо `javascript:` проходить як текст;
  - JavaScript-контекст — дані не вставляються взагалі.
- **Залишковий ризик стороннього скрипту:** Scalar (`/scalar`) у Development завантажує власні скрипти й виключений із CSP. Компрометація такого пакета виконалася б у нашому origin. У Production маршрут не публікується, а виняток діє лише в Development.

## Декларація використання ШІ

Використовували: **Claude (Anthropic), Claude Code.**

- **Що отримали:**
  - стислий виклад методички;
  - підказки щодо коду (`renderText`, CORS policy, CSP middleware, xUnit-тести заголовків);
  - автоматизацію запуску стенду, probe-серверів і вбудованого браузера для CORS/CSP/синтетичного Reporter;
  - чернетки .md.
- **Що змінено власноруч:** рішення щодо рівня, політики CORS з `AllowCredentials` лише в Development, збереження сирих даних без кодування. Браузерні кроки від імені alice/morgan (Chrome) виконано й знято самостійно.
- **Виконані перевірки:**
  - маркер `'executed'` до і `null` після — у двох вікнах;
  - DOM-тест FAIL/PASS;
  - curl-відповіді для 4173/4174;
  - повідомлення CSP в обох режимах;
  - 106/106 тестів.

## Межі перевірки

**Перевірено фактично на локальному стенді:**
- усе з таблиць DEL-01;
- реальні відповіді `curl`;
- браузерні спостереження в Chrome 158 і Chromium 156;
- автотести 106/106.

**Поза стендом:**
- Production-профіль (`SecurePolicy.Always`, відсутність CORS — перевірено лише кодом/умовою `IsDevelopment`);
- інші браузери (Firefox/Safari);
- контроль Bob у браузері — не виконувався, доступ Bob до чужого інциденту закрито тестами ЛР 4.

Нереальних PASS не записано: частина comments у DOM-тесті синтетичного Reporter — чесний SKIP.
