# Security review SecureLab, ЛР 6

**Рівень: відмінний («Відмінно»).**

| Параметр | Значення |
|---|---|
| Commit початку огляду (review-start) | `cdee77a4764cb6fa7e73ea650abf7560efed47af` (`v0.5.0`) |
| Хеші прийнятого merge commit і тегу `v1.0.0` | додає скрипт експорту в PDF |
| Дата | 2026-11-28 |
| SDK | .NET 10.0.404 |
| БД | PostgreSQL 18.4 (Docker Compose, `127.0.0.1:54329`) |
| Профілі | Development (`dotnet run`, `http://localhost:5080`); Production-like (`lr06-resources/commands/Production.ps1 -Mode normal\|broken`) |
| Клієнти | вбудований Chromium (Claude desktop) і Google Chrome; `curl.exe` з cookie jar; xUnit `WebApplicationFactory` |

## 1. Executive summary

**Що перевірено.** Поточні відстежувані файли SecureLab після ЛР 2–5: API, клієнт, конфігурація, журнали й залежності. Перевірку проведено за моделлю загроз (`docs/threat-model.md`).

**Знахідки.** Зафіксовано **6 знахідок**, усі **виправлено** й повторно перевірено:

- **F-01 (P1)** — CSRF на cookie-мутаціях без тіла: чужа сторінка того самого site завершувала сеанс і могла виконати тріаж від імені Analyst.
- **F-02 (P2)** — пошук без обмеження частоти.
- **F-03 (P3)** — невідомі `/api/*` поверталися як 200 text/html через SPA fallback. Знахідка поза checklist.
- **F-04 (P2)** — 500 без заголовків безпеки.
- **F-05 (P2)** — текст SQL у журналі Production.
- **F-06 (P3)** — клієнт виконувався з евристичного кешу.

**Нові controls:**

- antiforgery на всьому cookie-периметрі (5 маршрутів, токен у header `X-CSRF-TOKEN`, cookie `SameSite=Strict`);
- rate limit пошуку за id користувача;
- розширений варіант — **спільне сховище лічильника в PostgreSQL**, перевірене двома реальними процесами API та автоматизованим тестом із двома host-ами.

**Результат фінального прогону** записує скрипт експорту (`--final-run`): `dotnet test SecureLab.sln` на merge commit.

**Головні залишкові ризики:**

- немає HTTPS/HSTS на локальному стенді;
- login CSRF прийнято як низький ризик;
- письмове погодження розширеного варіанта ще не отримано (§8.4).

## 2. Scope та exclusions

**У межах огляду:**

- усі **поточні відстежувані Git-файли** гілки `lab/6-hardening-review`;
- `src/SecureLab.Api` (endpoints, Identity, authorization, клієнт `Client/*`);
- `tests/*`, `infra/compose.yaml`, `infra/.env.example`, `appsettings*.json`;
- журнали console обох профілів;
- NuGet-залежності з lock-файлами.

**Історія Git.** Переглянуто лише пошук фактичного значення `SeedUsers__Password` по всій історії (`git log --all -S`), знайдено 0 рядків. Решту історії **не перевірено**.

**Не перевірено:**

- інші клони, stash, CI — **не перевірено**;
- реальне розгортання за reverse proxy (HTTPS, HSTS, `ForwardedHeaders`, `AllowedHosts`) — поза стендом;
- навантажувальне тестування й DoS — свідомо не виконувалися;
- Redis не використовується.

## 3. System overview і trust boundaries

Компоненти, активи A1–A6, суб’єкти, межі й «межа → тест» описано в `docs/threat-model.md`. Нижче — ланцюжок відмінного рівня.

| Актив | Загроза | Control | Перевірка | Межа |
|---|---|---|---|---|
| A1 сеанс | CSRF-logout з іншого origin того самого site | antiforgery до `SignOutAsync` (`AntiforgeryFilter`, `csrf.js`) | `Lab06CsrfTests.EveryCookieMutation_WithoutToken_…`; браузерний retest F-01 | browser→API |
| A1 облікові дані | перебір паролів | login limiter 5/60 с на IP (ЛР 3) | `Lab03RateLimitTests.Login_IsRateLimitedWith429_AndRecoversAfterWindow`; ручна перевірка §8.1 | browser→API |
| A1 cookie | крадіжка через JS або HTTP | HttpOnly, SameSite=Lax, Secure у Production; security stamp | `CookieFlags_OverHttps_…`, `Production_HidesDevSurfaces_KeepsContracts_AndSecureCookies`, `StolenCookieCopiedBeforeLogout_…` | browser→API, environment→configuration |
| A2 інциденти | IDOR, масове читання | resource authorization + query scoping (ЛР 4) | `Lab04ReadTests.A03_…`, `A10_…`, `A11_…` | browser→API |
| A2 вміст | stored XSS | `renderText`/`textContent`, CSP (ЛР 5) | `Lab05BrowserSecurityTests.*`, `tests/browser/description-dom.js` | API→PostgreSQL→DOM |
| A2/A6 БД | SQL injection | параметризований LINQ + allowlist `sortBy` (ЛР 2) | `Lab02SearchTests.S02_…`, `T04_…`, `T05_…` | API→PostgreSQL |
| A3 тріаж | CSRF від імені Analyst; ескалація Reporter | antiforgery; `IncidentAuthorizationHandler` (Triage) | `RegCsrf01_TriageWithoutToken_…` (повний REG-CSRF-01); `Lab04TriageTests.A06_…`, `A07_…` | browser→API |
| A4 журнали | витік SQL, секретів, токенів | рівень EF `Warning` у Production; структуровані auth-події без credentials | `evidence/lr06/log-review.txt` (усі лічильники 0), `prod-normal-after.txt` | environment→configuration |
| A5 секрети | секрет у Git | секрети лише з env; `.gitignore` | `evidence/lr06/secret-search.txt` | repository→build |
| A6 доступність | flood пошуку з одного акаунта, також через кілька екземплярів | search limiter, `Store=Postgres` | `Lab06SearchRateLimitTests`, `Lab06SharedRateLimitTests`; `advanced-two-instances.txt` | browser→API, API→PostgreSQL |
| A6 контракт | HTML на `/api`, 500 без заголовків | `/api/{**path}` → 404; заголовки в `OnStarting` | `Lab06ProfileTests.UnknownApiRoute_…`, `UnexpectedError_InProduction_…` | browser→API |

## 4. Methodology та test environment

**Початковий стан:**

- `git switch -c lab/6-hardening-review v0.5.0`;
- `docker compose --env-file infra/.env.example -f infra/compose.yaml up -d --wait` → `secure-lab-postgres-1 Healthy`;
- `dotnet run --project src/SecureLab.Api -- --reset-database` → seed (alice, bob — Reporter; morgan — Analyst; admin — Administrator).

**Секрети.** Пароль seed задається лише змінною `SeedUsers__Password` у процесі терміналу; у документах і доказах його немає.

**Локальна БД:** `securelab` у тому `postgres-data`. Тести використовують ту саму БД зі скиданням у фікстурі.

**Хеші:**

- початок — `cdee77a`;
- виправлення — `be23d01`;
- тести — `878532e`;
- документи — наступний commit гілки;
- merge і тег — у метаданих PDF.

**«До»-сценарії** виконувалися на окремому `git worktree --detach v0.5.0`, порт 5090. Робоча гілка при цьому не змінювалася.

**Клієнти:**

- вбудований Chromium — синтетичні Reporter-и, зареєстровані на сторінці; паролі генерувалися в сторінці й ніде не виводилися;
- Google Chrome — seed-акаунти, вручну;
- `curl.exe` з окремим cookie jar, який видаляється після сценарію;
- xUnit `WebApplicationFactory`.

**Команди та коди завершення:**

| Команда | Код | Результат |
|---|---|---|
| `dotnet restore SecureLab.sln --locked-mode` | 0 | lock-файли узгоджені |
| `dotnet build SecureLab.sln` (`TreatWarningsAsErrors`) | 0 | 0 warnings, 0 errors |
| `dotnet test SecureLab.sln` (гілка, `878532e`) | 0 | 119/119 PASS |
| `dotnet package list --project SecureLab.sln --vulnerable --include-transitive` | 0 | вразливих пакетів немає |
| `Production.ps1 -Mode normal` / `-Mode broken` | — | `Hosting environment: Production`; контрольована 500 |
| фінальний `dotnet test SecureLab.sln` на merge commit | див. метадані PDF (`--final-run`) | |

## 5. Findings summary

| ID | Актив | Вплив | Ймовірність | Пріоритет | Статус | ID повторної перевірки |
|---|---|---|---|---|---|---|
| F-01 CSRF на cookie-мутаціях без тіла | A1, A3 | високий: завершення сеансу, незворотний тріаж від імені Analyst | середня | **P1** | Fixed | REG-CSRF-01, `Lab06CsrfTests.*` |
| F-02 пошук без rate limit | A6, A2 | середній: навантаження на БД, автоматизований перебір | середня | **P2** | Fixed | REG-RL-02, `Lab06SearchRateLimitTests`, `Lab06SharedRateLimitTests` |
| F-03 `/api/*` → 200 text/html | A6, A4 | низький: маскування помилок і розвідки | висока | **P3** | Fixed | REG-API-404, `Lab06ProfileTests.UnknownApiRoute_…` |
| F-04 500 без заголовків безпеки | A6 | середній: регресія control ЛР 5 на сторінках помилок | низька | **P2** | Fixed | REG-HDR-500, `Lab06ProfileTests.UnexpectedError_InProduction_…` |
| F-05 SQL у журналі Production | A4, A5 | середній: схема й логіка доступу в журналах | висока (кожен запит) | **P2** | Fixed | REG-LOG-01, `log-review.txt`, `prod-normal-after.txt` |
| F-06 евристичний кеш клієнта | A1, A3 | низький: після оновлення діє старий клієнтський control | середня | **P3** | Fixed | REG-CACHE-01, браузерний retest |

**Обґрунтування пріоритетів:**

- **P1** — знахідка дає зовнішньому суб’єкту (сторінці без облікового запису) змінити стан чужого сеансу або привілейованого ресурсу.
- **P2** — порушення доступності, конфіденційності журналів або регресія наявного control. Зовнішній суб’єкт сам їх не використає: потрібен обліковий запис (F-02), доступ до журналів (F-05) або додаткова вразливість (F-04).
- **P3** — якість контракту чи процесу оновлення без прямого доступу до даних.

Числовий CVSS не наводиться.

## 6. Detailed findings

Кожна знахідка має окрему картку в `docs/findings/`:

- `F-01-csrf-bodiless-cookie-mutations.md`
- `F-02-search-without-rate-limit.md`
- `F-03-unknown-api-route-spa-fallback.md` — **третя виправлена знахідка поза прямим checklist**
- `F-04-security-headers-missing-on-500.md` — підказаний методичкою пункт, тому окремо від третьої
- `F-05-sql-text-logged-in-production.md`
- `F-06-static-client-heuristic-cache.md` — також поза checklist, знайдена під час retest

## 7. Regression results

**Передумови для всіх рядків:**

- автоматизовані тести — `dotnet test SecureLab.sln`, фікстура скидає БД до seed;
- ручні — Development, `--reset-database`.

Фінальний перевірений commit — merge commit `v1.0.0` (метадані PDF). Значення на гілці — `878532e`: **119/119 PASS**.

| ID | Клас | Команда / тест | Передумова | Точний результат | Перевірка стану ресурсу |
|---|---|---|---|---|---|
| S-02 | SQLi | `Lab02SearchTests.S02_ControlInputFromStage3_ReturnsEmptyResultSet`, `S02_PositiveControl_…` | alice | контрольний ввід → `[]`; `USB` → рівно `…0005` | дані не змінюються |
| T-04/T-05 | SQLi / validation | `T04_ApostropheIn…`, `T04_LikeWildcardsAreLiterals_ReturnEmpty`, `T05_UnknownSortBy_Returns400WithSortByKey` | alice | апостроф шукається як літерал; `%`/`_` — літерали; `sortBy=price` → 400 з ключем `sortBy` | — |
| T-02 | validation | `Lab02CreateIncidentTests.T02_InvalidDto_Returns400WithAllFieldKeysAndWritesNothing` (+ межі 160, 5 хв, 90 днів, 40 символів) | alice + токен | 400 з усіма ключами | кількість записів не змінилась |
| A-01…A-07 (ЛР 3) | authentication | `Lab03SessionTests.*`, `Lab03LogoutTests.*`, `Lab03RegistrationTests.*` | — | анонім → 401; підроблений header не змінює principal; невідомий користувач і хибний пароль дають однакову відповідь; після logout стара cookie → 401 | security stamp оновлено |
| A-01…A-12 (ЛР 4) | authorization / IDOR | `Lab04ReadTests.*`, `Lab04MutationTests.*`, `Lab04TriageTests.*`, `Lab04AuditTests.A09_…` | alice, bob, morgan, admin | чужий або невідомий id → однаковий 404; видимий, але заборонений → 403 + `authorization.denied` з `traceId` | стан Bob/Alice не змінився (читання після відмови) |
| REG-XSS-01 | XSS | `Lab05BrowserSecurityTests.ClientScripts_UseNoHtmlParsingSinks`, `MarkerDescription_IsStoredAndReturnedUnchanged`; `tests/browser/description-dom.js` (4×PASS) | маркер у description/comment | маркер зберігається без змін і показується як текст | 1 текстовий вузол, `img` немає |
| REG-CSP-01 | headers | `Responses_CarryEnforcedCspAndHardeningHeaders` | — | `default-src 'self'; frame-ancestors 'none'`, nosniff, no-referrer на 200/401/404 | — |
| REG-CORS-01 | CORS | `Lab05BrowserSecurityTests.Cors_AllowsOnlyExactDevelopmentProbeOrigin` | Development | лише `http://localhost:4173` отримує `Access-Control-Allow-Origin` + credentials; інший origin → без ACAO; у Production політики немає | — |
| **REG-CSRF-01** | CSRF (повний, автоматизований) | `Lab06CsrfTests.RegCsrf01_TriageWithoutToken_Rejected_StateUnchanged_ThenTokenAllowsChange` | morgan, інцидент `…0001` у `New` | login/cookie → triage без токена **400** → стан `New` → підроблений header **400** → стан `New` → `GET /api/auth/csrf-token` → triage з токеном **200** | `Triaged` + рядок `incident_status_history` |
| REG-CSRF-02 | CSRF-периметр | `EveryCookieMutation_WithoutToken_ReturnsSameRejection_AndStateUnchanged`, `TokenOfAnotherUser_IsRejected`, `TokenRoute_RequiresLogin_…` | alice/bob | усі 5 мутацій без токена → 400 з тим самим title; токен Bob у сеансі Alice → 400; токен анонімно → 401; токен `no-store`, cookie HttpOnly + Strict | кількість/вміст інцидентів і сеанс не змінились |
| REG-CSRF-03 | CSRF (браузер) | ручний сценарій F-01, `localhost:4174` → 5080 | синтетичний Reporter | до: 204 + `/api/me` 401; після: 400 + `/api/me` 200 | сеанс не завершено |
| REG-RL-01 | rate limiting (login) | `Lab03RateLimitTests.Login_IsRateLimitedWith429_AndRecoversAfterWindow`; ручна перевірка (§8.1) | — | квота → 429 problem+json → відновлення після вікна | — |
| REG-RL-02 | rate limiting (search) | `Lab06SearchRateLimitTests.Search_IsLimitedPerUser_With429_SeparatePartitions_AndRecovery` | ліміт 3 / 2 с | alice 3×200 → 429; bob → 200; після вікна alice → 200 | — |
| REG-RL-03 | спільний limiter | `Lab06SharedRateLimitTests.TwoApiInstances_ShareOneSearchQuota_ButPartitionsStayIsolated` | 2 host-и, `Store=Postgres` | `[OK, OK, OK, 429, 429]`; інший користувач → OK | рядок `rate_limit_counters` |
| REG-API-404 | контракт | `Lab06ProfileTests.UnknownApiRoute_…`, `UnknownPageOutsideApi_StillServesClient` | — | `/api/nonexistent` → 404 problem+json; сторінка клієнта → 200 html | — |
| REG-HDR-500 | headers / errors | `Lab06ProfileTests.UnexpectedError_InProduction_IsGeneric500WithTraceId_AndKeepsSecurityHeaders` | Production, недосяжна БД | 500 Problem Details з `traceId`, з трьома заголовками; без `Npgsql`, рядка підключення, stack trace | — |
| REG-PROD-01 | профілі | `Lab06ProfileTests.Production_HidesDevSurfaces_KeepsContracts_AndSecureCookies` | Production | `/openapi/v1.json` → 404, CORS-probe без ACAO, cookie `Secure` | — |
| REG-LOG-01 / REG-CACHE-01 | журнали / кеш | ручні (`log-review.txt`, `prod-normal-after.txt`, `f01-csrf-after-browser.txt`) | Production / браузер | `Executed DbCommand` у Production: 0; статичні файли `Cache-Control: no-cache` | — |

**Перевірка чутливості тестів:**

- `Lab06SharedRateLimitTests` з тимчасовим `Store=Memory` падає з `[OK×5]` (`evidence/lr06/shared-limiter-sensitivity.txt`), після відкату `git diff` порожній;
- тести CSRF на `v0.5.0` не компілюються без маршруту токена — закономірно, сценарій «до» задокументовано окремо.

## 8. Hardening controls

### 8.1 Наявні controls і повторна перевірка

- **Login limiter (ЛР 3)** — fixed window 5 / 60 с на IP, 429 problem+json. Повторно перевірено на гілці: успішний login alice (1-й у вікні), далі хибні дані `401 401 401 401` → `429 429` (`evidence/lr06/f02-search-rate-before-after.txt`). Відновлення після вікна перевіряє автоматизований `Lab03RateLimitTests`.
- **Headers** — профіль Production, `curl.exe`. На статусах 200 (`/`), 401 (`/api/incidents`), 404 (`/openapi/v1.json`, `/api/nonexistent`) і 500 (broken) є `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'` (`prod-normal-after.txt`, `controlled-500-after.txt`). До F-04 на 500 їх не було.
- **CSP** (enforced з ЛР 5) клієнт не ламає. Після додавання `csrf.js` як зовнішнього файлу (`'self'`, без inline) нових порушень CSP у консолі немає (`f01-csrf-after-browser.txt`).
- **CORS** — лише Development, точний origin `http://localhost:4173`, `AllowCredentials`. У Production політику не зареєстровано (REG-CORS-01, REG-PROD-01).
- **Search limiter (новий)** — partition за id користувача. Два partitions незалежні (alice 429, bob 200), квота 30/60 с, 429 problem+json, відновлення після вікна (REG-RL-02; ручний прогін 200×30 → 429×10).

### 8.2 Development vs Production

| Аспект | Development | Production |
|---|---|---|
| OpenAPI, Scalar | увімкнені | `/openapi/v1.json` → 404 |
| CORS-probe | `localhost:4173` | немає |
| Cookie `Secure` | SameAsRequest (HTTP локально) | Always |
| antiforgery cookie | `SameSite=Strict`, HttpOnly | те саме + Secure |
| Журнал SQL EF | `Information` | `Warning` (F-05) |
| Помилки | developer exception page (WebApplication автоматично в Development) | `UseExceptionHandler` → generic Problem Details з `traceId` |
| `--reset-database` | дозволено | виняток, reset заборонено |
| Рядок підключення | `appsettings.Development.json` (відкрите навчальне значення) | лише змінна середовища |

### 8.3 Cookie-периметр мутацій (SC)

Джерело переліку — `Map*`-виклики у `src/` (grep); він збігається з OpenAPI Development і з викликами клієнта. Розбіжностей (DISCREPANCY) немає.

| ID | Method + route | Джерело / розбіжність | Яка зміна стану | Cookie authentication | Browser-accessible | Antiforgery validation | Regression ID |
|---|---|---|---|---|---|---|---|
| SC-01 | `POST /api/incidents` | ЛР 2 / OpenAPI / `auth-lab.js`, `browser-lab.js` | новий інцидент | так | так | explicit (`AntiforgeryFilter`) | REG-CSRF-02, T-02 |
| SC-02 | `PUT /api/incidents/{id}` | ЛР 4 / OpenAPI / клієнтського виклику немає | title/description | так | так (fetch) | explicit | REG-CSRF-02, A-02 |
| SC-03 | `DELETE /api/incidents/{id}` | ЛР 4 / OpenAPI / клієнтського виклику немає | видалення | так | так (fetch) | explicit | REG-CSRF-02 |
| SC-04 | `POST /api/incidents/{id}/triage` | ЛР 4 / OpenAPI / клієнтського виклику немає | New → Triaged + історія | так | так (простий POST без тіла) | explicit | **REG-CSRF-01** |
| SC-05 | `POST /api/auth/logout` | ЛР 3 / OpenAPI / `auth-lab.js` | завершення сеансу, security stamp | так | так (простий POST) | explicit, **до `SignOutAsync`** | REG-CSRF-02, REG-CSRF-03 |
| SC-06 | `POST /api/auth/login` | ЛР 3 / OpenAPI / `auth-lab.js` | створює сеанс | **ні** (сеансу ще немає) | так | absent — рішення нижче | REG-RL-01 |
| SC-07 | `POST /api/auth/register` | ЛР 3 / OpenAPI / `auth-lab.js` | новий обліковий запис | **ні** | так | absent — рішення нижче | Lab03Registration T-01/T-02 |
| SC-08 | `GET /api/auth/csrf-token` | ЛР 6 | ставить antiforgery cookie | так | так | — (видає токен; RequireAuthorization, `no-store`) | `TokenRoute_RequiresLogin_…` |

**Рішення щодо login/register.** Cookie-автентифікації до входу немає, тож класичний CSRF не дає доступу до чужого сеансу. Залишається login CSRF: чужа сторінка входить жертвою в акаунт атакувальника, щоб та внесла дані в нього. Для навчального трекера це прийнятий низький ризик. Його обмежують:

- JSON-only тіло: «простий» міжсайтовий запит `text/plain` або `application/x-www-form-urlencoded` → **404**. Перевірено `curl.exe`: routing відкидає endpoint за Content-Type, і відповідає `/api`-fallback F-03.
- CORS: JSON потребує preflight, а чужого origin у політиці немає.
- login limiter. Наступний крок — pre-session antiforgery на login (§10).

**GET-маршрути** стан не змінюють (перевірено читанням коду endpoint-ів), тому antiforgery не потребують.

### 8.4 Розширений варіант: спільне сховище rate limit (PostgreSQL замість Redis)

**Погодження.** Методичка вимагає погодити розширений варіант до реалізації. Письмового погодження викладача **на момент здачі немає**: запит автор надсилає разом із цією роботою. Реалізацію виконано без очікування відповіді. Якщо варіант не буде погоджено, рівень оцінюється за обов’язковою частиною: контроли й регресія з нею не пов’язані, бо `Store=Memory` за замовчуванням.

**Чому PostgreSQL, а не Redis:**

- без нової інфраструктури й залежності: використовується той самий Npgsql;
- той самий том і резервування;
- атомарність забезпечує один SQL-оператор.

**Як працює** (`Security/SharedFixedWindowRateLimiter.cs`):

| Аспект | Реалізація |
|---|---|
| Shared state | таблиця `rate_limit_counters(partition_key, window_id, hits, expires_at)`, PK `(partition_key, window_id)`; `window_id = unix_seconds / window` |
| Атомарність | `INSERT … ON CONFLICT DO UPDATE SET hits = hits + @permits RETURNING hits`: два процеси не можуть «з’їсти» один слот |
| TTL | `expires_at = кінець вікна + window`; прострочені рядки видаляються тим самим з’єднанням (`DELETE … WHERE expires_at < now()`) |
| Partition isolation | ключ `search:<NameIdentifier>`; інший користувач — інший рядок |
| Failure mode | **fail closed**: помилка БД або тайм-аут → відмова 429 і warning у журналі. Без БД API однаково не обслуговує пошук, тому limiter не стає точкою обходу |

**Фактична перевірка:**

1. **Автоматизовано:** `Lab06SharedRateLimitTests` — два незалежні `WebApplicationFactory`-host-и з `Store=Postgres`, ліміт 3: `[OK, OK, OK, 429, 429]`, інший користувач → OK. Чутливість: з `Memory` той самий тест падає (`[OK×5]`).
2. **Два реальні процеси** (`:5080`, `:5081`, Development, одна cookie alice, 3 / 30 с; `evidence/lr06/advanced-two-instances.txt`):
   - `Store=Postgres`: `5080→200 5080→200 5081→200 5081→429 5080→429`. Рядок лічильника `search:10000000-…0001 | 59863356 | 5`.
   - `Store=Memory`: `200 ×5`. Квота фактично подвоюється, і саме цю ваду усуває спільне сховище.

## 9. Dependency and secret audit

**Залежності:** `dotnet package list --project SecureLab.sln --vulnerable --include-transitive` → exit 0, *no vulnerable packages* для обох проєктів (`evidence/lr06/dependency-audit.txt`, 2026-11-28).

| Пакет | Версія | Рішення |
|---|---|---|
| Microsoft.AspNetCore.Identity.EntityFrameworkCore, Microsoft.AspNetCore.OpenApi, Microsoft.EntityFrameworkCore (+ Relational, Design) | 10.0.10 | залишити; версії зафіксовано lock-файлами, restore `--locked-mode` |
| Microsoft.OpenApi | 2.7.5 | залишити; OpenAPI лише в Development |
| Npgsql.EntityFrameworkCore.PostgreSQL | 10.0.3 | залишити; використовується й спільним limiter-ом |
| Scalar.AspNetCore | 2.16.16 | лише Development; у Production UI не мапиться (`/scalar/v1` віддає SPA-сторінку, документації немає) |
| Microsoft.AspNetCore.Mvc.Testing 10.0.10, xunit 2.9.3, xunit.runner.visualstudio 3.1.4, Microsoft.NET.Test.Sdk 17.14.1, coverlet.collector 6.0.4 | — | лише тестовий проєкт |

Нових пакетів ЛР 6 не додає: antiforgery і rate limiting є частиною ASP.NET Core.

**Секрети** (`evidence/lr06/secret-search.txt`): систематичний `git grep -i -E 'password|passwd|secret|api.?key'` по поточних відстежуваних файлах дав 142 збіги. Кожен класифіковано:

- **Назви полів і змінних** (`Password`, `SeedUsers__Password`, `RequireDigit`, DTO, тести) — не секрет.
- **`local-study-password`** у `compose.yaml`, `appsettings.Development.json`, `SecureLabDesignTimeDbContextFactory.cs`, тестах — відкрите навчальне значення локального контейнера, задокументоване в README. Прийнято; у Production рядок підключення лише з env.
- **`unreachable-study-value`**, `NotARealPassword1!` — свідомо фіктивні значення тестів.
- **Фактичний `SeedUsers__Password`** у tracked files — **0**; в історії (`git log --all -S`) — **0**. `infra/.env`, `appsettings.Local.json` ігноруються (`git check-ignore -v`).

**Журнали й аудит** (`evidence/lr06/log-review.txt`). Шість сценаріїв етапу 3:

1. успішний login;
2. невдалий login;
3. відмова в захищеній дії (403), а також CSRF-відмова (400);
4. validation 400;
5. непередбачена 500 у Production;
6. привілейований перехід (тріаж morgan → 200).

Лічильники в обох журналах — **0** для кожного патерну: фактичний пароль seed, `NotARealPassword1!`, `cookie`/`set-cookie`, `X-CSRF-TOKEN`/`CfDJ8` (значення токенів), тіла з полем `password`. Auth-події містять лише id користувача, fingerprint невідомого акаунта, remote і `traceId`. `authorization.denied` має subject/action/resource/result/traceId.

## 10. Residual risks

| Ризик | Статус | Відповідальний | Наступна дія |
|---|---|---|---|
| Немає HTTPS/HSTS: локальний стенд працює лише через HTTP; Secure cookie лише в Production | не перевірено, поза стендом | автор / адміністратор розгортання | TLS на reverse proxy, `UseHsts`, `ForwardedHeaders`, `AllowedHosts` |
| Login CSRF (SC-06) | тимчасово прийнято (низький) | автор | pre-session antiforgery на login |
| Реєстрацію не обмежено частотою: багато акаунтів обходять per-user квоту пошуку | тимчасово прийнято | автор | rate limit `register` на IP + підтвердження e-mail |
| Fail closed спільного limiter-а: при збої БД пошук недоступний | прийнято свідомо (§8.4) | автор | метрика відмов limiter-а |
| XSS на власному origin обійшов би antiforgery | знижено ЛР 5 (`textContent`, CSP) | автор | тримати REG-XSS-01 у регресії |
| Історія Git, окрім пошуку seed-пароля, і CI не перевірені | не перевірено | автор | `gitleaks`/аналог у CI |
| Розширений варіант без письмового погодження | очікує відповіді викладача | автор | надіслати запит, долучити відповідь |

## 11. Conclusion

На `v0.5.0` виявлено й відтворено локально шість знахідок. Усі виправлено в `be23d01`, а тести додано в `878532e`:

- F-01 — CSRF-logout з `localhost:4174` → 204 і завершений сеанс;
- F-02 — 40×200 без 429;
- F-03 — `/api/*` → 200 html;
- F-04 — 500 без заголовків;
- F-05 — `Executed DbCommand` у Production;
- F-06 — застарілий клієнт.

Retest кожної знахідки дав очікуваний негативний результат, positive regression — без змін функціональності. На гілці 119/119 тестів PASS, включно з повним автоматизованим REG-CSRF-01. Розширений варіант (спільний лічильник PostgreSQL) перевірено двома реальними процесами й тестом із перевіркою чутливості. Результат фінального прогону на merge commit `v1.0.0` наведено в метаданих PDF.

## 12. Evidence appendix

Каталог: `docs/evidence/lr06/`. Паролів, cookie, токенів і робочих connection strings у файлах немає; відкрите навчальне значення БД класифіковано в §9.

| Файл | Що доводить | Як відтворити |
|---|---|---|
| `f01-csrf-before.txt` / `f01-csrf-after-browser.txt` | F-01 до/після, браузер | worktree `v0.5.0` або гілка; статичний сервер на `:4174` з `fetch(... {mode:"no-cors", credentials:"include"})` |
| `f02-search-rate-before-after.txt` | F-02 до/після; повторна перевірка login limiter | login alice → 40× `curl.exe … /api/incidents/search?q=USB` |
| `f03-api-fallback-before.txt` | F-03 до | `curl.exe -sS -D - http://localhost:5090/api/nonexistent` на `v0.5.0` (Production) |
| `f04-500-headers-before.txt` / `controlled-500-after.txt` | F-04 до/після; `traceId` у відповіді = запис журналу (`00-1db30e24…`) | `Production.ps1 -Mode broken` + `unexpected-error.http` |
| `f05-sql-in-production-log-before.txt` / `prod-normal-after.txt` | F-05; headers, 404 dev-поверхонь у Production | `Production.ps1 -Mode normal` |
| `log-review.txt` | шість сценаріїв журналу, лічильники витоків 0 | `Select-String` по журналах обох профілів |
| `dependency-audit.txt`, `secret-search.txt` | §9 | команди у файлах |
| `advanced-two-instances.txt`, `shared-limiter-sensitivity.txt` | §8.4 | два `dotnet run` з `Auth__SearchRateLimit__Store=Postgres\|Memory` |

**Як іншій людині зіставити відповідь із журналом:** узяти `traceId` з тіла Problem Details (не з cookie) і знайти його в console-журналі. Для 403 це подія `authorization.denied … traceId=`, для 500 — запис винятку з тим самим `TraceId`.

**Передумови retest для іншої людини:**

1. Docker Desktop (Engine running).
2. `docker compose … up -d --wait`.
3. `SeedUsers__Password` у власному терміналі.
4. `dotnet run --project src/SecureLab.Api -- --reset-database`.
5. `dotnet test SecureLab.sln`.

«До»-сценарії виконуються на `git worktree add --detach ../v050 v0.5.0`.

## Декларація й журнал ШІ

**Використовував.** Сервіс: Claude Code (Anthropic, модель Claude Opus). Автор ставив завдання за методичкою, виконував браузерні сценарії з seed-акаунтами в Chrome, робив знімки екрана й перевіряв результати прогонів. Інтерпретацію пріоритетів і рішення щодо прийнятих ризиків (§8.3, §10) автор погодив.

| Дата | Сервіс | Завдання/фрагмент | Авторська адаптація | Перевірка й результат |
|---|---|---|---|---|
| 2026-11-28 | Claude Code | огляд коду `v0.5.0` за моделлю загроз, пошук знахідок F-01…F-06 | вибір рівня «відмінний» і розширеного варіанта; погодження пріоритетів | кожну знахідку відтворено локально на worktree `v0.5.0` (докази `f0x-*-before.txt`) |
| 2026-11-28 | Claude Code | `AntiforgeryFilter`, `Lab06Hardening`, `SharedFixedWindowRateLimiter`, `csrf.js`, зміни `Program.cs` і конфігурації | вибір PostgreSQL замість Redis (без нової інфраструктури) | build з `TreatWarningsAsErrors`; браузерні потоки в Chrome (login, logout, створення інциденту) |
| 2026-11-28 | Claude Code | тести `Lab06HardeningTests`, адаптація `TestAuth`, ЛР 3–5 | — | 119/119 PASS; перевірка чутливості спільного limiter-а |
| 2026-11-28 | Claude Code | `threat-model.md`, `security-review.md`, картки findings | перевірка відповідності фактам власного стенда | докази в `docs/evidence/lr06/`; пошук секретів у доказах — 0 збігів |
