# Звіт ЛР04

## Контекст і межа виконання

- Автор/група: ____________________ (заповнити).
- **Рівень:** відмінний («Відмінно»). Реалізовано весь периметр доброго рівня (list/update/delete/triage/child/audit) і додатково: окремий resource-based handler, A-11 для search і severity-summary з окремим finding.
- **Baseline:** власний 2-A, base tag `v0.3.0` = `5f5f3f4f49b2d19e1147e00beaa035a1e696806a`. Гілка `lab/4-authorization` від `v0.3.0`. ЛР 3 після тегу не виправлялася; `global.json` уже відповідав політиці SDK.
- **Головна action:** перегляд деталей `GET /api/incidents/{id}` (entry-контракт ЛР 5) плюс повний периметр мутацій доброго рівня.
- **Політика видимості: 404.** Чужий інцидент для автентифікованого, якому ресурс не видимий, невідрізнимий від неіснуючого id. Якщо ресурс видимий, але дія заборонена, — 403 і audit. Обґрунтування — `docs/access-matrix.md`.
- **Маршрути мого рівня:**
  - `GET /api/incidents`, `GET /api/incidents/{id}`, `PUT /api/incidents/{id}`, `DELETE /api/incidents/{id}`, `POST /api/incidents/{id}/triage`;
  - `GET /api/incident-comments/{id}`;
  - `GET /api/incidents/search`, `GET /api/incidents/severity-summary`;
  - `POST /api/incidents` — успадкований, без змін.
- **Коміти:**
  - vulnerable: `b77f705a9be173839c56ba0943643361db7374d9` — «Document lab 4 access matrix and IDOR PoC (vulnerable state)»; код = `v0.3.0`;
  - fixed: `42ed6724b06969f14586db4888aa603ef166a978` — «Enforce resource authorization for incidents».
- **Тег:** `v0.4.0` → `42ed672` (fixed commit, на якому перевірено build і тести). Цей звіт додано наступним комітом «Record lab 4 hashes»; тег не пересувався.

## Матриця і server-side рішення

Повна матриця, політика 404/403 і деталі triage — у `docs/access-matrix.md`.

**Правила:**
- Reporter працює лише з власними інцидентами.
- Analyst читає всі інциденти (разом з internal-коментарями) і має одне привілейоване право — New → Triaged.
- Administrator додаткових прав не має: опубліковане правило 2-A їх не визначає.

**Суб'єкт** — лише verified principal: `IncidentAccessScope.TryCreate` (`Application/Incidents/IncidentAuthorization.cs:20`) читає claim `NameIdentifier` і роль з cookie. Тіло, URL, query й заголовки не використовуються.

**Де що реалізовано:**

| Механізм | Місце |
|---|---|
| Анонім → 401 | `.RequireAuthorization()` на групі `/api/incidents` (`Presentation/Endpoints/IncidentEndpoints.cs:23`), на child-маршруті (рядок 66), на search (`Scaffolding/Lab02Endpoints.cs:22`); create захищено з ЛР 3 |
| Resource-based handler | `IncidentAuthorizationHandler : AuthorizationHandler<OperationAuthorizationRequirement, Incident>` (`IncidentAuthorization.cs:34`). Операції `IncidentOperations` (рядок 11): read = owner ∨ Analyst (49); update = owner ∧ статус ≠ Closed (51); delete = owner ∧ статус New (53); triage = Analyst (55). Реєстрація — `Program.cs:24` |
| Порядок рішення в endpoint | `AuthorizeAsync` (`IncidentEndpoints.cs:78`): спершу Read → інакше 404 (рядок 88); потім операція → інакше audit (94) + `Results.Forbid()` (95) |
| Query scoping колекцій | `IncidentQueries.Visible` (`IncidentQueries.cs:12`) — один WHERE `IsAnalyst ∨ OwnerUserId == userId`, у тому самому SQL-запиті: list (22), severity-summary до `GroupBy` (96), search до `OrderBy`/`Take(50)` (`Lab02Endpoints.cs:63`) |
| Internal-коментарі | у details-проєкції лише для Analyst (`IncidentQueries.cs:65`); child — `FindCommentWithParentAsync` (77), рішення щодо parent + `IsInternal` (`IncidentEndpoints.cs:255–270`) |
| 404-хелпер | `IncidentNotFound()` (`IncidentEndpoints.cs:74`) — однаковий для чужого і неіснуючого; колишній `detail` «Інцидент '{id}' не існує.» прибрано |
| DTO і server-managed поля | `UpdateIncidentRequest(Title, Description)` (`Contracts/IncidentRequests.cs:6`): severity, status, owner, id відсутні. `ChangeIncidentStatusRequest(Note)` (рядок 9): цільовий статус визначає сервер. Owner у create — з principal (ЛР 3). Owner у відповідь не повертається |
| Мутації | відстежувана сутність (без `AsNoTracking`) → рішення → зміна лише дозволених полів → `SaveChangesAsync` (update — рядок 180, triage — 239) |

## Вразливий стан і PoC

- **Vulnerable commit:** `b77f705`. Код дорівнює `v0.3.0`: details, list, search, summary анонімні; пошук за id без перевірки власника.
- **Сценарій:** лише локальний стенд, мінімальний PoC, лише читання.
- **Інструменти:** `resources/commands/login-and-read.py` і `tests/http/lab-04-access.http`. Пароль — зі змінної середовища; cookie у доказах не зберігається.

| Дія | Очікувано за матрицею | Фактично (b77f705) | Доказ |
|---|---|---|---|
| Alice → власний …0001 | 200 | login 204, read **200**, «Аліса Коваль» | `evidence/lr04/poc-before-login-and-read.txt` |
| Alice → …0002 Bob | 404 | read **200**, «Невідома спроба входу», «Боб Мельник» | те саме; `before-alice-details-bob.txt` |
| Аноним → …0002 Bob | 401 | **200** з повними даними | `before-anonymous-details-bob.txt` |
| Alice → список | лише власні | **5 записів**, включно з …0002, …0004 Bob | `before-alice-list.txt` |
| Alice → `search?q=O'Brien` | `[]` | **…0004 Bob** | `before-alice-search-obrien.txt` |
| Alice → severity-summary | Low 2, Medium 1 | **Low 3, Medium 1, High 1** (рахує й інциденти Bob) | `before-alice-severity-summary.txt` |
| Alice → `/api/incident-comments/{id}` | 404 | маршруту ще немає (SPA fallback 200 HTML) | `before-alice-comment-route.txt` |

## Виправлення та retest

Fixed commit `42ed672`, ті самі запити:

| Дія | Фактично після | Доказ |
|---|---|---|
| Alice → власний …0001 | 200 | `poc-after-login-and-read.txt`, `after-a02-alice-own-details.txt` |
| Alice → …0002 Bob | **404** «Інцидент не знайдено», даних Bob немає | `poc-after-login-and-read.txt`, `after-a03-alice-bob-details.txt` |
| Morgan → …0001 Alice | 200 з internal-коментарем | `after-a03r-morgan-alice-details.txt` |
| Аноним → …0002 | **401** problem+json, без redirect | `after-a01-anonymous-details.txt` |
| Alice → список | **3 записи** …0001/…0003/…0005 | `after-a05-alice-list.txt` |

**Мутації** — до/після дозволу і без змін після відмови:
- PUT/DELETE Bob від Alice → 404, стан Bob той самий (`after-bob-own-details-unchanged.txt`);
- Reporter triage → 403, статус New (`after-a06-*.txt`);
- Analyst triage → 200 Triaged, повтор → 409.

**Read.** DTO деталей не містить owner id (тест ЛР 1 `GetDetails_DoesNotExposeInternalOwnerFields` лишився зеленим).

**Узгодженість 404.** Однакова відповідь для чужого й неіснуючого — у details, update, delete, triage (чужий), child: тести A-03, A-04, A-06 (foreign), A-12. Окремий доказ — A-10.

**Чутливість тестів** (не комічено). Тимчасово в handler `"incident.read" => true`, тобто без перевірки власника. Падає 6 тестів: A-03, A-04, A-10, A-12, triage чужого, адміністратор. Після відкату — знову Passed (`sensitivity-read-always-true.txt`). Колекції (A-05, A-11) захищені окремо query scoping і від цієї зміни не залежать.

## Доказова таблиця

Тести: `tests/SecureLab.Api.Tests/Lab04AccessTests.cs` — 26 тестів у класах `Lab04ReadTests`, `Lab04MutationTests`, `Lab04TriageTests`, `Lab04AuditTests`. Кожен клас має власний test host.

| ID | Рівень | Сценарій | Передумови | Дія | Очікувано | Фактично | Доказ |
|---|---|---|---|---|---|---|---|
| A-01 | добрий | Анонімний доступ | без cookie | list, details, search, summary, comment, PUT, DELETE, triage | 401, не redirect | усі 8 → 401 `application/problem+json`, `Location` відсутній | тест `A01_Anonymous_GetsChallenge401_NotRedirect` (8 випадків); `after-a01-anonymous-details.txt` |
| A-02 | достатній | Власний ресурс | Alice, …0001; власний новий інцидент | details; PUT | 200; 204 і змінились лише title/description | details 200 з публічним коментарем; PUT 204, owner Alice, статус New незмінні | тести `A02_OwnerReadsOwnDetails_…`, `A02_OwnerUpdatesOwnContent_…` |
| A-03 | достатній | Чужий ресурс | Alice, …0002 Bob | details | 404 | 404, у тілі немає ні назви, ні власника, ні id Bob | тест `A03_ReporterReadsForeignDetails_…`; `after-a03-alice-bob-details.txt` |
| A-03R | достатній | Аналітичний read | Morgan, …0001 Alice | `GET /api/incidents/{id}` | 200; без права mutation | 200, «Аліса Коваль», є internal-коментар; PUT від Morgan → 403, стан незмінний | тести `A03R_…`, `AnalystUpdatesForeignIncident_Returns403_AndStateUnchanged`; `.http` |
| A-04 | добрий | Чужий ресурс, мутації | Alice, …0002 Bob | PUT і DELETE | deny, стан без змін | обидва 404; JSON деталей Bob до і після ідентичний | тест `A04_…_AndBobStateUnchanged`; `after-a04-*.txt` |
| A-05 | добрий | List | Alice | `GET /api/incidents` | лише власні | …0001, …0003, …0005; …0002 і …0004 відсутні | тест `A05_…`; `after-a05-alice-list.txt`; знімок `lr04-u02` |
| A-06 | добрий | Вертикальне підвищення | Reporter Alice: власний New; чужий New …0004 | `POST …/triage` | deny, статус без змін | власний → 403 + audit; чужий → 404; статус New в обох; Administrator на власному → 403 | тести `A06_ReporterTriagesOwnIncident_…`, `A06_ReporterTriagesForeignIncident_…`, `AdministratorTriagesOwnIncident_Returns403` |
| A-07 | добрий | Дозволена привілейована дія | Morgan (Analyst), інцидент у New | `POST …/triage` | allow | 200 `status: Triaged`; власник не змінився; рядок history з `ChangedByUserId` = Morgan; повтор → 409 | тест `A07_…_AndRecordsHistory`; `after-a07-*.txt` |
| A-08a | добрий (обрано) | Overposting у regular update | Alice, власний інцидент | PUT з `status: Closed`, `severity: Critical`, `ownerUserId` Bob, `id` | вміст змінюється, protected state — ні | 204; змінено лише description; owner, status, severity незмінні | тест `A08a_…`; `after-a08a-*.txt`, `after-a06-alice-own-details-after.txt` |
| A-08b | — | — | — | — | — | не застосовується: обрано A-08a | — |
| A-09 | добрий | Audit event | відмова triage для Reporter | знайти `authorization.denied` | безпечна подія; trace як у відповіді | подія з subject (id Alice), action `incident.triage`, resource, result `forbidden`, UTC-час, traceId = `traceId` тіла 403; пароля, cookie, тіла немає | тест `A09_…_WithResponseTraceId` (перехоплення журналу); `after-a09-audit-log.txt`; знімок `lr04-05` |
| A-10 | добрий | Нерозрізнюваність 404 | той самий клієнт Alice | чужий id і неіснуючий id | однакові status, Content-Type, тіло без `traceId` | ідентичні (`JsonNode.DeepEquals` після видалення `traceId`) | тест `A10_…`; `after-a03-*.txt`, `after-a10-*.txt`; знімок `lr04-02` |
| A-11 | відмінний | search і severity-summary | Alice | `search?q=O'Brien`, `severity-summary` | лише власні | search → `[]` (Bob — свій …0004); summary Low 2, Medium 1, High 0 | тест `A11_…`; `before-*`/`after-a11-*`; знімок `lr04-06` |
| A-12 | добрий | Child і internal comment | Alice; comment-2 Bob; comment-3 internal на інциденті Alice | `GET /api/incident-comments/{id}`; details Alice | deny; internal не у відповіді Reporter | comment-2 → 404; comment-3 → 404 для Alice, 200 для Morgan; власний публічний → 200; у details Alice internal відсутній | тест `A12_…`, `A02_OwnerReadsOwnDetails_…`; `after-a12-*.txt`; знімки `lr04-u03`, `lr04-u05` |

## Основний finding і залишковий ризик

**Finding 1 — горизонтальний IDOR/BOLA у деталях інциденту.**

- **Контекст:** Reporter-и подають інциденти; деталі містять опис, власника й коментарі.
- **Гіпотеза:** сервер видає інцидент за id без перевірки, хто питає.
- **Стан до (`b77f705`):** Alice з власною cookie (і навіть анонім) отримує 200 з повними даними інциденту Bob.
- **Першопричина:** `IncidentQueries.GetDetailsAsync` шукав інцидент **лише за id** (`Where(incident => incident.Id == id)`), а маршрут був без `RequireAuthorization`. Ні query scoping, ні policy-рішення щодо пари «суб'єкт — ресурс» не існувало.
- **Виправлення:**
  - група маршрутів вимагає автентифікації;
  - details завантажує сутність, `IAuthorizationService` з `IncidentAuthorizationHandler` вирішує Read (owner ∨ Analyst), відмова → `IncidentNotFound()`;
  - DTO-проєкція виконується лише після дозволу;
  - мутаційні DTO не містять owner/status.
- **Retest:** Alice → Bob = 404, однаковий з неіснуючим id.
- **Позитивна регресія:** Alice → власний 200; Morgan → Alice 200; тести ЛР 1–3 зелені.

**Finding 2 (відмінний) — витік чужих даних через колекційні endpoint-и ЛР 1–2.**

- **Стан до:**
  - `search?q=O'Brien` від Alice повертав …0004 Bob;
  - `severity-summary` рахував усі 5 інцидентів (Low 3, High 1);
  - список показував 5 записів.
- **Першопричина:** колекційні запити (`GetListAsync`, `SearchAsync`, `GetSeveritySummaryAsync`) не мали фільтра власника, і handler одного ресурсу їх не охоплює.
- **Виправлення:** спільний `IncidentQueries.Visible` у тому самому SQL — до `OrderBy`/`Take(50)` і до `GroupBy` (не фільтр у пам'яті).
- **Після:** search → `[]`; summary Low 2, Medium 1, High 0; список — 3 власні.

**Залишковий ризик:**
- **CSRF** для cookie-мутацій (PUT/DELETE/triage) захищено лише `SameSite=Lax` — задокументований навчальний борг до ЛР 6.
- **Скорочення переліку id** не захищено: UUID не є захистом, і rate limit на читання відсутній.
- **Перевірка ролі** покладається на claims у cookie; після зміни ролі старий сеанс зберігає стару роль до повторного входу або оновлення security stamp.
- **Гонки:** паралельні triage/update не захищені optimistic concurrency.

**Схема:** Запит Alice з id → cookie формує verified principal (claim id, роль) → endpoint завантажує інцидент → handler: Read? (ні → 404) → операція? (ні → audit + 403) → лише після дозволу мутація/проєкція → відповідь.

## Browser flow

1. Вхід на `/auth-lab.html` як alice: профіль Reporter (`lr04-u01`).
2. `/`: у списку лише 3 власні інциденти (`lr04-u02`).
3. Власні деталі: публічний коментар без internal-примітки (`lr04-u03`).
4. Bob probe у Console `loadIncidentDetails("…0002")`: `GET …/0002 404 (Not Found)`; UI показує лише рішення сервера (`lr04-u04`).
5. Вхід як morgan: 5 інцидентів, у деталях Alice є internal-примітка (`lr04-u05`).

Значень пароля чи cookie на знімках немає; вкладки Application/Network не використовувались.

## Добрий рівень: роль, transition, child, audit

- **Transition.** Дозволений лише New → Triaged, лише для Analyst. Наступний статус задає сервер (`IncidentEndpoints.cs:239`), клієнт передає тільки пояснення. Інший поточний статус → 409. Кожен успішний перехід пишеться в `incident_status_history` з автором із principal.
- **Заборонений transition:** Reporter чи Administrator на видимому інциденті → 403; на невидимому → 404.
- **Child.** Morgan до comment-2 Bob → 200, бо Analyst читає parent. Internal comment-3 до інциденту Alice: Reporter → 404 (і в деталях його немає), Analyst → 200 після авторизації parent.
- **Audit.** `authorization.denied subject=… action=… resource=… result=forbidden occurredAtUtc=… traceId=…`:
  - subject — лише з principal;
  - час — UTC;
  - trace id збігається з `traceId` у тілі 403;
  - без пароля, cookie, токена, тіла запиту.

  Те саме для відмовленого update/delete видимого ресурсу.

## Відмінний рівень

- **Resource-based handler** відокремлено від endpoint-ів (`IncidentAuthorization.cs`). Ним приймаються рішення для details, update, delete, triage і child — в одному місці, з окремими операціями.
- **A-11** реалізовано для search і severity-summary, окремий finding 2 з доказами до/після.
- **Overposting і вертикальна регресія** — A-08a і A-06 (тести вище).
- **Видимість (404 vs 403).** Для трекера інцидентів існування чужого інциденту вже є інформацією, тому невидимий ресурс = неіснуючий. 403 — лише коли суб'єкт і так бачить ресурс.
- **Least privilege:**
  - Reporter — CRUD лише свого: delete лише New, update не Closed;
  - Analyst — читання всього + один перехід, без update/delete;
  - Administrator — без неопублікованих прав (тест `Administrator_HasNoUnpublishedRights_…`).
- **Охоплення:** усі маршрути `/api/incidents*` і `/api/incident-comments/*`. Анонімні лише `/health`, статичні файли й auth-маршрути ЛР 3.
- Batch/export — не застосовується (flow немає). Concurrent transitions — не застосовується (викладач не надав сценарію).

## Перевірки, відтворення і подання

- **Середовище:** Windows 10, .NET SDK 10.0.404, PostgreSQL 18.4 (Docker Compose).
- **Команди:** `docker compose --env-file infra/.env.example -f infra/compose.yaml up -d --wait`; `dotnet run --project src/SecureLab.Api -- --reset-database`; `dotnet build SecureLab.sln -c Release` → 0 Warning(s), 0 Error(s); `dotnet test tests/SecureLab.Api.Tests -c Release` → **Passed 96, Failed 0** (70 тестів ЛР 1–3 + 26 тестів ЛР 4).
- **Змінені тести попередніх ЛР** (передбачено методичкою). Анонімні запити до list/details/summary/search тепер 401, тому:
  - тести списку й зведення ЛР 1 і пошуку ЛР 2 виконуються від Morgan (Analyst бачить усі, очікувані числа незмінні);
  - тести деталей — від Alice щодо власного інциденту;
  - `SearchMechanicsTests` — з входом.
- **Тег:** `v0.4.0` → `42ed6724b06969f14586db4888aa603ef166a978`.
- **Не виконувалось:** A-08b (обрано A-08a); concurrency і export — не застосовується.

## Використання ШІ

ШІ використано дозволеним способом.

| Дата/інструмент | Для чого | Що використано | Що перевірено самостійно |
|---|---|---|---|
| 2026-11-28, Claude (Anthropic), Claude Code | Стислий виклад методички, підказки щодо коду (handler, query scoping, triage), допомога з помилками, автоматизація команд, написання .md | Структура handler/операцій, шаблони тестів, чернетка звіту | Обрав політику 404 і права Administrator; визначив умови update/delete; виконав браузерний потік і знімки; звірив кожне «Фактично» з відповідями й тестами (96/96, чутливість 6 падінь) |
