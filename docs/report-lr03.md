# Звіт WEB ЛР03

Звіт не містить пароля, значення cookie, хешу, security stamp, токена, connection string чи повних журналів. Локальний `SeedUsers__Password` задавався лише змінною середовища поточного терміналу й не потрапляв у Git, звіт чи докази. Значення cookie в усіх доказах приховано.

## Відтворення (усі рівні)

- **Обраний рівень:** відмінний («Відмінно»).
- **Автор/група:** ____________________ (заповнити).
- **Baseline:** 2-A «Трекер інцидентів», профіль A — «Сервер призначає власника інциденту з principal».
- **Base tag:** `v0.2.0` = `b486dc1b9cc86bd3018c0f642f447cb5d4c23390`.
- **Scaffold** (`.scaffolds/lab-03.json`):
  - release `lab-03-start-v1`;
  - inherits `v0.2.0`;
  - base_commit `b486dc1b9cc86bd3018c0f642f447cb5d4c23390`;
  - entry_parent — той самий.
- **Гілка:** `lab/3-authentication` (від `v0.2.0`).

**Коміти:**
- `4f88e96` Install lab-03 scaffold (lab-03-start-v1) — встановлений scaffold окремо від власних змін;
- `c80c25a` Implement cookie authentication and protected incident creation — власна реалізація й тести;
- `3cbbb6e` Give auth-lab page its own single-column layout — лише розмітка/CSS сторінки;
- тег `v0.3.0` — на коміті з цим звітом; `git diff 3cbbb6e v0.3.0 -- src tests` порожній.

**Встановлення scaffold:**
- `global.json` уже відповідав політиці (`git diff v0.1.0 -- global.json` порожній), окремого SDK-коміту немає.
- `py -3 install.py 03 …`: dry run, потім `--write` → «Scaffold installed…».
- `git status`: 11 `M` + 9 `??`, як в описі методички.
- Файли, які інсталятор замінює, попередньо перевірено на збіг із baseline-хешами маніфесту: 6/6 OK.
- `SHA256SUMS` архіву: 0 розбіжностей.

**Середовище:** Windows 10, .NET SDK 10.0.404, PostgreSQL 18.4 у Docker Compose.

**Команди й результат:**
- `dotnet build SecureLab.sln -c Release` → 0 Warning(s), 0 Error(s).
- `dotnet run --project src/SecureLab.Api -- --reset-database` → «Відновлення початкових локальних навчальних даних…» / «Локальні навчальні дані очищено…». Застосовано migration `Lab03Identity`, створено 4 seed-акаунти.
- `dotnet test tests/SecureLab.Api.Tests -c Release` → **Passed 70, Failed 0**.
- `resources/commands/Reset-Twice.ps1` → два раунди «reset → tests», кожен **Passed 70, Failed 0**, `$LASTEXITCODE` = 0. Докази: `evidence/lr03/reset-twice.txt`, знімок `lr03-06`.

**Що зламалося після встановлення:** тести POST з ЛР 2 після захисту створення стали б 401. Їхню передумову перенесено на справжній login Alice (`factory.SessionAsync("alice")`); усі очікування контракту ЛР 2 (201/400/409, межі, A-02 overposting) лишилися незмінними. Окремий анонімний тест очікує 401 (A-01).

## Власна реалізація і межі (усі рівні та позначені доповнення)

### Маршрут довіри

Запит входу (`POST /api/auth/login`) → стандартна перевірка пароля Identity → захищена cookie → браузер автоматично надсилає cookie → authentication handler її перевіряє → claims у `HttpContext.User` → власник ресурсу з principal.

1. **Запит входу.** `LoginAsync` (`Scaffolding/Lab03Identity.cs:198`) викликає `SignInManager.PasswordSignInAsync` (рядок 207).
2. **Перевірка пароля.** Пароль перевіряє стандартний `PasswordHasher` Identity: PBKDF2 із сіллю та кількістю ітерацій. Плейн-тексту пароля сервер ніде не зберігає. API не повертає хеш, бо хеш — це засіб перевірки, а не дані для клієнта: його витік дає офлайн-перебір.
3. **Захищена cookie.** `.AspNetCore.Identity.Application` містить зашифрований Data Protection ticket з claims (NameIdentifier, Name, Role, SecurityStamp).
4. **Надсилання cookie.** Браузер додає cookie сам (`credentials: "same-origin"` у `Client/api-fetch.js`).
5. **Перевірка cookie.** Cookie-handler розшифровує ticket і звіряє security stamp з БД. Через `ValidationInterval = TimeSpan.Zero` (рядок 52) це відбувається на кожному запиті.
6. **Claims → власник.** `HttpContext.User` → `TryGetUserId` (рядок 113, claim `NameIdentifier`) → `CreateIncidentAsync` (`Lab02Endpoints.cs:112`) записує `OwnerUserId = ownerUserId` (рядок 190).

### DTO boundary

**Вхідні DTO:**
- `RegistrationInput(UserName, Email, DisplayName, Password)` (рядок 281) і `LoginInput(UserName, Password)`.
- Зайві `id`/`role` у тілі ігноруються: тест `T01_ExtraRoleOrIdInBody_AreIgnored` перевіряє новий id і роль лише Reporter.
- `CreateIncidentRequest` (`Lab02Endpoints.cs:217`) і далі не має `OwnerUserId`, `Status`, `Id`, `Role`. Зайвий `ownerUserId` у JSON **ігнорується**, а не відхиляється (A-05).

**Відповіді:**
- `RegisteredUserResponse(Id, UserName, DisplayName)` замінює анонімний об'єкт scaffold.
- `CurrentUserResponse(Id, UserName, DisplayName, Roles)`.
- Email, хеш, stamp, cookie чи токени не повертаються ніколи.

**Валідація реєстрації** (`RegisterAsync`, рядок 116), усі помилки разом:
- нормалізація `Trim()` для userName, email, displayName; **пароль не нормалізується**;
- userName ≤ 64, email ≤ 256, displayName ≤ 120;
- пароль обов'язковий і ≤ 128 — обмеження від надто дорогого хешування довгого рядка;
- 121 символ у displayName → 400 з ключем `displayName`, а не 500 від БД.

### Звідки `/api/me` і create беруть id

**Дефект стартового коду:**
- `/api/me` брав id із заголовка `X-Demo-UserId` без cookie;
- без заголовка повертав 501, а з підробленим заголовком Bob — **200 з профілем Bob без жодної автентифікації**;
- анонімний `POST /api/incidents` створював запис із власником-константою `DbSeeder.AliceId`.

Докази: `evidence/lr03/before-*.txt`, знімок `lr03-02`.

**Тепер:**
- `/api/me` — `GetCurrentUserAsync` (рядок 250) + `.RequireAuthorization()` (рядок 104); id лише з claim `NameIdentifier`.
- Якщо claim некоректний — 500 без fallback на будь-яке значення від клієнта.
- `POST /api/incidents` захищено `.RequireAuthorization()` (`Lab02Endpoints.cs:26`) — механізмом фреймворку, а не `if` на даних запиту.
- **Чому client UserId — не доказ особи:** id у тілі чи заголовку — це заява клієнта, яку будь-хто може написати curl-ом. Доказом є лише ticket у cookie, який сервер сам видав після перевірки пароля і який клієнт не може підробити без ключів Data Protection.

### Cookie options і межа HTTP

Профіль задано в `AddLab03Identity` (не змінювався):
- `HttpOnly = true` — JavaScript не читає cookie: `document.cookie` → `''`, знімок `lr03-u04`;
- `SameSite = Lax` — cookie не надсилається з крос-сайтових POST/fetch, лише з навігації верхнього рівня GET;
- `SecurePolicy = SameAsRequest` у Development, `Always` поза ним;
- `OnRedirectToLogin` / `OnRedirectToAccessDenied` → 401/403 без 302.

**Межа HTTP.** Локально по HTTP `Set-Cookie` не має `secure` (`evidence/lr03/a02-login-alice.txt`; DevTools: Secure порожній, знімок `lr03-u03`). Тому локальний HTTP-трейс **не доводить** Secure. Фактичний `secure` перевірено автотестом через HTTPS (`CookieFlags_OverHttps_…`, `Lab03AuthTests.cs:318`): `httponly`, `secure`, `samesite=lax`, без `expires`.

**Строк дії — стандартний Identity:**
- 14 днів зі ковзним продовженням;
- cookie сеансова: Expires «Session», без `expires`;
- змінено лише інтервал перевірки security stamp (поглиблення 1).

### Однакові відмови login (A-07)

Невідомий користувач і хибний пароль дають однаковий `401 application/problem+json`: однакові `type`, `title`, `status`, `detail`, без `Set-Cookie` (`evidence/lr03/a07-*.txt`; тест `A07_…`, рядок 293). Причину відмови Identity клієнт не отримує.

### Duplicate-контракт

- Дублікат userName (з урахуванням нормалізації регістру) **або** email → **409** з однаковим тілом: «Обліковий запис не створено» / «Ім'я користувача або email уже використовується.».
- Відповідь не уточнює, що саме зайняте.
- Слабкий пароль, некоректне ім'я чи email → 400 з ключем поля.
- Регресійний тест `T02_DuplicateUserNameOrEmail_Returns409WithIdenticalSafeBody` (рядок 196) порівнює `type/title/status/detail` для обох випадків.

### Rate limit і події

**Rate limit:**
- `AddRateLimiter` (рядок 56) + `.RequireRateLimiting("login")` (рядок 93), fixed window;
- **ключ — IP-адреса з'єднання**;
- типово **5 спроб / 60 с**, межі з конфігурації `Auth:LoginRateLimit:*` (рядки 71–72);
- відмова — **429** `application/problem+json`, однакова для існуючого й неіснуючого акаунта;
- відновлення — після вікна.

**Події:** логер `SecureLab.Auth`, структуровані placeholders. Поля події:
- тип (`Register`/`Login`/`Logout`/`LoginRateLimited`);
- результат;
- id користувача (лише після успіху);
- для невдалого входу — лише 8-символьний відбиток нормалізованого імені;
- remote IP;
- trace id.

### CSRF — навчальний борг до ЛР 6

Захист зараз тримається лише на `SameSite=Lax`: браузер не додає cookie до крос-сайтових POST.

Межі SameSite:
- не захищає від атак з того самого сайту (same-site піддомени, XSS на нашому origin);
- не захищає від станозмінних GET;
- залежить від браузера.

CORS — не захист від CSRF: він обмежує читання відповіді, а не надсилання запиту. Антифорджері-токени не впроваджено (поза обсягом ЛР 3).

### Перебір акаунтів за endpoint-ами

| Endpoint | Канал | Рішення і компроміс |
|---|---|---|
| `POST /api/auth/login` | різні відповіді для «немає користувача» / «хибний пароль» | Усунено: однаковий 401 (A-07), плюс rate limit 5/60 с на IP |
| `POST /api/auth/register` | 409 на зайняте ім'я/email | **Свідомий компроміс:** без повідомлення користувач не зрозуміє, чому реєстрація не вдалася. Пом'якшено: одне спільне повідомлення без уточнення поля. Rate limit на register не додано — залишковий ризик |
| `GET /api/me` | — | Лише для автентифікованого; повертає тільки власний профіль |

### Політика паролів

Стандарт Identity + `RequiredLength = 10`:
- велика й мала латинські літери;
- цифра;
- неалфанумеричний символ.

Перевіряється до збереження: 5 варіантів слабкого пароля → 400 з ключем `password`, тест рядок 152. Пароль seed-акаунтів — лише у змінній середовища `SeedUsers__Password`.

### Обрані поглиблення (відмінний)

1. **Інвалідація старого сеансу після події на сервері (logout).**
   - Без змін копія cookie, зроблена до logout, працювала б до 30 хв, бо `SignOutAsync` лише просить браузер видалити cookie.
   - `LogoutAsync` (рядок 227) викликає `UpdateSecurityStampAsync` (рядок 239) перед `SignOutAsync`, а `ValidationInterval = TimeSpan.Zero` (рядок 52) звіряє stamp на кожному запиті.
   - Тест `StolenCookieCopiedBeforeLogout_IsRejectedAfterLogout` (рядок 434): до logout скопійована cookie дає 200, після logout та сама cookie дає 401.
   - Ціна: один запит до БД на кожен автентифікований запит. Для навчального API з невеликою кількістю запитів це прийнятно; у продукті варто взяти короткий інтервал, наприклад 1 хв.
2. **Threat analysis потоку входу** — нижче.

## Докази

Текстові докази — `docs/evidence/lr03/`. Знімки екрана — у копії звіту для Moodle (поза Git).

**Перевірки на етапах (checkpoints):**
- **CP-01.** Шлях реєстрації: register → `RegistrationInput` → валідація → `UserManager.CreateAsync` → Identity store (таблиця `identity_users`) → `RegisteredUserResponse`.
- **CP-02.** `/api/me`: 401 до входу, 200 після. Login-відмови однакові. Cookie options пояснено вище.
- **CP-03.** Анонімний POST → 401. POST від Bob із підробленим `ownerUserId` Alice → власник Bob.

| ID | Рівень | Передумова/дія | Очікувано | Фактично | Безпечний доказ |
|---|---|---|---|---|---|
| T-01 | достатній | register нового користувача | safe 201 | 201, `Location: /api/me`, тіло рівно `id,userName,displayName`; `Set-Cookie` немає (реєстрація не входить); подальший `/api/me` → 401 | `evidence/lr03/t01-register.txt`; знімок `lr03-u01`; тести `T01_ValidRegistration_…`, `T01_ExtraRoleOrIdInBody_…` |
| T-02 | достатній | порожні поля / слабкий пароль / дубль | safe rejection | порожні → 400 з 4 ключами; слабкий → 400 `password`; displayName 121 → 400, 120 → 201; дубль → 409 без `errors`; пароль у тілі відповіді не повертається | `evidence/lr03/t02-*.txt`; тести `T02_*` |
| T-03 | достатній | `\d identity_users` (Schema.ps1) | password не відкрито | `PasswordHash text`; стовпця з паролем у відкритому вигляді немає; `SELECT *` не виконувався | `evidence/lr03/t03-schema-identity-users.txt`; знімок `lr03-04` |
| A-01 | достатній | анонімно: `POST /api/incidents`, `GET /api/me`, `POST /api/auth/logout` | 401, без redirect | 401, `Location` відсутній, `WWW-Authenticate` порожній, `application/problem+json` | тест `A01_…` (3 випадки); `evidence/lr03/a01-*.txt`; знімок `lr03-03` |
| A-02 | достатній | login alice → `/api/me` | principal user | 200 `{id …0001, alice, Аліса Коваль, roles [Reporter]}`, без чутливих полів | тест `A02_…`; `evidence/lr03/a02-*.txt` |
| A-05 | достатній | Bob створює запис із `ownerUserId` Alice | owner = Bob, поле ігнорується | 201; у БД `OwnerUserId` = BobId; `ownerDisplayName` «Боб Мельник». **Контроль:** з одним лише `.RequireAuthorization()` тест падав (Actual …0001) | тест `A05_…`; `evidence/lr03/a05-*.txt`, `a05-before-owner-fix.txt`; знімок `lr03-07` |
| S-01 | достатній | пошук пароля, значень cookie й хешу у відповідях, журналі API та `git diff v0.2.0 HEAD` | без витоків | пароль: не знайдено ні в журналі, ні в diff; значення cookie в журналі: 0; префікс хешу: 0; у доказах значення cookie приховано | `evidence/lr03/s01-auth-events-log.txt`; знімок `lr03-09` |
| A-03 | добрий | cookie Alice + `X-Demo-UserId` Bob; окремо — лише заголовок | principal незмінний | з cookie → Alice; без cookie → 401 | тест `A03_…`; `evidence/lr03/a03-*.txt`; знімок `lr03-03` |
| A-04 | добрий | Bob створює запис без owner | owner = Bob | `OwnerUserId` у БД = `…0002` | тест `A04_…` |
| A-06 | добрий | login → logout → `/api/me` тим самим клієнтом | 401 | logout 204, головна cookie очищена (`expires=Thu, 01 Jan 1970`); далі `/api/me` → 401 | тест `A06_…`; `evidence/lr03/a06-*.txt`; знімок `lr03-u07` |
| A-07 | добрий | невідомий користувач vs хибний пароль | однакова відмова | обидва 401, однакові Content-Type і `type/title/status/detail`, без `Set-Cookie` | тест `A07_…`; `evidence/lr03/a07-*.txt` |
| Browser flow | добрий | `auth-lab.html`: реєстрація, вхід, профіль, створення, вихід | state/profile/create/logout | 201 без входу, пароль очищено; login 204 → профіль через `textContent`; payload лише title/description/severity/occurredAtUtc; logout 204 → «Не ввійшли», `me` 401; `document.cookie` → `''`; у коді немає innerHTML і веб-сховищ (тест `AuthLabScript_…`) | знімки `lr03-u01…u07` |
| Duplicate | добрий | дубль userName (інший регістр) і дубль email | послідовний 409 | обидва 409 з однаковим `type/title/status/detail`, без `errors` | тест `T02_DuplicateUserNameOrEmail_…`; `evidence/lr03/t02-register-duplicate.txt` |
| Cookie flags | добрий | login через `https://localhost` у тестовому host | HttpOnly, Secure, SameSite=Lax | рівно одна auth-cookie; атрибути `httponly`, `secure`, `samesite=lax`; без `expires` | тест `CookieFlags_OverHttps_…`; знімок `lr03-u03` |
| Rate limit і події | добрий | 6 спроб поспіль; ізольований тест із межею 3/2 с | 429, відновлення, без credentials | реальний API: 5×401, 6-та → 429 problem+json. Тест: 3×401, далі 429 і для правильного пароля, і для неіснуючого імені (однаково, без cookie); після 2,7 с правильний вхід → 204. Події не містять пароля, cookie, хешу чи тіла запиту | `evidence/lr03/ratelimit-login.txt`; тест `Login_IsRateLimitedWith429_…`; знімки `lr03-08`, `lr03-09` |
| Поглиблення 1 | відмінний | копія cookie до logout, використана після | старий сеанс недійсний | до logout 200, після — 401 | тест `StolenCookieCopiedBeforeLogout_IsRejectedAfterLogout` |
| Поглиблення 2 | відмінний | threat analysis входу | структурований аналіз | див. нижче | цей розділ |

### Обґрунтування partition key і виключених полів події

**Ключ — IP-адреса з'єднання** (`Connection.RemoteIpAddress`). Розглянуті альтернативи:
- **ключ за іменем користувача** дозволив би зловмиснику з будь-якої адреси заблокувати вхід конкретній жертві;
- **ключ за паролем чи `email:password`** заборонений: він тримає секрет у пам'яті лімітера.

Відомий недолік IP-ключа: користувачі за одним NAT ділять ліміт. Тому межа помірна (5/60 с), а не жорстка.

`X-Forwarded-For` навмисно не довіряємо: заголовок може підробити будь-хто. За reverse proxy потрібен налаштований `ForwardedHeaders` з переліком довірених проксі.

**Виключено з подій:**
- пароль;
- cookie та `Authorization`;
- хеш і security stamp;
- тіло запиту;
- введене ім'я при невдачі — лише 8-символьний SHA-256-відбиток, бо користувачі інколи вводять пароль у поле імені.

### Threat analysis потоку входу (поглиблення 2)

- **Активи:** паролі користувачів (а отже й хеші в `identity_users`); автентифікаційна cookie (= сеанс); право створювати інциденти від свого імені.
- **Точки входу:** `POST /api/auth/login`, `POST /api/auth/register`, `POST /api/auth/logout`, будь-який запит із cookie.
- **Межі довіри:**
  1. браузер ↔ API: усе з тіла й заголовків — недовірене;
  2. API ↔ PostgreSQL;
  3. ключі Data Protection: хто їх має, той може видати cookie.
- **Реалістична загроза:** онлайн-перебір пароля (credential stuffing) через `/api/auth/login`. Додатково: викрадена cookie, наприклад з чужого комп'ютера, яка «переживає» logout.
- **Контрзаходи:**
  - політика паролів (≥ 10 символів, різні класи);
  - стандартний повільний хеш Identity;
  - rate limit 5/60 с на IP з однаковою 429;
  - однакові 401, без enumeration на login;
  - журнал подій із відбитком акаунта для виявлення атак;
  - HttpOnly + SameSite=Lax;
  - logout оновлює security stamp із миттєвою перевіркою (поглиблення 1).
- **Залишковий ризик:**
  - розподілений перебір з багатьох IP (немає lockout за акаунтом — свідомо, щоб не давати DoS-блокування чужих акаунтів);
  - enumeration через 409 на register (немає rate limit на register);
  - CSRF лише на SameSite до ЛР 6;
  - локально немає HTTPS, тож cookie йде відкритим каналом (у продукті — `SecurePolicy.Always` + HSTS).

## Обмеження і висновок

**Обмеження:**
- `AnyAsync`-перевірка дубля інциденту (з ЛР 2) так само не захищена від гонки.
- 429 не містить `Retry-After`.
- `ValidationInterval = 0` додає запит до БД на кожен автентифікований запит.
- Ролі зараз лише видаються (Reporter за замовчуванням), авторизація за ролями — тема ЛР 4.
- 403 не демонструється на продуктивних маршрутах.

**Висновок.** Ідентичність тепер установлює лише сервер: пароль перевіряє стандартний Identity, сеанс — захищена HttpOnly cookie, власник інциденту береться з verified principal. Тести підтвердили, що підроблений `X-Demo-UserId` чи `ownerUserId` нічого не змінюють, анонімні запити отримують 401 без redirect, а logout справді завершує сеанс і на сервері.

## Декларація використання ШІ (усі рівні)

ШІ використано. Сервіс: Claude (Anthropic), Claude Code.

| Дата | Сервіс/модель | Завдання (без секретів) | Використана частина відповіді | Авторська адаптація | Перевірка і фактичний результат |
|---|---|---|---|---|---|
| 2026-11-28 | Claude (Anthropic), Claude Code | Стислий виклад методички ЛР 3 | Структура вимог за рівнями, перелік ID | Обрав рівень і два поглиблення; звірив вимоги з текстом методички | Таблиця доказів відповідає переліку ID методички |
| 2026-11-28 | те саме | Підказки щодо коду: валідація реєстрації, `/api/me`, owner з principal, rate limit, logout з `UpdateSecurityStampAsync` | Фрагменти коду | Обрав ключ rate limit (IP) і межі, duplicate-контракт 409 без уточнення поля, відбиток імені в журналі замість введеного рядка; рішення щодо displayName 121 | 70/70 тестів; контроль A-04/A-05 до виправлення власника падав (…0001) |
| 2026-11-28 | те саме | Допомога з вирішенням помилок, автоматизація стенду, виконання команд у терміналі | Команди reset/test/curl, перевірки на витоки | Сам виконав браузерний потік і знімки DevTools; перевірив, що значення cookie не потрапляють у докази | Reset-Twice exit 0; S-01: пароль/cookie/хеш не знайдено |
| 2026-11-28 | те саме | Написання .md файлів | Чернетка звіту | Перевірив кожен рядок «Фактично» за фактичними відповідями й виводом тестів | Посилання на докази відкриваються |
