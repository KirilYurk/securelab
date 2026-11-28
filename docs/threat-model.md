# Модель загроз SecureLab, ЛР 6

| Елемент | Що зафіксувати | Ваш запис |
|---|---|---|
| Версія та середовище | commit початку огляду (review-start), профіль запуску, seed/reset, версія SDK | **review-start:** `cdee77a4764cb6fa7e73ea650abf7560efed47af` (= `v0.5.0`). **Профілі:** Development (`dotnet run`, `localhost:5080`) і Production-like (`lr06-resources/commands/Production.ps1`). **Seed:** `--reset-database`, пароль seed — змінна середовища `SeedUsers__Password` поза Git. **SDK:** .NET 10.0.404, PostgreSQL 18.4 у Docker Compose (`127.0.0.1:54329`) |
| Компоненти в межах огляду | браузерний клієнт, API, PostgreSQL у Docker Compose, конфігурація, журнали; Redis — лише якщо увімкнений | Vanilla JS клієнт (`Client/*.html|js`: `index`, `auth-lab`, `browser-lab`, `csrf.js`); ASP.NET Core minimal API (`src/SecureLab.Api`); PostgreSQL (EF Core + Npgsql); конфігурація (`appsettings*.json`, змінні середовища); console-журнали. Redis **не використовується** — спільний стан rate limit зберігається в тому самому PostgreSQL (`rate_limit_counters`) |
| Активи | облікові дані, власні записи, привілейовані переходи, дані аудиту, секрети конфігурації | **A1** облікові дані й сеанс (хеші паролів `identity_users`, cookie `.AspNetCore.Identity.Application`); **A2** інциденти й коментарі (власні записи Reporter, internal-коментарі); **A3** привілейований перехід `Incident.Status` New → Triaged (лише Analyst) та історія `incident_status_history`; **A4** журнали й audit-події (`SecureLab.Auth`, `SecureLab.Authorization`); **A5** секрети конфігурації (connection string, `SeedUsers__Password`, ключі Data Protection); **A6** доступність API (пошук, вхід) |
| Суб’єкти | анонімний відвідувач, автентифікований користувач, moderator/admin, локальний розробник | анонімний відвідувач; Reporter (alice, bob, зареєстровані); Analyst (morgan); Administrator (admin — без додаткових прав, ЛР 4); сторонній сайт у браузері жертви (CSRF/XSS-контекст, напр. `localhost:4174`); локальний розробник (repo, build, env) |
| Entry points | HTTP-маршрути, login, форми браузера, завантаження конфігурації, restore пакетів, журнали | `POST /api/auth/register|login|logout`, `GET /api/me`, `GET /api/auth/csrf-token`; `GET/PUT/DELETE /api/incidents/{id}`, `POST /api/incidents`, `POST /api/incidents/{id}/triage`, `GET /api/incidents`, `/search`, `/severity-summary`, `GET /api/incident-comments/{id}`; форми `auth-lab.html`, `browser-lab.html`; `appsettings*.json` + env; `dotnet restore --locked-mode`; console-журнали |
| Межі довіри | browser→API, API→PostgreSQL, repository→build, environment→configuration | **browser→API:** усе з браузера недовірене, включно з Origin/headers. **API→PostgreSQL:** дані з БД недовірені для DOM. **repository→build:** пакети NuGet і lock-файли. **environment→configuration:** connection string і секрети лише з env/user-рівня |
| Наявні controls | validation, authentication, authorization, безпечна робота з DOM, CORS, CSP, antiforgery тощо — з посиланням на код, тест або конфігурацію | validation (`Lab02Endpoints.CreateIncidentAsync`, T-02); параметризований пошук + allowlist `sortBy` (ЛР 2, S-02/T-05); Identity cookie HttpOnly/SameSite=Lax/Secure у Production (`Lab03Identity`, A-01…A-07); resource authorization + query scoping (`IncidentAuthorizationHandler`, ЛР 4, A-01…A-12); безпечний DOM `renderText` (ЛР 5, REG-XSS-01); CORS лише Development (ЛР 5, REG-CORS-01); CSP + nosniff + no-referrer (`Program.cs`); **ЛР 6:** antiforgery (`Security/AntiforgeryFilter`, `csrf.js`, REG-CSRF-01), rate limit login + search зі спільним сховищем (`Security/Lab06Hardening`, `SharedFixedWindowRateLimiter`), 404 для невідомих `/api`, заголовки на 500, мінімізація SQL-журналу |
| Виключення | що не перевірялося й чому | HTTPS/HSTS реального розгортання (локально лише HTTP, див. security-review §8); історія Git — лише пошук фактичного seed-пароля; інші клони, stash, CI — не перевірено; продуктивне розгортання за reverse proxy (`ForwardedHeaders`, `AllowedHosts`) — поза стендом |

## Схема меж довіри

```text
[Браузер користувача] ──(1) HTTP + cookie сеансу + X-CSRF-TOKEN──▶ [SecureLab API :5080]
   ▲   сторонній сайт (напр. :4174) може змусити браузер надіслати запит,          │
   │   але не має request token і не читає відповіді (CORS)                         │(2) Npgsql
   └──── JSON/HTML/JS (CSP, nosniff, no-referrer) ◀──────────────────────────────── ▼
                                                                    [PostgreSQL :54329 (Docker)]
[Репозиторій + NuGet (lock-файли)] ──(3) build──▶ API      [env / appsettings] ──(4) config──▶ API
```

## Очікувані властивості на межах

| Межа | Очікувана властивість (усі рівні) | Конкретний test або перевірка (добрий і відмінний) |
|---|---|---|
| browser→API | Стан змінюється лише автентифікованим користувачем, з доказом наміру (antiforgery), у межах прав (authorization), з обмеженням частоти; відповіді не розкривають внутрішніх деталей | `Lab06CsrfTests.RegCsrf01_…` і `EveryCookieMutation_WithoutToken_…` (REG-CSRF-01); `Lab04*` A-01…A-12; `Lab06SearchRateLimitTests`, `Lab03RateLimitTests`; `Lab06ProfileTests.UnexpectedError_InProduction_…` |
| API→PostgreSQL | Значення передаються параметрами; збережені дані не довіряються в DOM; БД-помилки не виходять назовні | `Lab02SearchTests` (S-02, T-04); `Lab05BrowserSecurityTests.MarkerDescription_IsStoredAndReturnedUnchanged` + DOM-тест; контрольована 500 без `Npgsql`/рядка підключення |
| repository→build | Лише відомі версії пакетів (lock-файли, `--locked-mode`); немає відомих вразливих пакетів; немає секретів у tracked files | `dotnet restore --locked-mode`; `dotnet list SecureLab.sln package --vulnerable --include-transitive` (`evidence/lr06/dependency-audit.txt`); `git grep` (`evidence/lr06/secret-search.txt`) |
| environment→configuration | Production не вмикає dev-поверхні (OpenAPI, Scalar, CORS-probe, reset), cookie лише Secure, SQL не журналюється, рядок підключення лише з env | `Lab06ProfileTests.Production_HidesDevSurfaces_…`; `Production.ps1` (`evidence/lr06/prod-normal-after.txt`); reset у Production → виняток |

Зв’язок «актив → загроза → control → перевірка» для ключових активів — `docs/security-review.md`, §3.
