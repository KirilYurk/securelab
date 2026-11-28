# F-02. Пошук без обмеження частоти

**Статус:** Fixed
**Актив:** A6 доступність API і БД; A2 записи, видимі користувачу (масове вивантаження перебором запитів)
**Компонент:** `GET /api/incidents/search` (`Scaffolding/Lab02Endpoints.cs`)
**Пріоритет:** P2

## Передумови і межі огляду

- Commit `cdee77a` (`v0.5.0`): окремий `git worktree`, Development, порт 5090, після `--reset-database`.
- Seed-користувач `alice`; пароль подається через змінну середовища і не друкується.
- Навантажувальне тестування й DoS не виконувалися: лише 40 послідовних запитів.

## Відтворення

1. `POST /api/auth/login` (alice) → 204, cookie у локальному cookie jar `curl.exe`.
2. Виконати 40 разів `curl.exe -s -o NUL -w "%{http_code}" -b jar "http://localhost:5090/api/incidents/search?q=USB"`.
3. **Очікувано:** після квоти → 429.
   **Фактично:** `200×40`, жодного 429; 41-й запит теж `200`.

## Вплив і ймовірність

**Статус перевірки:** спостережено локально.

Пошук — найдорожчий запит API: `ILIKE` по двох текстових полях і сортування. Будь-який автентифікований користувач може без обмежень:
- навантажувати PostgreSQL;
- автоматизовано перебирати фрагменти тексту.

ЛР 3 обмежила лише login. Ймовірність середня (потрібен будь-який обліковий запис), вплив — на доступність.

## Першопричина

Rate limiter (`AddRateLimiter`, `UseRateLimiter`) був налаштований лише з політикою `login`. Маршрут пошуку не мав `RequireRateLimiting`, глобального limiter теж не було.

## Виправлення

Commit `be23d01`, `Security/Lab06Hardening.cs`:
- **Політика `search`.** Fixed window, partition = `search:` + `NameIdentifier`, тобто перевірений id користувача, а не IP: користувачі за одним NAT не заважають один одному. Для анонімів partition `anon:IP`, але маршрут вимагає входу.
- **Налаштування** з конфігурації `Auth:SearchRateLimit:{PermitLimit,WindowSeconds,Store}`, за замовчуванням 30/60 с.
- **Підключення:** `.RequireRateLimiting("search")` у `Lab02Endpoints`; `UseRateLimiter` стоїть після `UseAuthentication`, тому partition бачить користувача.
- **Відмова:** 429 Problem Details (спільний `OnRejected` з ЛР 3).
- **Розширений варіант.** `Store=Postgres`: спільний лічильник для кількох екземплярів API (`SharedFixedWindowRateLimiter`, F-02a у security-review §8).

## Retest

Той самий сценарій на гілці `lab/6-hardening-review` (`878532e`): `200×30, 429×10`, перший 429 — на запиті №31; 41-й → `429`, `application/problem+json`.

## Positive regression

`Lab06SearchRateLimitTests.Search_IsLimitedPerUser_With429_SeparatePartitions_AndRecovery`, ліміт 3 / 2 с:
- Alice: 3×200, далі 429;
- **Bob у той самий момент → 200** (окремий partition);
- після вікна Alice знову 200.

`Lab02SearchTests.*` (S-02, T-04, T-05) — PASS.

## Залишковий ризик

- In-memory store (за замовчуванням) рахує окремо в кожному процесі. Для кількох екземплярів потрібен `Store=Postgres`.
- Один атакувальник із багатьма обліковими записами отримує квоту на кожен. Реєстрацію не обмежено; це прийнято (§10).

## Доказ

- `docs/evidence/lr06/f02-search-rate-before-after.txt`.
- Тест `Lab06SearchRateLimitTests`.
- Команда: `dotnet test SecureLab.sln --filter FullyQualifiedName~Lab06SearchRateLimitTests`.
