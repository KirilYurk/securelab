# F-03. Невідомий маршрут `/api/*` повертає 200 text/html (SPA fallback)

**Статус:** Fixed
**Актив:** A6 коректність контракту API; A4 якість журналів і моніторингу
**Компонент:** `Program.cs` — `MapFallbackToFile("index.html")`
**Пріоритет:** P3
**Примітка:** знахідка поза прямим checklist методички (третя для відмінного рівня)

## Передумови і межі огляду

Commit `cdee77a`, профілі Production (`Production.ps1 -Mode normal`) і Development, анонімний `curl.exe`.

## Відтворення

1. `curl.exe -sS -D - http://localhost:5090/api/nonexistent` (`v0.5.0` в окремому `git worktree`, `ASPNETCORE_ENVIRONMENT=Production`, порт 5090).
2. **Очікувано:** `404 application/problem+json`.
   **Фактично:** `200 OK`, `Content-Type: text/html` — HTML головної сторінки.
3. Те саме для помилок у шляху клієнта, наприклад `/api/incident/…` замість `/api/incidents/…`: статус 200 без даних.

## Вплив і ймовірність

**Статус перевірки:** спостережено локально.

- **Клієнт.** API-клієнт або скрипт отримує 200 і пробує розібрати HTML як JSON, тому помилка маскується. `auth-lab.js` перевіряє `Content-Type`, але сторонні клієнти можуть цього не робити.
- **Моніторинг.** Сканування маршрутів (`/api/admin`, `/api/debug`) виглядає в журналах як «200 OK», тому розвідку не видно серед звичайного трафіку.
- **Мінус для захисту.** Відповідь `text/html` на шляху `/api` — це HTML-документ на API-маршруті. CSP і nosniff його обмежують, але контракт «API відповідає лише JSON» порушено.
- **Ймовірність** висока (будь-який запит), вплив низький, тому P3.

## Першопричина

`MapFallbackToFile("index.html")` без обмеження шаблону ловить усі шляхи, які не збіглися з маршрутами, включно з префіксом `/api`. Окремого fallback для API не було.

## Виправлення

Commit `be23d01`, `Security/Lab06Hardening.cs`: `app.MapFallback("/api/{**path}", () => Results.Problem(title: "API route not found.", statusCode: 404))`.

Маршрут реєструється до загального `MapFallbackToFile`. Шаблон із префіксом має вищий пріоритет, ніж `{*path:nonfile}`, тому SPA fallback лишається для сторінок поза `/api`.

## Retest

- Production після виправлення: `GET /api/nonexistent → 404 application/problem+json "API route not found."`, з `traceId` і заголовками безпеки (`evidence/lr06/prod-normal-after.txt`).
- Тест: `Lab06ProfileTests.UnknownApiRoute_Returns404ProblemDetails_NotSpaHtml`.

## Positive regression

- `Lab06ProfileTests.UnknownPageOutsideApi_StillServesClient`: `/some/client/page` → 200 text/html.
- Відомі маршрути: `IncidentEndpointTests.*`, 404 для неіснуючого id → `GetDetails_ForUnknownId_ReturnsProblemDetails404`.

## Залишковий ризик

`/scalar/v1`, `/openapi/*` у Production:
- `/openapi/v1.json` → 404, бо OpenAPI вимкнено;
- `/scalar/v1` → 200 index.html через SPA fallback (це не документація API).

Така поведінка прийнятна: шлях не під `/api`, і dev-документація не розкривається.

## Доказ

- До: `docs/evidence/lr06/f03-api-fallback-before.txt` (Production, `v0.5.0`: `/api/nonexistent`, `/api/incident/…`, `/api/admin` → 200 text/html).
- Після: `prod-normal-after.txt`.
- Тести `Lab06ProfileTests`.
