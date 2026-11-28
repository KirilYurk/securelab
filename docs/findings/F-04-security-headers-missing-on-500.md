# F-04. Заголовки безпеки зникають у відповіді 500

**Статус:** Fixed
**Актив:** A6 відповіді API; захист браузера (CSP, nosniff) на сторінках помилок
**Компонент:** `Program.cs` — middleware заголовків + `UseExceptionHandler`
**Пріоритет:** P2

## Передумови і межі огляду

- Commit `cdee77a`.
- Запуск: `Production.ps1 -Mode broken` (контрольована помилка БД з комплекту).
- Запит: один `POST /api/auth/login` з `commands/unexpected-error.http`, синтетичний пароль; квоту login не вичерпано.

## Відтворення

1. `powershell -NoProfile -File ..\lr06-resources\commands\Production.ps1 -Mode broken`.
2. `POST /api/auth/login`.
3. **Очікувано:** 500 Problem Details з тими самими `X-Content-Type-Options`, `Referrer-Policy`, `Content-Security-Policy`, що й на 200.
   **Фактично:** `500 application/problem+json` (безпечне тіло з `traceId`), але **жодного** з трьох заголовків. `GET /` у тому самому процесі (200) їх має.

## Вплив і ймовірність

**Статус перевірки:** спостережено локально.

Сторінки й відповіді помилок — типове місце для відбиття вводу. Якщо 500 віддається без CSP і nosniff, захист ЛР 5 на ній не діє. Зараз тіло безпечне (статичний Problem Details), тому прямої XSS немає; ризик стосується майбутніх змін. Вплив середній, ймовірність низька — P2, бо це регресія control ЛР 5.

## Першопричина

Middleware записував заголовки в `context.Response.Headers` до `next()`. `ExceptionHandlerMiddleware` під час обробки винятку викликає `Response.Clear()`, який очищає і заголовки, а потім повторно виконує конвеєр для шляху помилки. Тому заголовки, встановлені на вході, втрачаються.

## Виправлення

Commit `be23d01`: заголовки встановлюються в `context.Response.OnStarting(...)`. Callback виконується безпосередньо перед відправкою першого байта, тобто вже після `Clear()` обробника винятків, тому заголовки ставляться для будь-якого статусу.

## Retest

- Production broken після виправлення: `500` з `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`.
- Тіло: лише `type/title/status/traceId`.
- `traceId 00-1db30e24…` збігається з записом журналу (`evidence/lr06/controlled-500-after.txt`).
- Тест: `Lab06ProfileTests.UnexpectedError_InProduction_IsGeneric500WithTraceId_AndKeepsSecurityHeaders`. Він використовує недосяжну БД і перевіряє відсутність `Npgsql`, `Host=`, stack trace.

## Positive regression

`Lab05BrowserSecurityTests.Responses_CarryEnforcedCspAndHardeningHeaders` на 200, 401, 404 — PASS.

## Залишковий ризик

Помилки, що виникають до цього middleware (наприклад, на рівні Kestrel, 400 через некоректний HTTP), заголовків не мають. Це прийнято.

## Доказ

`docs/evidence/lr06/f04-500-headers-before.txt`, `controlled-500-after.txt`.
