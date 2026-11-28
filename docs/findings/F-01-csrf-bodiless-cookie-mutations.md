# F-01. CSRF на cookie-мутаціях без тіла (logout, triage)

**Статус:** Fixed
**Актив:** A1 сеанс користувача; A3 привілейований перехід New → Triaged
**Компонент:** `POST /api/auth/logout`, `POST /api/incidents/{id}/triage` (і весь cookie-периметр мутацій)
**Пріоритет:** P1

## Передумови і межі огляду

- Commit: `cdee77a` (`v0.5.0`), Development, `http://localhost:5080`.
- БД: локальний PostgreSQL із Docker Compose після `--reset-database`.
- Користувачі: синтетичний Reporter, зареєстрований через `auth-lab.html` (logout); seed Analyst `morgan` (triage, оцінка за кодом).
- Сторонній origin: `http://localhost:4174`, статичний сервер, що віддає одну сторінку з `fetch`.
- Виключення: реальні міжсайтові домени (інший site) не перевірялися. Для них SameSite=Lax уже блокує cookie на POST, тому локальний сценарій «той самий site, інший origin» строгіший.

## Відтворення

1. Увійти на `http://localhost:5080/auth-lab.html` синтетичним Reporter. Перевірка: `/api/me` → 200.
2. У тому самому браузері відкрити `http://localhost:4174/` і виконати:
   `fetch("http://localhost:5080/api/auth/logout", {method: "POST", mode: "no-cors", credentials: "include"})`.
3. **Очікувано:** відмова, бо чужа сторінка не має доказу наміру.
   **Фактично:** Network показує `POST /api/auth/logout → 204`. У журналі API є `Auth event Logout: result Succeeded`.
4. Повернутися на 5080: `/api/me` → **401**. Сеанс завершено чужою сторінкою, і security stamp оновлено.

## Вплив і ймовірність

**Статус перевірки:**
- logout: спостережено локально;
- triage: оцінено за кодом і конфігурацією. Маршрут приймав POST без обов’язкового тіла, тобто «простий» запит без preflight, і не мав жодної перевірки наміру.

**Вплив.** Будь-яка сторінка того самого site (`localhost:*`, піддомен, сторінка з XSS на сусідньому сервісі) може змусити браузер жертви:
- завершити сеанс (DoS сеансу);
- для Analyst — перевести чужий інцидент New → Triaged. Це незворотний привілейований перехід із записом в `incident_status_history`.

**Ймовірність.** Середня: потрібен лише візит на сторінку того самого site під час активного сеансу.

**Чому інші мутації не були вразливі.** PUT і DELETE не є «простими» методами, а `POST /api/incidents` вимагає JSON. Тому всі три проходили через CORS preflight і блокувалися. Це випадковий захист, а не control.

## Першопричина

Автентифікація cookie-based (ЛР 3, `SameSite=Lax`), а сервер не перевіряв, що запит ініціювала власна сторінка. Lax пропускає cookie між різними origin одного site. CORS не допомагає, бо атакувальнику не потрібна відповідь.

## Виправлення

Commit `be23d01`:
- **Сервер.** `Security/AntiforgeryFilter.cs` — endpoint filter `IAntiforgery.ValidateRequestAsync`; на відмову повертає єдиний 400 Problem Details. Його підключено на всіх cookie-мутаціях: POST/PUT/DELETE incidents, triage і logout. На logout фільтр спрацьовує до `SignOutAsync`.
- **Токен.** Видається на `GET /api/auth/csrf-token` (лише автентифікованим, `Cache-Control: no-store`).
- **Cookie-частина.** `.SecureLab.Antiforgery`: HttpOnly, `SameSite=Strict`, Secure у Production.
- **Header.** Request token передається в `X-CSRF-TOKEN`; чужа сторінка не може його прочитати, бо діє CORS.
- **Клієнт.** Помічник `Client/csrf.js` тримає токен лише в пам’яті, додає header тільки для того самого origin і скидає токен після login/logout, на 400/401 і на `pageshow`.

## Retest

1. Атака з `localhost:4174` після виправлення → `POST /api/auth/logout → 400 «Antiforgery token is missing or invalid.»`; `/api/me` на 5080 = **200**, сеанс живий (`evidence/lr06/f01-csrf-after-browser.txt`).
2. Автоматизовано `Lab06CsrfTests.RegCsrf01_TriageWithoutToken_Rejected_StateUnchanged_ThenTokenAllowsChange` (morgan):
   - triage без токена → 400, статус лишається `New`;
   - з підробленим header → 400, статус `New`;
   - з токеном → 200, статус `Triaged`, з’являється рядок історії.
3. `EveryCookieMutation_WithoutToken_ReturnsSameRejection_AndStateUnchanged`: усі п’ять мутацій без токена дають той самий 400, стан не змінюється.
4. `TokenOfAnotherUser_IsRejected`: токен Bob у сеансі Alice → 400.

## Positive regression

- UI: «Вийти» → `csrf-token 200 → logout 204 → /api/me 401`.
- «Новий інцидент» → 201.
- `browser-lab.html` → 201, і опис показано як текст (безпечний DOM ЛР 5).
- Усі тести ЛР 2–5 після адаптації `TestAuth.SessionAsync` (login + токен) — PASS.

## Залишковий ризик

- XSS на власному origin обійшов би antiforgery. Від нього захищають ЛР 5: `textContent` і CSP.
- Login і register токен не вимагають, бо до входу cookie-сеансу немає. Login CSRF (вхід жертви під обліковим записом атакувальника) прийнято як низький ризик; див. security-review §8.

## Доказ

- `docs/evidence/lr06/f01-csrf-before.txt`, `f01-csrf-after-browser.txt`.
- Тести `Lab06CsrfTests.*`.
- Команда: `dotnet test SecureLab.sln --filter FullyQualifiedName~Lab06CsrfTests`.
- Значення cookie й токенів не записувалися.
