# Власна карта source-to-sink

## Потік 1 — Incident.Description

**Стан:**
- vulnerable — `1ddc67b` (scaffold `lab-05-start-v1`, `browser-lab.js` без змін);
- fixed — `b798c33`.

**Вхід:**
- маркер із `resources/lab05-marker.txt` (113 символів);
- запис `14dd788c-d53c-4189-8c6c-5edaaad43d0e` — синтетичний Reporter, вбудований Chromium;
- запис `f003d14f-62e3-4ec3-8edd-65e23758ec0b` — Alice створює, Morgan читає, Chrome 158.

| Крок | Файл та функція/DTO | Конкретне поле/значення | Доказ і довіра |
|---|---|---|---|
| Source | `Client/browser-lab.html:5` — `<textarea name="description">` форми `#edit` | рядок маркера, введений автентифікованим Reporter | ввід користувача — **недовірений** |
| Request | `Client/browser-lab.js` submit → `POST /api/incidents`, JSON `{title, description, severity:"Low", occurredAtUtc}` (рядки 22–23 vulnerable) | `description` = рядок маркера без змін | DevTools Payload: тіло JSON; JSON — лише транспорт, не перетворення для HTML |
| Validation/mapping | `Scaffolding/Lab02Endpoints.cs`, `CreateIncidentAsync` (111): `CreateIncidentRequest.Description` (224) → required, ≤ 4000 (135), `Trim()` (159) → `Incident.Description` (199) | значення лишається тим самим (символи `<`, `>`, `"`, `'` дозволені) | валідація ЛР 2 перевіряє формат, а не HTML-безпеку; так і має бути: апостроф і `<` — легітимні символи |
| Storage | PostgreSQL `incidents.description` (`SecureLabDbContext.cs:37`, varchar 4000) | сирий рядок маркера | значення з БД лишається недовіреним, навіть якщо записане «своїм» користувачем |
| Response | `IncidentQueries.GetDetailsAsync` → `IncidentDetailsResponse.Description` (`IncidentResponses.cs:14`; проєкція `IncidentQueries.cs:58`) після авторизації Read (ЛР 4) | JSON `"description": "<img src=x onerror=\"…\">"` | `application/json`; JSON-екранування захищає лише JSON-синтаксис, а не HTML sink |
| Client transform | `browser-lab.js` `load()` → `current = await response.json()` | `current.description` — той самий рядок | розбір JSON повертає вихідний текст |
| Sink/context | **до:** `document.querySelector("#description").innerHTML = current.description` (vulnerable, рядок 10) → **HTML-парсер**. **Після:** `renderText(#description, current.description)` → `replaceChildren(document.createTextNode(text))` (fixed, рядки 9–10, 20) → **текстовий вузол** | до: `<img>` у DOM, `onerror` виконано, маркер `executed`; після: один `#text`, маркер `null` | висновок: першопричина — **HTML sink** для недовірених даних; виправлено sink, а не дані |

## Потік 2 — IncidentComment.Text (Добре / Відмінно)

**Стан:** seed-коміт `aeaeeda` (vulnerable client), fixed `b798c33`.

**Вхід:** коментар `30000000-0000-0000-0000-000000000005` до інциденту Alice `…0001`, автор Morgan, `IsInternal = false`, `Text = Lab05Marker` (`DbSeeder.cs:102, 138–141`).

**Endpoint-у створення коментарів немає:** методичка забороняє додавати його для ЛР 5.

| Крок | Файл та функція/DTO | Конкретне поле/значення | Доказ і довіра |
|---|---|---|---|
| Source | `Data/DbSeeder.cs`, `SeedAsync`, `Lab05Marker` | рядок маркера (той самий, що й у файлі) | контрольований seed; у продукті коментар вводить аналітик — **недовірений** |
| Request | `GET /api/incidents/20000000-0000-0000-0000-000000000001` | тіла немає; Guid лише обирає запис | — |
| Validation/mapping | seed пише напряму в `IncidentComment.Text` | без змін | — |
| Storage | `incident_comments.text` (`SecureLabDbContext.cs:57`, varchar 2000) | сирий маркер | недовірений |
| Response | `IncidentQueries.GetDetailsAsync`: `Comments.Where(includeInternal ∨ !IsInternal)` (65) → `IncidentCommentResponse.Text` (`IncidentResponses.cs:25`; проєкція 70) | `"comments":[…,{"text":"<img src=x onerror=…>"}]` | public-коментар бачать власник і Analyst |
| Client transform | `browser-lab.js` `for (const comment of current.comments)` | `comment.text` | — |
| Sink/context | **до:** `paragraph.innerHTML = comment.text` (vulnerable, рядок 14) → HTML. **Після:** `renderText(document.createElement("p"), comment.text)` (fixed, 21–22) → текстовий вузол у `<p>` | до: `<img>` у `#comments`, маркер `executed` (alice, Chrome); після: маркер текстом, `null`; DOM-тест «2 comments rendered as plain text (incl. marker)» | той самий єдиний helper `renderText`, що й для Description |

## Інвентаризація клієнтського виводу (файл/функція → дані → контекст → рішення)

| Файл / функція | Дані | Контекст | Рішення |
|---|---|---|---|
| `browser-lab.js` `load()` → `#title.textContent` | `title` з API | текст | безпечно (було так і у scaffold) |
| `browser-lab.js` `renderText` → `#description` | `description` з API | текстовий вузол | **виправлено** (було `innerHTML`) |
| `browser-lab.js` `renderText` → `#comments > p` | `comments[].text` | текстовий вузол | **виправлено** (було `innerHTML`) |
| `browser-lab.js` `#status.textContent` | HTTP status | текст | безпечно |
| `browser-lab.js` `#edit.elements.description.value` | `description` | значення поля форми (`value`) | безпечно: `value` не розбирається як HTML |
| `app.js` `createTextElement` (`/`) | title, description, ownerDisplayName, comments | текст | безпечно з ЛР 1 (тест ЛР 1 + `ClientScripts_UseNoHtmlParsingSinks`) |
| `auth-lab.js` `textContent` | профіль, повідомлення | текст | безпечно з ЛР 3 |
| `href`/атрибути з даних | — | URL/атрибут | у клієнті немає; для майбутнього — `safeHttpUrl` (перевірка схеми), див. `browser-security-evidence.md` |

Перевірка коду: `ClientScripts_UseNoHtmlParsingSinks` (`tests/SecureLab.Api.Tests/Lab05BrowserSecurityTests.cs`). Жоден з `browser-lab.js`, `app.js`, `auth-lab.js` не містить `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(` чи `new Function`.

## Поглиблена перевірка (Відмінно)

DOM-тест `tests/browser/description-dom.js` на fixed-стані:
- від імені alice в Chrome — 4×PASS: description; повторний render без дублювання; 2 comments, включно з маркером; 5 позитивних рядків;
- від імені синтетичного Reporter у вбудованому Chromium — description, повторний render, позитивні рядки PASS; comments — SKIP, бо інцидент …0001 невидимий для нього (політика ЛР 4).

Базова версія тесту (`resources/copyable/description-dom.js`) на vulnerable-стані дає `FAIL: Text changed`.
