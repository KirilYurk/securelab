# Матриця доступу ЛР04 (2-A, рівень «Відмінно»)

Суб'єкт — лише verified principal з authentication cookie (claim `NameIdentifier`, ролі з claims, видані сервером).
Тіло, URL, query й заголовки запиту не визначають ні власника, ні роль, ні статус.
Роль `Administrator` не отримує дозволів, яких предметне правило 2-A прямо не публікує: адміністратор працює як звичайний автор власних інцидентів.

## Політика видимості: 404

Для автентифікованого користувача, якому ресурс **не можна читати**, відповідь така сама, як для неіснуючого id:
`404 application/problem+json`, `title` «Інцидент не знайдено», без `detail` з id.
Відрізняється лише `traceId`.

Чому 404, а не 403:
- 403 підтверджує, що інцидент із таким id існує;
- для трекера інцидентів сам факт існування чужого інциденту вже є інформацією (A-10).

Коли ресурс читати **можна**, але дія над ним заборонена, відповідь — **403**: існування й так відоме.
Приклади:
- Reporter намагається тріажити власний інцидент;
- Analyst намагається редагувати чужий.

Кожна така відмова записується в audit-подію `authorization.denied`.

Анонім → **401** (challenge, без redirect) на всіх маршрутах нижче.

## Таблиця

| Дія | Рівень | Анонім | Reporter | Analyst | Administrator | Власник ресурсу має значення? | Стан реалізації |
|---|---|---:|---:|---:|---:|---:|---|
| Перегляд списку `GET /api/incidents` | добрий | 401 | лише власні | усі | лише власні | Так для Reporter/Administrator | Фільтр у запиті `IncidentQueries.GetListAsync`; A-05 |
| Пошук `GET /api/incidents/search` | відмінний (A-11) | 401 | лише власні | усі | лише власні | Так для Reporter/Administrator | Фільтр у запиті до `OrderBy`/`Take(50)`, `Lab02Endpoints.SearchAsync`; A-11 |
| Зведення `GET /api/incidents/severity-summary` | відмінний (A-11) | 401 | лише власні | усі | лише власні | Так для Reporter/Administrator | Фільтр до `GroupBy`, `IncidentQueries.GetSeveritySummaryAsync`; A-11 |
| Перегляд деталей `GET /api/incidents/{id}` | достатній (entry-контракт ЛР 5) | 401 | owner — 200; non-owner — 404 | 200 (для аналізу) | owner — 200; non-owner — 404 | Так | Handler, операція `Read`; A-02, A-03, A-03R, A-10 |
| Створення `POST /api/incidents` | успадкований baseline | 401 | allow, власник — сам | allow, власник — сам | allow, власник — сам | Сервер призначає власника з principal | Без змін з ЛР 3; A-05 ЛР 3 |
| Update content `PUT /api/incidents/{id}` (лише title, description) | добрий | 401 | owner — 204, якщо статус ≠ Closed (інакше 403); non-owner — 404 | 403 (читати може, змінювати — ні) | owner — як Reporter; non-owner — 404 | Так | Handler, операція `Update`; A-02 (update), A-04, A-08a |
| Delete `DELETE /api/incidents/{id}` | добрий | 401 | owner — 204 лише у статусі New (інакше 403); non-owner — 404 | 403 | owner — як Reporter; non-owner — 404 | Так | Handler, операція `Delete`; A-04 |
| Зміна severity/status | добрий | 401 | **deny**: полів severity/status немає в `UpdateIncidentRequest` (ігноруються, A-08a); triage власного — 403; чужого — 404 | лише `POST /api/incidents/{id}/triage`: New → Triaged (інший стан — 409) | як Reporter: власний — 403, чужий — 404 | Ні для Analyst; так для видимості | Handler, операція `Triage`; A-06, A-07, A-09 |
| Перегляд internal comment | добрий | 401 | deny: немає у details; `GET /api/incident-comments/{id}` → 404 | allow після авторизації parent incident | deny (як Reporter) | Ні для internal; доступ до parent перевіряється окремо | `IncidentQueries.GetDetailsAsync(includeInternal)`, `GET /api/incident-comments/{id}`; A-12 |
| Перегляд comment `GET /api/incident-comments/{id}` (child) | добрий | 401 | public comment власного інциденту — 200; чужого — 404 | 200 | як Reporter | Так (через parent incident) | Handler, операція `Read` над parent; A-12 |
| Export/audit | відмінний, якщо flow існує | — | — | — | — | — | не застосовується: такого flow в SecureLab немає |

## Деталі привілейованої дії (triage)

| Поле | Значення |
|---|---|
| Маршрут | `POST /api/incidents/{id}/triage`, тіло `ChangeIncidentStatusRequest { note? }` |
| Роль | лише `Analyst` (claim ролі з cookie) |
| Контекст | поточний статус має бути `New`; цільовий статус `Triaged` визначає **сервер** |
| Власник | не має значення для Analyst; Analyst не може тріажити від імені іншого чи змінити інший статус |
| Reporter / власний інцидент | 403 + `authorization.denied`, статус не змінюється |
| Reporter / чужий інцидент | 404 (як неіснуючий), статус не змінюється |
| Administrator | як Reporter (додаткових прав не опубліковано) |
| Analyst / статус ≠ New | 409 problem+json, статус не змінюється |
| Успіх | 200 `{ id, status: "Triaged" }`, запис у `incident_status_history` (хто — з principal) |
| Audit | `authorization.denied subject=<id> action=incident.triage resource=<id> result=forbidden occurredAtUtc=… traceId=…`; trace id збігається з `traceId` у тілі 403 |
