# F-05. Текст SQL-команд журналюється в Production

**Статус:** Fixed
**Актив:** A4 журнали; A5 внутрішня структура БД (назви таблиць і полів)
**Компонент:** `appsettings.json` — `Logging:LogLevel:Microsoft.EntityFrameworkCore.Database.Command`
**Пріоритет:** P2

## Передумови і межі огляду

- Commit `cdee77a`, `Production.ps1 -Mode normal`.
- Запити `GET /health` і `GET /api/incidents?status=Unknown` (анонімно).
- Перевірено console-журнал процесу. Інші приймачі журналів не налаштовані.

## Відтворення

1. Запустити Production і виконати запити.
2. Знайти в журналі рядки `Executed DbCommand`.
3. **Очікувано:** у Production SQL не журналюється.
   **Фактично:** є рядок `Executed DbCommand` з текстом SQL (`SELECT 1` від health-check). Будь-який інший запит до БД журналюється так само.

## Вплив і ймовірність

**Статус перевірки:** спостережено локально.

Рівень `Information` для `Database.Command` у базовому `appsettings.json` діє в усіх профілях. Журнал Production отримує:
- повний текст кожної SQL-команди, тобто схему БД (таблиці, поля, умови доступу ЛР 4);
- час виконання.

`EnableSensitiveDataLogging` не ввімкнено, тому значення параметрів не потрапляють. Проте схема й логіка авторизації опиняються в журналах, які зазвичай мають ширший доступ, ніж БД. Обсяг журналу також зростає.

## Першопричина

Налаштування рівня журналювання EF для навчання (ЛР 2, спостереження параметризації) розміщено в спільному `appsettings.json`, а не в `appsettings.Development.json`.

## Виправлення

Commit `be23d01`:
- `appsettings.json`: `Microsoft.EntityFrameworkCore.Database.Command` = `Warning`;
- `appsettings.Development.json`: той самий ключ = `Information`. Навчальне спостереження SQL у Development збережено.

## Retest

Production normal після виправлення: рядків `Executed DbCommand` у журналі — **0** (`evidence/lr06/prod-normal-after.txt`, останній рядок). У Development SQL видно, як і раніше.

## Positive regression

Журнал Production зберігає події `SecureLab.Auth`, `SecureLab.Authorization` і запис 500 з `TraceId`. Огляд шести сценаріїв — `evidence/lr06/log-review.txt`.

## Залишковий ризик

Помилки EF рівня `Warning`/`Error` можуть містити фрагменти команд. Перевірено на контрольованій 500: рядка підключення й пароля в журналі немає.

## Доказ

`docs/evidence/lr06/f05-sql-in-production-log-before.txt`, `prod-normal-after.txt`, `log-review.txt`.
