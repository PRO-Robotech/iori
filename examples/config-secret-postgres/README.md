# Заметки с Config, Secret и PostgreSQL

Минимальное Go-приложение хранит заметки в PostgreSQL. Значение Config видно в `/readyz` и ответах чтения. Для создания заметки требуется отдельный Secret. После перезапуска ранее выданный ID указывает на ту же запись в базе.

## Настройки приложения

| Переменная | Источник | Назначение |
| --- | --- | --- |
| `APP_MARKER` | Config | Публичная метка ревизии в ответах, например `demo-v1` |
| `APP_WRITE_TOKEN` | Secret | Случайный токен записи, например результат `openssl rand -hex 32` |
| `DATABASE_URL` | Database `dsn` или Secret | PostgreSQL URI с логином `iori_example_app` |
| `DATABASE_CA` | Config или защищённая привязка | PEM доверенного CA для PostgreSQL, если его нет в системном хранилище |
| `PORT` | Параметр запуска | HTTP-порт. По умолчанию `8080` |

В Iori привяжите значения к указанным переменным. Штатный launcher получает значения из подготовленных файлов и передаёт их процессу приложения. Для локального запуска или другого окружения можно вместо переменной указать путь к обычному текстовому файлу через суффикс `_FILE`. Для `DATABASE_CA_FILE` файл содержит PEM. Одновременно задаётся только один из двух вариантов для каждого значения. Изменения конфигурации вступают в силу при новом запуске приложения.

URI имеет вид `postgresql://iori_example_app:<password>@<postgres-host>:5432/<database>?sslmode=verify-full`. Удалённый PostgreSQL требует TLS с проверкой имени. Для частного CA передайте `DATABASE_CA` либо укажите `sslrootcert` в URI. Для локального подключения по `127.0.0.1` или `::1` можно явно указать `sslmode=disable`.

## Подготовка PostgreSQL

Создайте в отдельной базе непривилегированный логин `iori_example_app` и задайте ему пароль. Например, из сеанса `psql` с разрешением на создание роли:

```sql
CREATE ROLE iori_example_app LOGIN;
\password iori_example_app
```

От имени владельца базы один раз примените миграцию. Выберите нужный профиль соединения, например через `PGSERVICE`.

```bash
psql -X --set=ON_ERROR_STOP=1 --file migrations/001_notes.sql
```

Миграция выдаёт runtime-логину доступ к схеме `iori_example` и права `SELECT` и `INSERT` на таблицу `notes`. Схему создаёт миграция; приложению при запуске достаточно этого логина.

## Запуск

Для локального запуска установите настройки из таблицы и выполните `go run .` в этом каталоге. Для Railway с Railpack выберите `examples/config-secret-postgres` корневым каталогом сервиса. `go.mod` и `main.go` позволяют Railpack определить сборку и запуск автоматически. [Определение Go-приложений в Railpack](https://railpack.com/languages/golang) · [Корневой каталог Railway](https://docs.railway.com/builds/build-configuration#set-the-root-directory)

```bash
origin=http://127.0.0.1:8080
curl -fsS "$origin/readyz"

id=$(
  printf 'header = "Authorization: Bearer %s"\n' "$APP_WRITE_TOKEN" |
    curl --config - --fail-with-body -sS \
      --header 'Content-Type: application/json' \
      --data '{"text":"Первая заметка"}' "$origin/notes" |
    jq -er .id
)
curl -fsS "$origin/notes/$id"
```

Используйте тот же запрос чтения после перезапуска приложения. Ответ содержит сохранённую заметку и текущую метку Config. `/healthz` показывает, что HTTP-процесс отвечает, а `/readyz` проверяет доступность таблицы и права логина на рабочем primary. `GET /notes` выводит до 50 последних заметок. Чтение открыто тем, кто может обратиться к сервису, поэтому этот пример предназначен для обычных демонстрационных заметок.

## Декларация проекта Iori

[Файл `iori.yaml`](iori.yaml) задаёт образ, HTTPS-маршрут, проверку готовности, заявку на PostgreSQL и точные ссылки на Config, Secret и подключение к базе. Для заказа, установки CloudNativePG, публикации ссылки и проверки сохранения заметки пройдите [инструкцию по развёртыванию](../../docs/deployment/project-file.md).
