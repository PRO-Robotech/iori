# `iori.yaml` и приложение с PostgreSQL

[`iori.yaml`](../../examples/config-secret-postgres/iori.yaml) лежит рядом с исходниками примера. Он описывает желаемое состояние одного Environment. CLI передаёт декларацию в `ValidateSpec` и `ReplaceSpec` по существующему JSON API. Образ закрепляется digest. В Git хранятся имена переменных, ссылки на точные версии и параметры запуска. Config, Secret и строка подключения доставляются из OpenBao в процесс под допуском его Kubernetes ServiceAccount. Исходники приложения определяют, как использовать эти значения.

## Как устроено у других платформ

| Платформа | Как приложение получает настройки и базу |
| --- | --- |
| Railway | Текущая декларация `.railway/railway.ts` описывает сервис и ресурс `postgres`. Приложение получает `DATABASE_URL` через ссылку на переменную ресурса. Секреты можно генерировать в платформе или оставить отдельному хранилищу. Прежние `railway.toml` и `railway.json` описывали сборку и запуск одного сервиса и выведены из применения для новых сервисов. [Infrastructure as Code](https://docs.railway.com/infrastructure-as-code/reference) · [Прежняя конфигурация](https://docs.railway.com/config-as-code) |
| Render | Blueprint `render.yaml` связывает сервис и PostgreSQL через `fromDatabase`. Секрет можно передать отдельной переменной или runtime-файлом. [Blueprint](https://render.com/docs/blueprint-spec) · [Переменные и файлы](https://render.com/docs/configure-environment-variables) |
| Fly.io | Подключение Managed Postgres к приложению передаёт закрытый `DATABASE_URL`; приложение использует обычный клиент PostgreSQL. [Подключение Managed Postgres](https://fly.io/mpg/) |

Iori использует такие же явные связи через именованные привязки. Фиксация точной версии позволяет проверить, какие данные получил конкретный выпуск. Владелец может выпустить новую версию подключения после ротации. Новая привязка попадает в Pod при следующем применении декларации, а предыдущая ревизия сохраняет прежние координаты согласно политике удержания владельца.

## Собрать приложение из Git

Пример — отдельный Go-модуль в монорепозитории. Railpack определяет Go по `go.mod` и `main.go`. Сборщику нужен корень этого модуля. Из корня репозитория Iori можно получить его Git-дерево командой `git subtree split`. Укажите SHA коммита, где уже есть пример, и свой адрес `IMAGE_REPOSITORY`.

```bash
set -euo pipefail
build_dir=$(mktemp -d)
example_commit=$(git subtree split --prefix examples/config-secret-postgres "$IORI_SOURCE_SHA")
scripts/build-project-image.sh "$PWD" "$example_commit" \
  "$IMAGE_REPOSITORY:$example_commit" "$build_dir/image"
skopeo --override-os linux --override-arch amd64 copy --preserve-digests \
  --digestfile "$build_dir/published.digest" \
  "oci-archive:$build_dir/image/image.oci.tar" "docker://$IMAGE_REPOSITORY:$example_commit"
test "$(cat "$build_dir/published.digest")" = "$(jq -er .digest "$build_dir/image/receipt.json")"
IMAGE_REF="$IMAGE_REPOSITORY@$(cat "$build_dir/published.digest")"
```

Для CI тот же корень можно выбрать настройкой проекта сборки. Передайте только результат `IMAGE_REF` в декларацию. Токен приложения, пароль PostgreSQL и CA для работы приложения понадобятся при запуске. [Автоопределение Go в Railpack](https://railpack.com/languages/golang)

### Клиентские логи сборки образа

Предусмотреть в карточке приложения историю «Сборки» и просмотр того же журнала из CLI. Владелец сборки выдаёт ID попытки до загрузки исходников. Для каждой попытки журнал показывает точный SHA коммита, подготовку Dockerfile или автоопределение Railpack, шаги BuildKit, публикацию и итог. При успехе запись связывается с digest и, после деплоя этого образа, с соответствующей ревизией. Ошибки загрузки исходников, сборки и публикации доступны по ID попытки сразу, в том числе при отсутствии digest или операции деплоя. Новый запуск получает отдельный ID. Buildx может отдавать события шагов в JSON Lines через `--progress=rawjson`. [Форматы прогресса Buildx](https://docs.docker.com/reference/cli/docker/buildx/build/#set-type-of-progress-output---progress)

Внешний сборщик отправляет в VictoriaLogs события с типом `build` в tenant приложения. Метаданные владельца, окружения и попытки задаёт служебная обвязка сборки. Вывод кода проекта отображается как текст. Токены загрузки исходников и публикации остаются в соответствующих служебных шагах, а runtime-секреты из OpenBao поступают только при запуске приложения. В пользовательский поток попадают поля и сообщения, пригодные для клиентской диагностики. Внутренние адреса registry и служебные данные выпуска исключаются. Шлюз выдачи проверяет права Kaname на соответствующее приложение и, при раздельных правах, окружение. [Изоляция чтения в VictoriaLogs](../../deploy/envoy-gateway/README.md#логи-приложения-в-victorialogs)

При приёмке проверить живой просмотр и историю успешной и упавшей сборок, разные попытки одного коммита, изоляцию двух приложений, отказ после отзыва доступа и отсутствие служебных учётных данных в выводе. Текущий сценарий сборки пишет прогресс в stderr и создаёт `receipt.json` после проверки OCI-архива. Клиентская история и доставка событий в VictoriaLogs относятся к отложенной реализации.

## Оформить и подключить PostgreSQL

Для PostgreSQL выбран CloudNativePG `v1.31.0`. Он поддерживает декларативные `Cluster`, `Database` и `DatabaseRole`, стабильный endpoint записи, failover, TLS, PgBouncer и восстановление через резервные копии и WAL. Альтернатива Percona также поддерживает failover и PITR с pgBackRest. Для этого сценария решающими стали декларативные роли и БД в CNPG и понятные отдельные профили подключения. [Релиз CNPG](https://github.com/cloudnative-pg/cloudnative-pg/releases/tag/v1.31.0) · [Документация CNPG](https://cloudnative-pg.io/docs/1.31/) · [Percona PostgreSQL Operator](https://docs.percona.com/percona-operator-for-postgresql/latest/features.html)

1. Подтвердите Environment в Iori. Площадка предлагает `postgres-small` для точного окружения через `runtime.databaseRequests` с полями `accountId`, `projectId`, `applicationId`, `environmentId` и `class`. Администратор Kaname публикует редакцию 2 каталога Iori и выдаёт `requestdatabase` на этом Environment субъекту с `writespec`. Iori проверяет `v_requestdatabase` при добавлении заявки. Для сохранения ранее принятых заявок достаточно `writespec`. Для новой заявки укажите локальный ID `notes-db`. В первой декларации оставьте образ и параметры приложения. Подключение к БД добавляется после готовности. На существующем Environment сохраните текущие привязки до готовности новой базы. [Публикация каталога и выдачи](../../deploy/kaname/README.md)
2. Выполните `iori spec validate --env "$ENV_ID" --spec iori.yaml` и затем `iori deploy --env "$ENV_ID" --spec iori.yaml --intent-file "$ORDER_INTENT"`. Сохранённая операция подтверждает запись заявки. На первом заказе пример ожидает привязку к БД и остаётся без `Ready`. Используйте команду без `--wait` и проверяйте готовность заказа у владельца БД. Для отката работающего приложения выбирайте подтверждённую ревизию с подключением к БД.
3. Провижионер площадки читает действующую декларацию через приватный `GetTarget`. Он сверяет допуск к заказу, окружение, ревизию и поколение в точке применения. Канонический адрес Environment и `notes-db` определяют неизменный заказ. В Kubernetes ему соответствует один ресурс CloudNativePG. Заказ должен переживать повтор и обычный откат приложения. [Демонстрационный chart и издатель привязки](../../deploy/database-example/README.md)
4. После готовности базы владелец подключения подтверждает рабочий endpoint, точную запись в OpenBao и права использования. Потребитель получает разрешённые `id`, `version` и имена ключей `dsn` и `ca`. Это метаданные ссылки. Для `DATABASE_URL` и `DATABASE_CA` укажите те же `id` и `version` в `iori.yaml`.

Подача заявки и публикация логических ссылок требуют установленного владельца заказов БД с D5/D6 read-back. Для демонстрационного профиля администратор может применить chart напрямую. Chart и Job подтверждают PostgreSQL и физическую KV-версию, после чего владелец площадки регистрирует логическую версию в своём профиле. Пользовательский CLI и сервер Iori работают без учётных данных Kubernetes и PostgreSQL. [Граница D5/D6](../product/production/platform-adapters.md#d5-проверка-версии-маршрута-и-привязки-бд)

### Серверный TLS в целевой схеме площадки

У каждого Account свой корневой CA. Его ключ хранится офлайн или в HSM. Серверные сертификаты выпускает промежуточный CA этого Account в OpenBao. Внешний провижионер площадки ведёт жизненный цикл TLS-профилей. Kaname управляет IAM, а Iori хранит декларацию и принимает сведения о готовности от владельца ресурса. [OpenBao PKI](https://openbao.org/docs/secrets/pki/)

Провижионер создаёт отдельный профиль для каждого фактического TLS endpoint. В закрытом инфраструктурном namespace ему соответствуют `Certificate`, namespaced `Issuer` cert-manager и выделенный ServiceAccount. В Kubernetes auth mount этого кластера отдельная роль OpenBao проверяет точный namespace, имя ServiceAccount и аудиторию `vault://<namespace>/<issuer-name>`. Политика роли ограничивает подпись до `update` на `pki-<account>/sign/<endpoint-role>`. cert-manager получает право `create` на `serviceaccounts/token` только для выделенного ServiceAccount. Право изменять `Issuer` и заказывать сертификаты в этом namespace получают только провижионер и контроллеры площадки по своим ролям. Приложение использует свой обычный ServiceAccount для чтения разрешённой KV-привязки. [Аутентификация Issuer](https://cert-manager.io/docs/configuration/vault/) · [Kubernetes auth OpenBao](https://openbao.org/docs/api/auth/kubernetes/)

В `Certificate.spec.dnsNames` провижионер указывает точное имя утверждённого HTTPS-маршрута для приложения или имя сервиса записи CNPG для PostgreSQL. Имя сервиса записи совпадает с хостом в публикуемом DSN. Роль PKI привязана к промежуточному CA через `issuer_ref` и разрешает серверную выдачу только для указанного DNS-имени. Wildcard, шаблоны, поддомены, `localhost` и IP SAN запрещены. Два кластера CNPG получают два DNS-имени, например `orders-rw.db-acc123.svc` и `billing-rw.db-acc123.svc`, и два независимых права выдачи под одним корнем Account. Две логические БД на одном PostgreSQL endpoint используют общий TLS-профиль и отдельные SQL-роли и KV-привязки приложений. [Роли PKI OpenBao](https://openbao.org/docs/api/secret/pki/#createupdate-role)

В лабораторной реализации D6 внешний edge-шлюз завершает TLS, проверяет SNI и `Host` и направляет запрос через узловой relay на действующий Pod. Для маршрута, которому должны доверять обычные браузеры, площадка настраивает публично доверенный CA. Приложение подключается к сервису записи PostgreSQL напрямую внутри площадки. Iori обслуживает свой API отдельно от обоих путей трафика. [Транспорт эталонного edge](platform.md#подключение-узлового-relay-маршрута-d6)

Для целевой конфигурации выбран Envoy Gateway. В YAML шлюза площадка задаёт `backend.mode` отдельно для каждого маршрута. `http` использует обычный Service, `tls` закрепляет CA аккаунта и имя backend, а `mtls` также указывает клиентский сертификат Envoy. Во всех трёх режимах публичный вход завершает HTTPS на Envoy. В `iori.yaml` остаётся ссылка на одобренный маршрут. [Профиль Envoy Gateway и JSON-логи](../../deploy/envoy-gateway/README.md)

В CNPG `serverTLSSecret` содержит закрытый ключ, сертификат сервера и промежуточную цепочку. Площадка помещает публичный PEM корня в `serverCASecret` и в `ca` привязки для `DATABASE_CA`. Клиент проверяет имя и цепочку через `sslmode=verify-full`. PKI-роль задаёт короткий `max_ttl` для endpoint. cert-manager обновляет сертификат и ключ до истечения срока с `rotationPolicy` `Always`, а CNPG перечитывает Secret с меткой `cnpg.io/reload`. При смене корня владелец сначала добавляет оба корня в `serverCASecret` и в новую версию привязки, обновляет потребителей, затем переключает выдачу и после перехода убирает старый корень. При удалении endpoint провижионер отключает разрешение подписи и удаляет `Certificate` и `Issuer`, чтобы прекратить обновление. [Сертификаты CNPG](https://cloudnative-pg.io/docs/1.31/certificates/) · [Обновление сертификатов cert-manager](https://cert-manager.io/docs/usage/certificate/)

По умолчанию демонстрационный chart использует CA, который генерирует CNPG. Для проверки CA аккаунта укажите оба существующих Secret в `postgres.certificates.serverTLSSecret` и `postgres.certificates.serverCASecret`. Издатель использует `ca.crt` из того же CA Secret в привязке `dsn` и `ca`. Выдача и ротация принадлежат площадке. [Установка с CA аккаунта](../../deploy/database-example/README.md#tls-с-корневым-ca-аккаунта)

## Подать значения и выполнить деплой

Подготовьте `CONFIG_VALUES` и `SECRET_VALUES` как защищённые JSON-файлы вне репозитория. Config содержит строковый ключ `marker`. Secret содержит случайный токен в `write_token`. Возьмите точные ID и версии из квитанций и дождитесь подтверждения регистрации.

```bash
iori config create --env "$ENV_ID" --name notes-config --values-file "$CONFIG_VALUES"
iori secret create --env "$ENV_ID" --name notes-writer --values-file "$SECRET_VALUES"
```

От имени миграционной роли примените [SQL](../../examples/config-secret-postgres/migrations/001_notes.sql). Например, при настроенном защищённом `PGSERVICE=iori-notes-migration` выполните `psql -X --set=ON_ERROR_STOP=1 --file examples/config-secret-postgres/migrations/001_notes.sql`. Роль `iori_example_app` из привязки имеет `SELECT` и `INSERT` на таблицу заметок. Для рабочих подключений используйте `sslmode=verify-full` и цепочку из `DATABASE_CA`. Параметры доступа к миграционной роли остаются у площадки. [Клиентская настройка TLS CNPG](https://cloudnative-pg.io/docs/1.31/ssl_connections/)

В копии `iori.yaml` укажите `IMAGE_REF`, назначенный HTTPS-маршрут и точные ссылки. `APP_MARKER` берёт `marker` из Config, `APP_WRITE_TOKEN` берёт `write_token` из Secret. Обе привязки базы используют одну опубликованную версию с ключами `dsn` и `ca`. Значения передаются процессу через штатный launcher.

```bash
iori spec validate --env "$ENV_ID" --spec iori.yaml
iori deploy --env "$ENV_ID" --spec iori.yaml --intent-file "$DEPLOY_INTENT" \
  --wait --timeout 10m
```

По адресу приложения вызовите `/readyz`. Анонимная запись в `/notes` должна быть отклонена. Вызовите `POST /notes` с токеном и прочитайте выданный ID через `GET /notes/{id}`. Проверьте метку Config в ответе. После перезапуска Pod повторите чтение того же ID. Сохранённая заметка подтверждает запись в PostgreSQL и её независимость от Pod. Подробные команды приведены в [README примера](../../examples/config-secret-postgres/README.md).
