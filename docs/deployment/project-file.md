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

Пример — отдельный Go-модуль в монорепозитории. Сборщику нужен корень этого модуля с [Dockerfile](../../examples/config-secret-postgres/Dockerfile). Образ запускает `/iori-notes` под UID и GID 65532. Обычный запуск обслуживает HTTP. Job передаёт тому же файлу аргумент `migrate`. Из корня репозитория Iori можно получить его Git-дерево командой `git subtree split`. Укажите SHA коммита, где уже есть пример, и свой адрес `IMAGE_REPOSITORY`.

```bash
set -euo pipefail
build_dir=$(mktemp -d)
example_commit=$(git subtree split --prefix examples/config-secret-postgres "$IORI_SOURCE_SHA")
scripts/build-project-image.sh "$PWD" "$example_commit" \
  "$IMAGE_REPOSITORY:$example_commit" "$build_dir/image"
IMAGE_REF=$(scripts/publish-project-image.sh "$build_dir/image" "$example_commit" \
  "$IMAGE_REPOSITORY:$example_commit" "$IORI_BUILD_SIGNER" "$IORI_BUILD_PUBLIC_KEY")
```

Для CI тот же корень можно выбрать настройкой проекта сборки. Публикация использует Skopeo и Cosign. Задайте ссылку на ключ сборщика в `IORI_BUILD_SIGNER` и путь к доверенному открытому ключу в `IORI_BUILD_PUBLIC_KEY`. Ключ сборщика доступен шагу публикации. Публикация сверяет архив с квитанцией сборки, копирует образ с сохранением digest, подписывает точный `repository@digest` и проверяет подпись в реестре. В профиле с прямым доступом к реестру передайте выданный `IMAGE_REF` в декларацию. В Kind опубликуйте в `IMAGE_REPOSITORY=REGISTRY:PORT/iori/imports/notes-ci` разрешённого реестра сборки. В консоли `admin` передайте `IMAGE_REF` в `image import --source IMAGE_REF -o json`, затем используйте поле `image` из ответа для [всех трёх этапов Notes](cli.md#свой-образ-notes-из-git-или-oci). Для профиля `trusted-build` дополнительно требуется аттестация происхождения. Токен приложения, пароль PostgreSQL и CA для работы приложения понадобятся при запуске. [Автоопределение Go в Railpack](https://railpack.com/languages/golang) · [Проверка подписи Cosign](https://docs.sigstore.dev/cosign/verifying/verify/)

По умолчанию сборщик подписывает digest ключом издателя и проверяет подпись тем же закреплённым открытым ключом, который получает Kyverno. Для площадки с собственным контуром Sigstore задайте оба пути `IORI_IMAGE_SIGNING_CONFIG` и `IORI_IMAGE_TRUSTED_ROOT`. Эта пара добавляет проверки площадки при подписи и проверке опубликованного артефакта. [Настройка собственного контура Sigstore](https://docs.sigstore.dev/cosign/system_config/custom_components/)

Для `trusted-build` подготовьте Statement v1 с SLSA provenance v1 в доверенном шаге сборки. Передайте шагу публикации два файла через `IORI_IMAGE_BUILD_STATEMENT` и `IORI_IMAGE_BUILD_POLICY`. В JSON политики укажите `version: 1`, `sourceUri`, `builderId`, `buildType` и утверждённый объект `externalParameters`. Statement должен содержать единственный subject с именем `registry/repository` и SHA-256 образа, а запись этого источника должна содержать точный Git commit сборки. Значения политики владелец площадки задаёт независимо от Statement.

Запустите ту же команду публикации с `IORI_IMAGE_ADMISSION_PROFILE=trusted-build`. Установите Cosign `v3.1.6` и ORAS `v1.4.0` в контуре сборки и настройте доступ к реестру с OCI 1.1 Referrers API. После сверки параметров скрипт подписывает подготовленный Statement и прикрепляет отдельный Sigstore bundle к тому же digest. Он выдаёт `IMAGE_REF` после чтения bundle из реестра и проверки подписи доверенным открытым ключом. Без указания профиля действует базовый режим с подписью точного digest. [Допуск образов в Kyverno](../../deploy/kyverno-admission/README.md) · [ORAS attach](https://oras.land/docs/commands/oras_attach/)

### Приватный GitHub-репозиторий и запуск по push

Сейчас скрипт собирает точный commit SHA из уже доступной локальной Git-копии. Для ранней проверки приватного репозитория загрузите его в CI клиента штатным способом и выполните те же шаги сборки и публикации. Описанная ниже GitHub App-интеграция нужна для автоматического запуска сборки с площадки.

1. Пользователь с правом настройки приложения в Kaname подключает источник. В GitHub он устанавливает GitHub App с правом `Contents: read` и выбирает конкретный репозиторий. Площадка подтверждает право пользователя связать эту установку со своим приложением, затем сохраняет `installationId`, неизменяемый `repositoryId`, разрешённую ветку и целевое окружение. [Установка GitHub App](https://docs.github.com/en/apps/using-github-apps/installing-a-github-app-from-a-third-party)
2. Webhook принимает внешний сборочный контур. Он проверяет HMAC тела запроса, сверяет установку, репозиторий и ветку с активной связью, исключает событие удаления ветки и записывает событие в долговечную очередь. Повторная доставка одного `X-GitHub-Delivery` сохраняет единственную попытку. Явный повтор сборки имеет свой ID. [Проверка подписи хуков GitHub](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries) · [Поля GitHub webhook](https://docs.github.com/en/webhooks/webhook-events-and-payloads)
3. Доверенный загрузчик получает installation token перед Git-загрузкой. Он передаёт один ID в `repository_ids` и запрашивает право чтения исходников. Токен GitHub действует до часа. Ключ GitHub App хранится в OpenBao и доступен только службе выпуска токенов. Токен используется в шаге загрузки. Dockerfile и BuildKit получают дерево точного SHA без Git-учётных данных. [Выпуск installation token](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
4. Сборщик публикует и подписывает образ. При включённом автодеплое он подаёт декларацию с готовым digest через обычную операцию Iori под узко выданными Kaname правами на это приложение и окружение. Перед публикацией декларации он заново проверяет действующую связь и актуальный commit ветки. При удалении доступа в GitHub, отзыве разрешения на деплой или отсутствии точного SHA попытка завершается с понятной причиной. Активная ревизия сохраняется.

При приёмке подтвердите приватную загрузку выбранного репозитория, отказ для соседнего репозитория и поддельного хука, повтор одной доставки, отзыв установки до загрузки, отсутствие Git-токена в контексте и логах, а также два быстрых push, собравшихся в обратном порядке.

### Сборка на площадке с PSS Restricted

При запуске сборочного клиента как Kubernetes Job назначьте его namespace политику Pod Security Admission `enforce=restricted`. Контейнер клиента работает с непривилегированным UID, `allowPrivilegeEscalation: false`, удалёнными capabilities и `seccompProfile.type: RuntimeDefault`. Временные файлы хранятся в ограниченном `emptyDir`. Автомонтирование токена Kubernetes выключено. Клиент отправляет контекст выделенному BuildKit по mTLS и принимает OCI-архив. [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted) · [mTLS для BuildKit](https://github.com/moby/buildkit#expose-buildkit-as-a-tcp-service)

Команды из Dockerfile и Railpack выполняются в отдельном сборочном контуре на одноразовых либо выделенных VM. У него отдельные сетевые правила и область кэша. Git-токен остаётся в шаге загрузки, а ключ подписи и права push доступны доверенному шагу публикации. Штатный Kubernetes-манифест rootless BuildKit использует `Unconfined` для seccomp и AppArmor и ожидаемо отклоняется политикой Restricted. [Rootless-манифест BuildKit](https://raw.githubusercontent.com/moby/buildkit/master/examples/kubernetes/deployment%2Bservice.rootless.yaml)

Скрипт в текущем пакете вызывает уже настроенный Buildx. Приёмка Kubernetes-профиля требует развернуть клиентский Job с включённым Restricted, подтвердить сборку по Dockerfile и через Railpack, а затем провести точный подписанный digest до admission пользовательского Pod.

### Клиентские логи сборки образа

В карточке приложения раздел «Сборки» показывает историю попыток и их вывод в реальном времени. CLI читает тот же журнал. Внешний сборщик создаёт ID попытки до загрузки исходников. В журнале видны запрошенная Git-версия, точный SHA после определения коммита, загрузка исходников, выбор Dockerfile или определение языка и команды запуска через Railpack, шаги BuildKit, проверка OCI, публикация и итог. Ошибка каждого этапа доступна по ID попытки даже при отсутствии digest или операции деплоя. Повтор одного SHA получает свой ID. После публикации сборщик сохраняет digest, а запись деплоя связывает ревизию с использованной попыткой. Сборщик может читать структурированный прогресс Buildx через `--progress=rawjson`. [Форматы прогресса Buildx](https://docs.docker.com/reference/cli/docker/buildx/build/#set-type-of-progress-output---progress)

Внешний сборщик отправляет в VictoriaLogs события `build` в tenant приложения. Служебная обвязка задаёт `accountId`, `applicationId`, `environmentId` при наличии окружения, ID попытки и порядковый номер события. Шлюз сам выбирает tenant и фильтр по попытке и проверяет права Kaname на приложение и указанное окружение при чтении истории и подписке. Действующая подписка прекращается при отзыве права. После обрыва клиент продолжает чтение по курсору, а пропущенный или обрезанный вывод обозначается явно. Статус попытки хранится у сборщика отдельно от потока. При потере worker или сбое доставки пользователь видит соответствующий статус и доступную часть вывода. Iori отдаёт относящиеся к деплою данные через API, а внешним сборщиком управляет его собственный сервис. [Изоляция чтения в VictoriaLogs](../../deploy/envoy-gateway/README.md#логи-приложения-в-victorialogs) · [История и live tail в VictoriaLogs](https://docs.victoriametrics.com/victorialogs/querying/#http-api)

Если попытка привязана к окружению, шлюз в том числе при открытии прямой ссылки проверяет право чтения её логов в этом окружении. Для попытки без окружения проверка выполняется на уровне приложения. При продолжении просмотра шлюз узнаёт повторы по ID попытки и номеру события, а курсор учитывает фактическую выдачу событий клиенту. Если строка с меньшим номером дошла до хранилища позже, клиент всё равно получает её при продолжении чтения. При восстановлении из карточки ревизии ID попытки берётся из сохранённой связи с ревизией, поскольку один digest может быть результатом нескольких сборок.

Вывод проекта показывается как обычный текст с ограничением размера строк и журнала. Учётные данные Git и registry остаются в служебных шагах загрузки и публикации. Сборочный процесс получает только свои явно разрешённые входы, а runtime-секреты OpenBao поступают при запуске приложения. В клиентский журнал служебных шагов попадают только разрешённые поля диагностики. Внутренние адреса registry, токены и служебные трассировки исключаются до записи в клиентское хранилище.

При приёмке проверить журнал в UI и CLI для успешной сборки и отказов Git, Railpack, BuildKit и публикации. Проверить потерю worker, разрыв подписки и продолжение чтения, две попытки одного SHA, изоляцию между аккаунтами, приложениями и окружениями, отзыв права у открытой подписки и обработку вывода с управляющими символами. Контрольный запуск должен подтвердить отсутствие служебных учётных данных в клиентском потоке и хранилище. Сейчас сценарий сборки выводит прогресс в stderr и создаёт `receipt.json` после проверки OCI. Клиентские история, подписка и доставка в VictoriaLogs остаются в плане. [Как сохранить журнал текущего сборщика](README.md#2-подготовьте-образ-конфиг-и-секрет)

## Оформить и подключить PostgreSQL

Для PostgreSQL выбран CloudNativePG `v1.31.0`. Он поддерживает декларативные `Cluster`, `Database` и `DatabaseRole`, стабильный endpoint записи, failover, TLS, PgBouncer и восстановление через резервные копии и WAL. Альтернатива Percona также поддерживает failover и PITR с pgBackRest. Для этого сценария решающими стали декларативные роли и БД в CNPG и понятные отдельные профили подключения. [Релиз CNPG](https://github.com/cloudnative-pg/cloudnative-pg/releases/tag/v1.31.0) · [Документация CNPG](https://cloudnative-pg.io/docs/1.31/) · [Percona PostgreSQL Operator](https://docs.percona.com/percona-operator-for-postgresql/latest/features.html)

### Порядок действий в консоли admin

Выполните [вход и регистрацию окружения](cli.md#работа-через-iori-admin-0). Выберите пустое назначенное окружение. Подставьте его ID, ID приложения и полученную через `image import` ссылку `PUBLISHED_IMAGE` с digest. Для первой проверки используется Alpine с `/bin/sleep`. Завершите ввод файла отдельной точкой.

```text
put order.yaml
schemaVersion: "2"
databaseRequests:
  - id: notes-db
    class: postgres-small
components:
  - componentId: app
    kind: worker
    replicas: 1
    image: PUBLISHED_IMAGE
    command: {values: ["/bin/sleep"]}
    args: {values: ["3600"]}
.
spec validate --env ENV_ID --spec order.yaml
apply env/ENV_ID -f order.yaml --if-empty --intent-file order.intent.json
get databases --env env/ENV_ID
```

Продолжайте только при `valid: true` и успешной записи. Сохраните номер ревизии как `ORDER_REVISION`. В результате `get` найдите строку с `REQUEST ID` равным `notes-db` и классом `postgres-small`. Скопируйте `SOURCE ID` целиком, включая префикс `db-`. Для добавления заявки Kaname проверяет право `requestdatabase` именно на это окружение. Сохраняйте все принятые заявки при каждой замене декларации.

```text
describe database/SOURCE_ID --env env/ENV_ID
wait --for=condition=Ready database/SOURCE_ID --env env/ENV_ID --timeout 15m
workload grant --app app/APP_ID --env env/ENV_ID --database database/SOURCE_ID
workload grant --app app/APP_ID --env env/ENV_ID --database database/SOURCE_ID --binding grant/BINDING_ID
```

Команды выполняйте по очереди. Дождитесь `Ready` и причины `PostgreSQLReady`. В случае задержки посмотрите `reason` и `nextAction` в `describe database/SOURCE_ID --env env/ENV_ID -o json`. При `Unknown` проверьте состояние назначения и повторите чтение. Не отправляйте новый заказ.

Первая команда `workload grant` регистрирует источник в Kaname и выдаёт право на него федеративной учётной записи приложения. Во второй подставьте полученный `bindingId`. Проверьте `ACTIVE`, тот же `serviceAccountId`, цель `iori.database` с вашим `SOURCE_ID` и ту же `databaseVersion`. Если сеанс прервался, [восстановите привязку](cli.md#доступ-приложения-к-postgresql) по сохранённому ID. При отсутствии версии остановитесь до подтверждения регистрации.

В полном файле приложения `bound.yaml` сохраните `databaseRequests`. В профиле Kind для доступа к БД используется компонент `app`. Добавьте к нему обе ссылки с одной подтверждённой версией.

```yaml
bindings:
  - kind: database
    ref: {id: SOURCE_ID, version: "DATABASE_VERSION"}
    key: dsn
    envName: DATABASE_URL
  - kind: database
    ref: {id: SOURCE_ID, version: "DATABASE_VERSION"}
    key: ca
    envName: DATABASE_CA
```

Замените проверочный worker на приложение, умеющее читать эти переменные. Введите весь файл через `put bound.yaml`. Передайте только идентификаторы и версии. Инжектор получает значения из OpenBao после проверки доступа в Kaname.

```text
spec validate --env ENV_ID --spec bound.yaml
apply env/ENV_ID -f bound.yaml --if-revision ORDER_REVISION --intent-file bound.intent.json
describe env/ENV_ID
get events --for env/ENV_ID -o wide
top env/ENV_ID --resources
```

Проверьте новую ревизию и состояние компонента. Самостоятельно проверьте запись и чтение данных через интерфейс своего приложения. Статус заказа подтверждает состояние PostgreSQL, а результат пользовательской операции зависит ещё и от схемы и прав приложения. Техническая роль приложения не получает права администратора базы.

### Серверный TLS в Kind

Для клиентского соединения с PostgreSQL используется общий корень OpenBao. Контроллер заказывает в `prt-cnpg` сертификат через namespaced Issuer `bao-iori-cnpg-tenant-server`. cert-manager выпускает серверный сертификат для одного имени `CLUSTER-rw.prt-cnpg.svc`. CNPG использует публичную цепочку из `iori-cnpg-server-ca` и свой Secret `CLUSTER-server-tls`. Пароль приложения и закрытые ключи отсутствуют в декларации. Клиент проверяет цепочку и имя сервиса с `sslmode=verify-full`.

## Подать значения и выполнить деплой

Подготовьте `CONFIG_VALUES` и `SECRET_VALUES` как защищённые JSON-файлы вне репозитория. Config содержит строковый ключ `marker`. Secret содержит случайный токен в `write_token`. Возьмите точные ID и версии из квитанций и дождитесь подтверждения регистрации.

```bash
iori config create --env "$ENV_ID" --name notes-config --values-file "$CONFIG_VALUES"
iori secret create --env "$ENV_ID" --name notes-writer --values-file "$SECRET_VALUES"
```

Пример [«Заметки»](../../examples/config-secret-postgres/README.md#миграция-из-образа-приложения) содержит отдельную команду `notes migrate` в образе приложения. Она подготавливает таблицу и индекс от имени краткосрочного миграционного логина. В рабочем процессе роль `iori_example_app` имеет только `SELECT` и `INSERT` на таблицу заметок. Перед запуском HTTP-компонента требуется успешное завершение миграции. Самостоятельный запуск через Kind пока требует подтверждения выдачи и отзыва миграционного доступа. Для отдельной базы разработки используйте локальный вариант из инструкции примера.

В копии `iori.yaml` укажите `IMAGE_REF` и точные ссылки. Для управляемого HTTPS в Kind сохраните один активный компонент `app` с типом `web` и без поля `route`. Параметры входящего HTTPS контроллер сверяет [через API](openbao-bootstrap-calls.md#когда-контроллер-https-меняет-openbao). `APP_MARKER` берёт `marker` из Config, `APP_WRITE_TOKEN` берёт `write_token` из Secret. Обе привязки базы используют одну опубликованную версию с ключами `dsn` и `ca`. Значения передаются процессу через штатный launcher.

```bash
iori spec validate --env "$ENV_ID" --spec iori.yaml
iori deploy --env "$ENV_ID" --spec iori.yaml --intent-file "$DEPLOY_INTENT" \
  --wait --timeout 10m
```

По адресу приложения вызовите `/readyz`. Анонимная запись в `/notes` должна быть отклонена. Вызовите `POST /notes` с токеном и прочитайте выданный ID через `GET /notes/{id}`. Проверьте метку Config в ответе. После перезапуска Pod повторите чтение того же ID. Сохранённая заметка подтверждает запись в PostgreSQL и её независимость от Pod. Подробные команды приведены в [README примера](../../examples/config-secret-postgres/README.md).
