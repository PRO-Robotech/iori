# `iori.yaml` и приложение с PostgreSQL

[`iori.yaml`](../../examples/config-secret-postgres/iori.yaml) лежит рядом с исходниками примера. Он описывает желаемое состояние одного Environment. CLI передаёт декларацию в `ValidateSpec` и `ReplaceSpec` по существующему JSON API. Образ закрепляется digest. В Git хранятся имена переменных, ссылки на точные версии и параметры запуска. Config, Secret и строка подключения доставляются из OpenBao в процесс под допуском его Kubernetes ServiceAccount. Исходники приложения определяют, как использовать эти значения.

Для первого запуска Notes на установленном Kind возьмите CLI из того же комплекта. Инструкция ведёт от регистрации нового пользователя через заказ PostgreSQL и миграцию до записи и чтения заметки по HTTPS. Файл `iori.yaml` показывает структуру рабочей ревизии после миграции. [Маршрут Notes в консоли `admin`](cli.md#notes-с-postgresql-из-консоли-admin)

## Как устроено у других платформ

| Платформа | Как приложение получает настройки и базу |
| --- | --- |
| Railway | Текущая декларация `.railway/railway.ts` описывает сервис и ресурс `postgres`. Приложение получает `DATABASE_URL` через ссылку на переменную ресурса. Секреты можно генерировать в платформе или оставить отдельному хранилищу. Прежние `railway.toml` и `railway.json` описывали сборку и запуск одного сервиса и выведены из применения для новых сервисов. [Infrastructure as Code](https://docs.railway.com/infrastructure-as-code/reference) · [Прежняя конфигурация](https://docs.railway.com/config-as-code) |
| Render | Blueprint `render.yaml` связывает сервис и PostgreSQL через `fromDatabase`. Секрет можно передать отдельной переменной или runtime-файлом. [Blueprint](https://render.com/docs/blueprint-spec) · [Переменные и файлы](https://render.com/docs/configure-environment-variables) |
| Fly.io | Подключение Managed Postgres к приложению передаёт закрытый `DATABASE_URL`; приложение использует обычный клиент PostgreSQL. [Подключение Managed Postgres](https://fly.io/mpg/) |

Iori использует такие же явные связи через именованные привязки. Фиксация точной версии позволяет проверить, какие данные получил конкретный выпуск. Владелец может выпустить новую версию подключения после ротации. Новая привязка попадает в Pod при следующем применении декларации, а предыдущая ревизия сохраняет прежние координаты согласно политике удержания владельца.

## Собрать приложение из Git

Пример — отдельный Go-модуль в монорепозитории. Сборщику нужен корень этого модуля с [Dockerfile](../../examples/config-secret-postgres/Dockerfile). Образ запускает `/iori-notes` под UID и GID 65532. Обычный запуск обслуживает HTTP. Job передаёт тому же файлу аргумент `migrate`. Из корня репозитория Iori можно получить его Git-дерево командой `git subtree split`. Укажите SHA коммита, где уже есть пример, и свой адрес `IMAGE_REPOSITORY`.

Для Kind возьмите адрес сборочного Zot из [входов установки](openbao-kind.md#входы-установки). Укажите его в настройках доверенного CI. Исполнителю CI нужен прямой доступ по HTTPS к этому адресу. В штатном профиле это шлюз Docker-сети стенда.

```bash
IMAGE_REPOSITORY="$IORI_BOOTSTRAP_REGISTRY/iori/imports/notes-ci"
```

Соберите образ в шаге без прав публикации. Передайте каталог `image` с `image.oci.tar` и `receipt.json` в доверенный шаг публикации вместе с SHA поддерева.

```bash
set -euo pipefail
build_dir=$(mktemp -d)
example_commit=$(git subtree split --prefix examples/config-secret-postgres "$IORI_SOURCE_SHA")
scripts/build-project-image.sh "$PWD" "$example_commit" \
  "$IMAGE_REPOSITORY:$example_commit" "$build_dir/image"
```

Для записи в [сборочный Zot](../../deploy/kind-mvp/prerequisites/README.md) cert-manager выпускает клиентский сертификат `tls-iori-build-to-zot-client` с CN `iori-build`. Передайте только в доверенный шаг публикации том для чтения с тремя файлами. Пример использует точку монтирования `/run/iori/registry-tls`.

| Файл | Что проецирует CI |
| --- | --- |
| `ca.crt` | Открытый CA сервера Zot `iori-staging-ca` из входов установки |
| `client.cert` | `tls.crt` из `iori-build-client` в `prt-iori-release` |
| `client.key` | `tls.key` из того же источника |

Для проверки сервера нужен его собственный корень доверия. Клиентский сертификат выпускает отдельный CA. Не передавайте сборочному шагу доступ к этому тому, ключу подписи и токену Kubernetes. Для внешнего реестра с обычным TLS оставьте обе переменные `IORI_BUILD_REGISTRY_*` незаданными.

Правила сети для шага публикации должны разрешать обращение к реестру только на указанный адрес и порт. Используйте прямой HTTPS-вход Zot с выделенным CA. Отключите зеркала, перенаправления и внешнюю службу входа в профиле клиента. Указывайте адрес реестра без схемы и пути. Клиентский сертификат даёт право записи в Zot. Подпись образа создаёт отдельный ключ `IORI_BUILD_SIGNER`.

```bash
set -euo pipefail
export IORI_BUILD_REGISTRY_AUTHORITY="$IORI_BOOTSTRAP_REGISTRY"
export IORI_BUILD_REGISTRY_TLS_DIR=/run/iori/registry-tls
IMAGE_REF=$(scripts/publish-project-image.sh "$build_dir/image" "$example_commit" \
  "$IMAGE_REPOSITORY:$example_commit" "$IORI_BUILD_SIGNER" "$IORI_BUILD_PUBLIC_KEY")
printf '%s\n' "$IMAGE_REF"
```

Для CI тот же корень можно выбрать настройкой проекта сборки. Публикация использует Skopeo и Cosign. Задайте ссылку на ключ сборщика в `IORI_BUILD_SIGNER` и путь к доверенному открытому ключу в `IORI_BUILD_PUBLIC_KEY`. Ключ сборщика доступен шагу публикации. Публикация сверяет архив с квитанцией сборки, копирует образ с сохранением digest, подписывает точный `repository@digest` и проверяет подпись в реестре. Для профиля `trusted-build` дополнительно требуется аттестация происхождения. [Автоопределение Go в Railpack](https://railpack.com/languages/golang) · [Проверка подписи Cosign](https://docs.sigstore.dev/cosign/verifying/verify/)

Ожидайте ссылку вида `172.18.0.1:30555/iori/imports/notes-ci@sha256:…`. Сверьте digest с полем `digest` в `receipt.json` и сохраните оба SHA Git. При несовпадении `IORI_BUILD_REGISTRY_AUTHORITY` с адресом и портом из `IMAGE_REPOSITORY` проверьте входы шага публикации. Для Kind нужен одиночный OCI-манифест Linux/amd64. После выбора приложения в `admin` подставьте `IMAGE_REF` из CI в `image import --source IMAGE_REF -o json`. Если OCI уже опубликован, начните с импорта его ссылки по digest. Передайте поле `image` из ответа как `--image` на всех трёх этапах Notes, начиная с `order` в пустом окружении. [Входы установки Kind](openbao-kind.md#входы-установки) · [Свой образ Notes в консоли `admin`](cli.md#свой-образ-notes-из-git-или-oci)

Профиль с прямым доступом к реестру принимает `IMAGE_REF` из CI в декларации. Токен приложения, пароль PostgreSQL и CA предоставляются при запуске.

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

### Проверка заказа PostgreSQL с Alpine

Для диагностики заказа PostgreSQL используйте отдельное пустое назначенное окружение, например `db-check`. Войдите в `admin` и импортируйте Alpine в выбранное приложение. Подставьте ID окружения, ID приложения и ссылку `PUBLISHED_IMAGE` из ответа `image import`. Завершите ввод файла отдельной точкой. [Вход через `admin`](cli.md#работа-через-iori-admin-0) · [Образ Alpine для worker](cli.md#первый-запуск-worker-в-kind)

```text
put postgres-check.yaml
schemaVersion: "2"
databaseRequests:
  - id: db-check
    class: postgres-small
components:
  - componentId: app
    kind: worker
    replicas: 1
    image: PUBLISHED_IMAGE
    command: {values: ["/bin/sleep"]}
    args: {values: ["3600"]}
.
spec validate --env ENV_ID --spec postgres-check.yaml
apply env/ENV_ID -f postgres-check.yaml --if-empty --intent-file postgres-check.intent.json
get databases --env env/ENV_ID
```

Продолжайте только при `valid: true` и успешной записи. Сохраните номер ревизии как `ORDER_REVISION`. В результате `get` найдите строку с `REQUEST ID` равным `db-check` и классом `postgres-small`. Скопируйте `SOURCE ID` целиком, включая префикс `db-`. Для добавления заявки Kaname проверяет право `requestdatabase` именно на это окружение. Сохраняйте все принятые заявки при каждой замене декларации.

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

## Рабочая декларация Notes

Для Notes сохраните заказ, созданный на этапе `order` инструкции CLI. После успешного завершения Job миграции перейдите к этапу `application` в исходном окружении. Генератор сохраняет заявку PostgreSQL и закрепляет версии Config, Secret и обеих привязок базы. Компонент `app` типа `web` получает управляемый HTTPS в Kind при отсутствии поля `route`. [Деплой Notes и проверка по HTTPS](cli.md#notes-с-postgresql-из-консоли-admin)

Для изменения готовой ревизии начните со `spec export env/ENV_ID`. Сохраните заявку и четыре привязки, поменяйте нужное поле и примените декларацию с `--if-revision` экспортированной ревизии. После выкладки проверьте ту же заметку по сохранённому `noteRef`. [Проверка заметки из консоли](../../examples/config-secret-postgres/README.md#проверка-из-консоли-iori)
