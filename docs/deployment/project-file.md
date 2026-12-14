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
IMAGE_REF=$(scripts/publish-project-image.sh "$build_dir/image" "$example_commit" \
  "$IMAGE_REPOSITORY:$example_commit" "$IORI_BUILD_SIGNER" "$IORI_BUILD_PUBLIC_KEY")
```

Для CI тот же корень можно выбрать настройкой проекта сборки. Публикация использует Skopeo и Cosign. Задайте ссылку на ключ сборщика в `IORI_BUILD_SIGNER` и путь к доверенному открытому ключу в `IORI_BUILD_PUBLIC_KEY`. Ключ сборщика доступен шагу публикации. Публикация сверяет архив с квитанцией сборки, копирует образ с сохранением digest, подписывает точный `repository@digest` и проверяет подпись в реестре. Передайте выданный `IMAGE_REF` в декларацию. Для профиля `trusted-build` дополнительно требуется аттестация происхождения. Токен приложения, пароль PostgreSQL и CA для работы приложения понадобятся при запуске. [Автоопределение Go в Railpack](https://railpack.com/languages/golang) · [Проверка подписи Cosign](https://docs.sigstore.dev/cosign/verifying/verify/)

Для собственного контура Sigstore передайте сборщику `IORI_IMAGE_SIGNING_CONFIG` и `IORI_IMAGE_TRUSTED_ROOT` как пути к закреплённым конфигурации подписи и корню доверия площадки. Пара используется при подписи и повторной проверке. Настройте Kyverno на совместимый корень площадки и тот же ключ издателя. [Настройка собственного контура Sigstore](https://docs.sigstore.dev/cosign/system_config/custom_components/)

Для `trusted-build` подготовьте Statement v1 с SLSA provenance v1 в доверенном шаге сборки. Передайте шагу публикации два файла через `IORI_IMAGE_BUILD_STATEMENT` и `IORI_IMAGE_BUILD_POLICY`. В JSON политики укажите `version: 1`, `sourceUri`, `builderId`, `buildType` и утверждённый объект `externalParameters`. Statement должен содержать единственный subject с именем `registry/repository` и SHA-256 образа, а запись этого источника должна содержать точный Git commit сборки. Значения политики владелец площадки задаёт независимо от Statement.

Запустите ту же команду публикации с `IORI_IMAGE_ADMISSION_PROFILE=trusted-build` и обоими путями Sigstore. Установите Cosign `v3.1.6` и ORAS `v1.4.0` в контуре сборки и настройте доступ к реестру с OCI 1.1 Referrers API. После сверки параметров скрипт подписывает подготовленный Statement и прикрепляет один Sigstore bundle к тому же digest. Он выдаёт `IMAGE_REF` после чтения прикреплённого bundle из реестра и проверки его тем же открытым ключом и корнем доверия. Без указания профиля действует базовый режим с подписью точного digest. [Допуск образов в Kyverno](../../deploy/kyverno-admission/README.md) · [ORAS attach](https://oras.land/docs/commands/oras_attach/)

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
