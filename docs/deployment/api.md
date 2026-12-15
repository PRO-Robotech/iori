# Установка сервера Iori API

Установочный пакет включает образ `iori-api`. Подготовьте зависимости и отдельную учётную запись для init-контейнера `iori-migrate`. Он применяет миграции до старта API в том же Pod. Серверу выдайте PostgreSQL login с ролью `iori_runtime` и DSN с `sslmode=verify-full`. Первые соединения проверяют права роли, версии и контрольные суммы обязательных миграций. [Подготовка платформы](platform.md#2-зафиксировать-кандидата-и-подготовить-зависимости) · [Сборка и проверка пакета](platform.md#собрать-и-проверить-пакет-компонентов)

В production `iori-api` передаёт исходный JWT Kaname и подписанное доказательство операции защищённому маршруту по mTLS. Маршрут предъявляет Vault тот же JWT. До открытия доступа подтвердите D5/D6 на целевой установке. [Контракт Vault](../product/production/vault-contract.md#роли-и-удостоверения)

## Конфигурация процесса

`iori-api --config /var/run/iori/api/config.json` читает один JSON-профиль установки `version=1`. Передайте ссылки на защищённые файлы с абсолютными путями. Для Kubernetes поместите эти файлы в плоский каталог. Разделы профиля и формат описаны рядом с загрузчиками. [Общий профиль](../../internal/apiconfig/config.go) · [Kaname и ключи доказательств](../../internal/apiconfig/runtime.go) · [Профили площадки](../../internal/apiconfig/platform.go) · [Профиль Vault](../../internal/apiconfig/vault.go)

| Раздел | Что закрепить |
|---|---|
| `public`, `private`, `ops`, `shutdownTimeout` | `public.address` на `0.0.0.0:8443` с серверной TLS-парой. `private.address` на `0.0.0.0:9443` с отдельной серверной парой и CA контроллеров. `ops.address` на `0.0.0.0:8081` для проб kubelet. `shutdownTimeout` до `25s` оставляет запас в 30 секундах завершения Pod. Рендерер передаёт `--kubernetes`, чтобы процесс проверял профиль портов и время завершения перед запуском. |
| `database`, `preconditionKeys`, `cursorKeys`, `vaultDigestKeys` | DSN и отдельный CA базы. Для каждого из трёх назначений свои ключи. При замене активного ключа учитывайте проверку уже выпущенных предпосылок, курсоров и квитанций. |
| `runtime` | Точный issuer Kaname, разные аудитории публичного и приватного API, профили контроллеров, ключи регистрации и подписанного барьера. `runtime.kanameAuthorities` закрепляет дескриптор и mTLS-профиль регистрации. |
| `platform` | Для каждой зависимости закрепите endpoint, доверенный CA и разрешённую идентичность. Нужны владельцы WAL, OCI, маршрута, привязок БД, размещения, свидетельств исполнения и подтверждения профиля Vault. Для `protected-oauth` закрепите выделенную аудиторию того же issuer Kaname, параметры Vault и ключи доказательств. |

### Удостоверения контроллеров

Для первого запуска площадки без зарегистрированных контроллеров укажите `runtime.emptyControllerCatalog: true`. В `runtime.privateKaname` оставьте только отдельную аудиторию. Опустите `runtime.assignmentProof`, настройки переходов trusted-build, `platform.placement` и `platform.evidence`. Приватный mTLS-слушатель отклоняет запросы контроллеров до обращения к Kaname. Публичное чтение статуса использует Kaname и WAL. Новая ревизия без назначения возвращает `unassigned`, а текущее назначение из сохранённой истории остаётся в состоянии `fence_plan_changed` до проверки действующей схемы размещения. После регистрации контроллеров установите их удостоверения, размещение и источники доказательств в одном согласованном профиле.

Для предварительно зарегистрированных ключей передайте имена Secrets в `api.controllerEnrollmentSecrets` и перечислите их проекции по порядку в `runtime.controllerEnrollmentFiles`. Первый путь — `/var/run/iori/controller-enrollment/0.json`. API монтирует только `profile.json` и сверяет установку, issuer Kaname, приватную аудиторию, ServiceAccount и SPIFFE URI. Один профиль задаёт одновременно разрешённый OAuth client ID и соответствие TLS-пира служебной учётке. Срок действия проверяется при допуске контроллера, а публичный контур может стартовать и с истёкшей регистрацией. Для этого способа опустите `runtime.controllerProfilesFile` и `runtime.privateKaname.serviceAccountClients`. Закрытый ключ из Secret монтируется только в контроллер.

### Пин нативных RPC Kaname

Доставьте `kaname-api.pb` в формате protobuf `FileDescriptorSet` с зависимостями из точной ревизии сборки владельца Kaname. Сверьте исходный SHA и SHA-256 дескриптора по доверенной записи выпуска Kaname. Укажите их в `runtime.kanameAuthorities` как `sourceRevision` (40 символов) и `descriptorSha256` (64 символа). `descriptorFile` указывает на `/var/run/iori/api/kaname-api.pb`. Для регистрации нужен унарный `kaname.cloud.iam.v1.InternalIAMService.CheckRegistration`.

Для production задайте `platform.vault.authMode: "protected-oauth"`. В `runtime.kanameAuthorities` оставьте только дескриптор и peer регистрации. Клиент и аудитория настраиваются в Kaname как обычные параметры OAuth. Настройки Vault и выпуска доказательств принадлежат внешнему контуру интеграции. [Граница Kaname](../product/production/kaname-adapter.md#d5-штатная-выдача-oauth-и-проверки-iam)

`registration` получает `address`, точный `peerUri` и mTLS-материалы `caFile`, `certificateFile`, `keyFile`. Отсутствующий пин, несовместимость дескриптора или неверный хеш останавливают слушатели. [Проверка дескриптора](../product/production/kaname-adapter.md#дескриптор-для-установленного-api)

### Прямой профиль Vault

В Kaname настройте обычную выдачу OAuth на зарегистрированного клиента и аудиторию. Для Vault настройте OAuth Resource Server и сопоставьте субъекта с Vault Identity. Для стендового OpenBao настройте JWT mount, inline-роль и точное соответствие entity alias по инструкции владельца проекции. Внешний провижионер Iori сверяет профиль и синхронизирует производные ACL. Доступ прикладных субъектов к значениям проходит только через защищённый маршрут. Маршрут проверяет отдельное доказательство операции до запроса к KV. Для поставляемой конфигурации нужен Vault Enterprise 2.2+, поскольку провижионер проверяет поле `authorization_details_claim` в конфигурации Vault. Профиль использует `optional_authorization_details=true`, поэтому Kaname выдаёт штатный JWT. [Границы прямого доступа](../product/production/vault-contract.md#роли-и-удостоверения) · [Настройка провижионера](platform.md#владелец-проекции-acl-vault) · [Vault OAuth Resource Server](https://developer.hashicorp.com/vault/api-docs/system/config-oauth-resource-server)

Для production задайте `platform.vault.authMode=protected-oauth`. `origin`, `namespace`, `kvMount` и `profileDigest` закрепляют авторитетный Vault. `protected.route.owner` задаёт отдельный origin, SPIFFE URI и mTLS-материалы защищённого маршрута. API передаёт туда Vault-аудиторный JWT в `Authorization`. Маршрут пересобирает точный запрос к Vault и предъявляет токен в `X-Vault-Token`. Vault OAuth Resource Server проверяет issuer, подпись, аудиторию и срок JWT, сопоставляет `sub` с Identity и активной записью Agent Registry и применяет проекцию ACL. [Vault OAuth Resource Server](https://developer.hashicorp.com/vault/ai/iam/concepts/oauth-profiles)

| Поле production-профиля | Значение |
|---|---|
| `protected.kaname` | Обычный профиль допуска Kaname для выделенной Vault-аудитории. Используйте тот же issuer установки, утверждённые клиентские идентификаторы, проверку токена и отдельный mTLS для обращения к Kaname. |
| `protected.clientBindings` | Явное отображение ID основного клиента Iori в разрешённый ID Vault-клиента. Для CI это проверенный идентификатор федеративного ключа. Оба JWT принадлежат одному типизированному субъекту и аккаунту. |
| `metadataKey`, `protected.proofAudience` | Ed25519-ключ Iori для подписи доказательства операции и аудитория защищённого маршрута. У маршрута закреплены соответствующий открытый ключ и та же аудитория. |
| `protected.bodyKeyId`, `protected.bodyKeyFile` | Идентификатор и защищённый файл с 32 байтами отдельного ключа HMAC для тела запроса. Закрепите те же ID и ключ в конфигурации маршрута. Все действующие и сохранённые ключи `vaultDigestKeys` используют другие байты. |
| `roleOwner.owner`, `roleKey`, `caller`, `protected.projectionAudience` | mTLS и отдельная подпись владельца проекции. `caller` совпадает со SPIFFE URI клиента read-back, `roleKey` закрепляет проверяющий ключ владельца. |

Клиент передаёт основной JWT в `Authorization`, а действующий JWT Vault-аудитории в `X-Iori-Vault-Authorization`. Второй заголовок нужен при CRUD-записи Secret и Config, при чтении значений и при проверке KV-ссылок в декларации. Для режима `protected-oauth` настройки `grant`, `exchangeAudience`, `jwtMount`, `caFile` на стороне API и параметры выдачи Vault token опускаются. CA авторитетного Vault хранится у защищённого маршрута. В `runtime.kanameAuthorities` достаточно регистрации с проверенным дескриптором. [CLI и удостоверения](cli.md#профиль-и-вход) · [Конфигурация API](../../internal/apiconfig/vault.go)

В `roleOwner.owner` закрепите `origin`, `peerUri` и `tls` владельца проекции. Iori вызывает `POST /v1/read-back-projection` и проверяет свидетельство. Ревизия и дайджест проекции связываются с отдельным доказательством запроса за пределами Kaname. [Интерфейс владельца проекции](../product/production/vault-adapter.md#интерфейс-владельца-проекции-vault)

До открытия production-доступа подтвердите на целевой установке выдачу от Kaname и ответ внешнего владельца проекции, отказ при отзыве и потере свежести на защищённом KV-маршруте, защиту тела записи, CAS и повторного предъявления. Доставку JWT и точной версии значения в Pod квалифицирует D6. [Живая приёмка D1–D6](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

### Экспериментальный gRPC-профиль Vault

Для воспроизведения стендовой проверки настройте `platform.vault.authMode=kaname-jwt`, пустой `jwtMount` и нулевые `tokenTtlSeconds` и `tokenExplicitMaxTtlSeconds`. Укажите точные `origin`, `namespace`, `kvMount`, доверенный `caFile` и утверждённый `profileDigest`. В `grant` закрепите issuer, выделенную аудиторию, `keyId` и RSA public key стендового издателя. `exchangeAudience` задаёт аудиторию JWS для этого адаптера. [Конфигурация экспериментального профиля](../../internal/apiconfig/vault.go)

`runtime.kanameAuthorities.vaultIssuerMethod` фиксирует совместимый стендовый унарный метод. В `vaultExchange` задайте адрес, `peerUri` и отдельное mTLS-удостоверение стендового издателя. URI клиента совпадает с `platform.vault.caller`. Этот издатель подписывает JWT с `authorization_details`, `projection_revision` и `projection_digest`. [Стендовый формат](../product/production/vault-adapter.md#утверждения-и-версия-формата)

### Лабораторный JWT login

Для стенда с Vault Community оставьте `authMode` пустым, укажите JWT auth mount и допустимые положительные TTL. В `runtime.kanameAuthorities.vaultExchange` закрепите адрес и mTLS-идентичность стендового издателя JWT. При пустом `vaultIssuerMethod` Iori вызывает у этого издателя тестовый метод `ExchangeVaultGrant`. `POST /v1/read-back-role` подтверждает роль, после чего Iori получает `auth.client_token` при входе в Vault. [Лабораторный профиль](../product/production/vault-adapter.md#лабораторный-jwt-login)

## Манифест Kubernetes

Опубликуйте проверенный OCI-образ в целевом реестре и сверьте digest. Подготовьте защищённый каталог `IORI_API_MATERIAL` с `config.json`, `kaname-api.pb` и файлами TLS, ключей, контроллеров и DSN. Создайте Secret с отдельным именем на каждую конфигурацию. Рендерер монтирует его только для чтения с группой `65532`. Создайте отдельный `iori-migrate-material` с ключами `dsn` и `ca.crt` для миграционной роли. Флаг `--migration-secret` позволяет указать версионированное имя. Для публичного и приватного входов отдельно укажите точные namespace и метки Pod, которым разрешён доступ. Повторите флаг для каждого разрешённого набора.

```bash
kubectl -n "$IORI_NAMESPACE" create secret generic "$IORI_API_SECRET" \
  --from-file="$IORI_API_MATERIAL" --dry-run=client -o json \
  | jq '.immutable = true' | kubectl create -f -

python3 scripts/render-release-components.py api --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_API_IMAGE_REPOSITORY" \
  --secret "$IORI_API_SECRET" --profile production-ha \
  --public-peer 'edge:app=iori-ingress' --private-peer 'controllers:app=iori-controller' \
  > "$IORI_API_MANIFEST"

jq '.items[] | select(.kind == "NetworkPolicy")' "$IORI_API_MANIFEST" | kubectl apply -f -
kubectl apply -f "$IORI_API_MANIFEST"
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-api
```

Манифест создаёт Deployment и сервисы `iori-api:443` для HTTPS и `iori-api-private:9443` для gRPC с mTLS. Закрепите сертификаты за именами, по которым клиенты обращаются к сервисам. Перед открытием входов подтвердите действие NetworkPolicy в используемом CNI, включая отказ из Pod без нужной метки. TLS должен доходить до процесса Iori. Для приватного канала сертификат и Kaname-удостоверение предъявляет контроллер. Служебный порт доступен для проб kubelet, Service для него отсутствует. Профиль `production-ha` устанавливает три API-реплики по умолчанию. Параметр `--replicas` принимает от 3 до 9. На каждую реплику выделяются 4 vCPU и 4 ГиБ памяти. Допуск планировщика требует распределения по трём доступным зонам с меткой `topology.kubernetes.io/zone`. PodDisruptionBudget допускает одну добровольную потерю реплики, а rolling update сохраняет действующие реплики и требует место для одной дополнительной. Для профиля `default` предусмотрены две реплики с запросами 100m CPU и 128 МиБ памяти.

Внешний edge разворачивается площадкой в трёх зонах с тремя репликами по 2 vCPU и 2 ГиБ. TLS до публичного ClusterIP и выбор разрешённых Pod остаются частью конфигурации установки. Перед замерами HA подтвердите на целевой площадке размещение и свободную ёмкость, физические копии PostgreSQL и региональный кворум WAL. [Эксплуатационный профиль](../product/production/implementation.md#5-целевой-профиль-нагрузки-и-slo)

Если нужен операторский интерфейс, настройте `maintenance.listen.address` на `127.0.0.1:10443`, отдельные TLS-материалы и узкий контур операций. `--with-maintenance` объявляет порт контейнера для доступа через разрешённый оператору port-forward к Pod. При пробросе сохраните проверку DNS-имени в сертификате API, mTLS и полномочия оператора. [Закрытие зависшего намерения Vault](platform.md#закрыть-зависшее-намерение-vault)

## Проверка установки

Сверьте digest запущенного контейнера с паспортом. На служебном входе проверьте `/livez` и `/readyz`, включая `mutationsReady`. На HTTPS потребуйте `401` с `WWW-Authenticate` без bearer, затем выполните штатное чтение под допущенным пользователем. На приватном gRPC проверьте отказ при отсутствии клиентского сертификата и отсутствие доступа к вызовам с одной лишь TLS-идентичностью. В положительном сценарии контроллер с обоими удостоверениями получает каноническое назначение. Операционная приёмка отдельно проверяет недоступность Kaname и PostgreSQL, переключение WAL, восстановление и отзыв полномочий. [Сценарии живой приёмки](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

Для изолированной проверки процесса передайте абсолютный путь к исполняемому `iori-api` той же редакции через `IORI_API_TEST_BINARY`. Скрипт поднимает временный PostgreSQL 18 с TLS на loopback. Он проверяет отказ запуска при неверном пине или mTLS-профиле, входы HTTPS и gRPC, отказ при недоступном WAL и завершение по `SIGTERM`. Дескриптор в этой проверке синтетический. Для проверки нужны OpenSSL, Python 3 и PostgreSQL 18 в `PG_BINDIR`.

```bash
IORI_API_TEST_BINARY="$IORI_API_BINARY" GOFLAGS=-race ./scripts/test-dl01.sh
```
