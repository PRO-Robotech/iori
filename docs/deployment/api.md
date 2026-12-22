# Установка сервера Iori API

Для чистого Kind используйте [инструкцию из проверенного комплекта](openbao-kind.md#профиль-v78-и-граница-проверки). Закреплённый чарт Iori разворачивает API с остальными компонентами установки. Для Flux или Argo CD требуется проверка порядка установки зависимостей и Helm `lookup` на целевой площадке. Изменения ресурсов задаются в версии чарта и его параметрах. Сертификаты и рабочие материалы поступают через контроллеры платформы. [Исходный чарт Iori](../../deploy/iori/Chart.yaml)

Init-контейнер `iori-migrate` применяет миграции до старта API в том же Pod. У него отдельная роль PostgreSQL. Для сервера укажите базу `iori`, логин `iori_api` с ролью `iori_runtime` и DSN с `sslmode=verify-full`. Права и обязательные версии миграций с их контрольными суммами [сверяет WAL-контроллер](kubernetes-readback.md#доступ-api-к-postgresql). До появления его публикации API может принять пробу, но остаётся неготовым. [Шаблон API](../../deploy/iori/templates/api.yaml) · [Материалы PostgreSQL](../../deploy/iori/templates/_api-postgres.tpl)

В production `iori-api` передаёт исходный JWT Kaname и подписанное доказательство операции защищённому маршруту по mTLS. Маршрут предъявляет Vault тот же JWT. До открытия доступа подтвердите D5/D6 на целевой установке. [Контракт Vault](../product/production/vault-contract.md#роли-и-удостоверения)

## Что означает готовность

| Ответ `/readyz` | Что проверять |
| --- | --- |
| `503` и `not_ready` | Соединение API со своей базой, роль, применённые миграции и наличие свежего наблюдения WAL для текущего primary. |
| `200` и `mutationsReady=false` | Контроллер подтвердил primary. Реплика ещё не подтвердила сброс до позиции WAL, которую увидел API. Проверьте состояние потока и задержку реплики. |
| `200` и `mutationsReady=true` | Контроллер подтвердил primary и позицию WAL. У каждой операции остаётся собственное подтверждение долговечности. |

При запуске контроллер WAL начинает наблюдение самостоятельно. Перед публикацией он сверяет поколение допуска, primary и канал репликации. Срок наблюдения ограничен двумя секундами. Ошибка или смена поколения отзывает публикацию. `/readyz` читает этот результат по mTLS. Запрос не вызывает дополнительных проверок Kubernetes и не открывает транзакцию для проверки записи.

## Конфигурация процесса

`iori-api --config /var/run/iori/api/config.json` читает один JSON-профиль установки `version=1`. Пути к материалам абсолютны и относятся к файловым проекциям процесса. Профиль описывает входы API. Способ доставки этих материалов задаёт чарт. [Общий профиль](../../internal/apiconfig/config.go) · [Kaname и ключи доказательств](../../internal/apiconfig/runtime.go) · [Профили площадки](../../internal/apiconfig/platform.go) · [Профиль Vault](../../internal/apiconfig/vault.go)

| Раздел | Что закрепить |
|---|---|
| `public`, `private`, `ops`, `shutdownTimeout` | `public.address` на `0.0.0.0:8443` с серверной TLS-парой. `private.address` на `0.0.0.0:9443` с серверной парой и CA контроллеров. `ops.address` на `0.0.0.0:8081` для проб kubelet. `shutdownTimeout` до `25s` оставляет запас в 30 секундах завершения Pod. Чарт передаёт `--kubernetes`, чтобы процесс проверял профиль портов и время завершения перед запуском. |
| `database`, `preconditionKeys`, `cursorKeys`, `vaultDigestKeys` | DSN и отдельный CA базы. Для каждого из трёх назначений свои ключи. При замене активного ключа учитывайте проверку уже выпущенных предпосылок, курсоров и квитанций. |
| `runtime` | Точный issuer Kaname, разные аудитории публичного и приватного API, профили контроллеров, ключи регистрации и подписанного барьера. `runtime.kanameAuthorities` закрепляет дескриптор и mTLS-профиль регистрации. |
| `cliLogin` | `cliLogin.consoleEnabled: true` включает встроенную консоль на основном HTTPS origin. Она читает данные через публичный обработчик API в том же процессе с правами вошедшего пользователя Kaname. |
| `platform` | Для каждой зависимости закрепите endpoint, доверенный CA и разрешённую идентичность. Нужны владельцы WAL, OCI, маршрута, привязок БД, размещения, свидетельств исполнения и подтверждения профиля Vault. Для `protected-oauth` закрепите выделенную аудиторию того же issuer Kaname, параметры Vault и ключи доказательств. |

### Удостоверения контроллеров

Для первого запуска площадки без зарегистрированных контроллеров укажите `runtime.emptyControllerCatalog: true`. В `runtime.privateKaname` оставьте только отдельную аудиторию. Опустите `runtime.assignmentProof`, настройки переходов trusted-build, `platform.placement` и `platform.evidence`. Приватный mTLS-слушатель отклоняет запросы контроллеров до обращения к Kaname. Публичное чтение статуса использует Kaname и WAL. Новая ревизия без назначения возвращает `unassigned`, а текущее назначение из сохранённой истории остаётся в состоянии `fence_plan_changed` до проверки действующей схемы размещения. После регистрации контроллеров установите их удостоверения, размещение и источники доказательств в одном согласованном профиле.

Контракт предварительной регистрации использует `api.controllerEnrollmentSecrets` для ссылок на материалы, доставленные площадкой, и `runtime.controllerEnrollmentFiles` для упорядоченного списка файлов. Первый путь — `/var/run/iori/controller-enrollment/0.json`. API читает только `profile.json` и сверяет установку, issuer Kaname, приватную аудиторию, ServiceAccount и SPIFFE URI. Профиль связывает OAuth client ID с TLS-пиром служебной учётки. Срок действия проверяется при допуске контроллера. Этому способу соответствуют пустые `runtime.controllerProfilesFile` и `runtime.privateKaname.serviceAccountClients`. Закрытый ключ получает только контроллер. Для штатного профиля Kind действуют удостоверения и порядок выпуска из [runbook](openbao-kind.md#имена-и-границы-доступа).

### Пин нативных RPC Kaname

Профиль закрепляет `kaname-api.pb` в формате protobuf `FileDescriptorSet` с зависимостями из той же ревизии сборки Kaname. `runtime.kanameAuthorities` содержит `sourceRevision` (40 символов) и `descriptorSha256` (64 символа). `descriptorFile` указывает на `/var/run/iori/api/kaname-api.pb`. Для регистрации используется унарный `kaname.cloud.iam.v1.InternalIAMService.CheckRegistration`.

Для production задайте `platform.vault.authMode: "protected-oauth"`. В `runtime.kanameAuthorities` оставьте только дескриптор и peer регистрации. Клиент и аудитория настраиваются в Kaname как обычные параметры OAuth. Настройки Vault и выпуска доказательств принадлежат внешнему контуру интеграции. [Граница Kaname](../product/production/kaname-adapter.md#d5-штатная-выдача-oauth-и-проверки-iam)

`registration` получает `address`, точный `peerUri` и mTLS-материалы `caFile`, `certificateFile`, `keyFile`. Отсутствующий пин, несовместимость дескриптора или неверный хеш останавливают слушатели. [Проверка дескриптора](../product/production/kaname-adapter.md#дескриптор-для-установленного-api)

### Прямой профиль Vault

Kaname выдаёт обычный OAuth JWT зарегистрированному клиенту для точной аудитории. Защищённый маршрут проверяет доказательство операции до запроса к KV. Владельцы проекции синхронизируют производные ACL. Для Kind контур OpenBao и его параметры задаёт поставка из [runbook](openbao-kind.md#профиль-v78-и-граница-проверки). Внешний профиль Vault OAuth Resource Server — отдельный контракт площадки. В нём провижионер проверяет `authorization_details_claim`, а `optional_authorization_details=true` позволяет Kaname выдавать штатный JWT. [Границы прямого доступа](../product/production/vault-contract.md#роли-и-удостоверения) · [Владелец проекции](platform.md#владелец-проекции-acl-vault)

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

Этот профиль относится к изолированным проверкам интеграционного контракта. Путь установки Kind использует защищённый профиль OpenBao.

Для воспроизведения стендовой проверки настройте `platform.vault.authMode=kaname-jwt`, пустой `jwtMount` и нулевые `tokenTtlSeconds` и `tokenExplicitMaxTtlSeconds`. Укажите точные `origin`, `namespace`, `kvMount`, доверенный `caFile` и утверждённый `profileDigest`. В `grant` закрепите issuer, выделенную аудиторию, `keyId` и RSA public key стендового издателя. `exchangeAudience` задаёт аудиторию JWS для этого адаптера. [Конфигурация экспериментального профиля](../../internal/apiconfig/vault.go)

`runtime.kanameAuthorities.vaultIssuerMethod` фиксирует совместимый стендовый унарный метод. В `vaultExchange` задайте адрес, `peerUri` и отдельное mTLS-удостоверение стендового издателя. URI клиента совпадает с `platform.vault.caller`. Этот издатель подписывает JWT с `authorization_details`, `projection_revision` и `projection_digest`. [Стендовый формат](../product/production/vault-adapter.md#утверждения-и-версия-формата)

### Лабораторный JWT login

Это лабораторный контракт для Vault Community с пустым `authMode`, JWT auth mount и положительными TTL. `runtime.kanameAuthorities.vaultExchange` закрепляет адрес и mTLS-идентичность тестового издателя JWT. При пустом `vaultIssuerMethod` Iori вызывает `ExchangeVaultGrant`. `POST /v1/read-back-role` подтверждает роль, после чего Iori получает `auth.client_token` при входе в Vault. [Лабораторный профиль](../product/production/vault-adapter.md#лабораторный-jwt-login)

## Манифест Kubernetes

Чарт создаёт Deployment и отдельные входы `iori-api:443` для HTTPS и `iori-api-private:9443` для gRPC с mTLS. NetworkPolicy различают публичных и приватных клиентов. Контроллер на приватном входе предъявляет сертификат и Kaname-удостоверение. Служебный порт предназначен для проб kubelet. Мигратор получает DSN и CA из отдельной проекции. Параметры и образы берутся из комплекта одной ревизии. [Порядок установки](openbao-kind.md#профиль-v78-и-граница-проверки) · [Настройка входов API](../../deploy/iori/templates/api.yaml)

Три зоны отказа, свободная ёмкость для rolling update, физические копии PostgreSQL и независимый региональный WAL относятся к целевому профилю HA. Для него нужны отдельная поставка площадки и результаты проверки на этой площадке. [Эксплуатационный профиль](../product/production/implementation.md#5-целевой-профиль-нагрузки-и-slo)

Операторский вход `maintenance` имеет отдельные TLS-материалы и узкие полномочия. В Kind его подключает чарт для установленного контура операций. [Закрытие зависшего намерения Vault](platform.md#закрыть-зависшее-намерение-vault)

## Проверка установки

Сверьте digest запущенного контейнера с паспортом. На служебном входе проверьте `/livez` и `/readyz`, включая `mutationsReady`. На HTTPS потребуйте `401` с `WWW-Authenticate` без bearer, затем выполните штатное чтение под допущенным пользователем. На приватном gRPC проверьте отказ при отсутствии клиентского сертификата и отсутствие доступа к вызовам с одной лишь TLS-идентичностью. В положительном сценарии контроллер с обоими удостоверениями получает каноническое назначение. Операционная приёмка отдельно проверяет недоступность Kaname и PostgreSQL, переключение WAL, восстановление и отзыв полномочий. [Сценарии живой приёмки](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

Для изолированной проверки процесса передайте абсолютный путь к исполняемому `iori-api` той же редакции через `IORI_API_TEST_BINARY`. Скрипт поднимает временный PostgreSQL 18 с TLS на loopback. Он проверяет отказ запуска при неверном пине или mTLS-профиле, входы HTTPS и gRPC, отказ при недоступном WAL и завершение по `SIGTERM`. Дескриптор в этой проверке синтетический. Для проверки нужны OpenSSL, Python 3 и PostgreSQL 18 в `PG_BINDIR`.

```bash
IORI_API_TEST_BINARY="$IORI_API_BINARY" GOFLAGS=-race ./scripts/test-dl01.sh
```
