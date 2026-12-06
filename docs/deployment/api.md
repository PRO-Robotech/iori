# Установка сервера Iori API

Пакет v13 включает образ `iori-api`. Подготовьте полный набор зависимостей и примените миграции кандидата отдельной ролью. Серверу выдайте PostgreSQL login с ролью `iori_runtime` и DSN с `sslmode=verify-full`. Первые соединения проверяют права роли, версии и контрольные суммы обязательных миграций. [Подготовка платформы](platform.md#2-зафиксировать-кандидата-и-подготовить-зависимости) · [Сборка и проверка пакета](platform.md#собрать-и-проверить-пакет-компонентов)

В production `iori-api` предъявляет JWT Kaname напрямую для операций Secret и Config. До открытия доступа подтвердите D5/D6 на целевой установке. [Контракт Vault](../product/production/vault-contract.md#роли-и-удостоверения)

## Конфигурация процесса

`iori-api --config /var/run/iori/api/config.json` читает один JSON-профиль установки `version=1`. Передайте ссылки на защищённые файлы с абсолютными путями. Для Kubernetes поместите эти файлы в плоский каталог. Разделы профиля и формат описаны рядом с загрузчиками. [Общий профиль](../../internal/apiconfig/config.go) · [Kaname и ключи доказательств](../../internal/apiconfig/runtime.go) · [Профили площадки](../../internal/apiconfig/platform.go) · [Профиль Vault](../../internal/apiconfig/vault.go)

| Раздел | Что закрепить |
|---|---|
| `public`, `private`, `ops`, `shutdownTimeout` | `public.address` на `0.0.0.0:8443` с серверной TLS-парой. `private.address` на `0.0.0.0:9443` с отдельной серверной парой и CA контроллеров. `ops.address` на `0.0.0.0:8081` для проб kubelet. `shutdownTimeout` до `25s` оставляет запас в 30 секундах завершения Pod. Рендерер передаёт `--kubernetes`, чтобы процесс проверял профиль портов и время завершения перед запуском. |
| `database`, `preconditionKeys`, `cursorKeys`, `vaultDigestKeys` | DSN и отдельный CA базы. Для каждого из трёх назначений свои ключи. При замене активного ключа учитывайте проверку уже выпущенных предпосылок, курсоров и квитанций. |
| `runtime` | Точный issuer Kaname, разные аудитории публичного и приватного API, профили контроллеров, ключи регистрации и подписанного барьера. `runtime.kanameAuthorities` закрепляет дескриптор и два отдельных mTLS-профиля для регистрации и выдачи доступа к Vault. |
| `platform` | Для каждой зависимости закрепите endpoint, доверенный CA и разрешённую идентичность. Нужны владельцы WAL, OCI, маршрута, привязок БД, размещения, свидетельств исполнения и подтверждения профиля Vault. Для делегирования закрепите отдельные audience и issuer, пути установки Vault и ключи доказательств. |

### Пин нативных RPC Kaname

Доставьте `kaname-api.pb` в формате protobuf `FileDescriptorSet` с зависимостями из точной ревизии сборки владельца Kaname. Сверьте исходный SHA и SHA-256 дескриптора по доверенной записи выпуска Kaname. Укажите их в `runtime.kanameAuthorities` как `sourceRevision` (40 символов) и `descriptorSha256` (64 символа). `descriptorFile` указывает на `/var/run/iori/api/kaname-api.pb`. Для регистрации нужен унарный `kaname.cloud.iam.v1.InternalIAMService.CheckRegistration`.

Для запуска текущего gRPC-адаптера прямого профиля Vault укажите `runtime.kanameAuthorities.vaultIssuerMethod` с полным protobuf-именем совместимого штатного унарного метода Kaname. Сборка сверяет форму сообщений по доверенному дескриптору. Отсутствующий пин, несовместимость дескриптора или неверный хеш останавливают процесс до открытия слушателей. Это ограничение текущей сборки Iori. Если согласованный штатный выпуск JWT доступен через OAuth или имеет другой контракт сообщений, потребуется адаптер Iori для этого интерфейса. D5 проверяет свойства выдачи и допуска на живом KV. [Форма сообщений текущего адаптера](../product/production/kaname-adapter.md#дескриптор-для-установленного-api) · [Проверка запуска](../product/production/reviews.md#пин-метода-выпуска-jwt-kaname) · [Условия выпуска](../product/production/readiness.md#открытые-условия-полной-поставки)

`registration` и `vaultExchange` получают `address` в формате `host:port`, `peerUri` с точным SPIFFE URI сервера Kaname и `tls` с `caFile`, `certificateFile`, `keyFile`. Сертификат Kaname содержит и этот URI, и SAN для DNS-имени или IP из `address`. У каждого клиента своя пара и SPIFFE URI. Выдайте им узкие полномочия в Kaname на соответствующий RPC и область установки. URI клиента `vaultExchange` совпадает с `platform.vault.caller`. Эта идентичность защищает канал. Каждую выдачу Kaname проверяет от имени исходного субъекта по переданным токену и подписанным доказательствам. [Профили полномочий и выдача Vault](../product/production/kaname-adapter.md#d5-выдача-jwt-для-vault)

### Прямой профиль Vault

В `platform.vault` задайте `"authMode": "kaname-jwt"`, `"jwtMount": ""`, `"tokenTtlSeconds": 0` и `"tokenExplicitMaxTtlSeconds": 0`. Укажите точные `origin`, `namespace`, `kvMount`, доверенный `caFile` и утверждённый `profileDigest`. В `grant` закрепите `issuer`, выделенную `audience`, `keyId` и `publicKeyFile` с публичным RSA-ключом Kaname. `exchangeAudience` отдельно задаёт аудиторию подписанных входов издателя Kaname. [Конфигурация Vault](../../internal/apiconfig/vault.go)

Направьте `origin` на защищённый KV-маршрут, который принимает JWT Kaname в `X-Vault-Token` на каждом запросе. В Vault Enterprise 2.1+ для этого предусмотрен OAuth Resource Server. Профиль доверия проверяет issuer, подпись, аудиторию и срок JWT. Vault сопоставляет `sub` с настроенной Identity и активной записью Agent Registry и применяет проекцию прав Kaname. Прикладной запрос использует этот JWT напрямую и обходится без Vault login и `auth.client_token`. [Vault OAuth Resource Server](https://developer.hashicorp.com/vault/ai/iam/concepts/oauth-profiles)

Для текущего `iori-api` JWT прямого доступа подписывается Kaname с `alg=RS256`. Закрепите тот же `kid` и RSA-ключ в Iori и используйте `RS256` в профиле доверия Vault. Для ограничений операции сохраните обязательный `authorization_details`. На установленном KV-маршруте проверьте применение литерального `vault:path_access` вместе с ACL Kaname. [Проверка JWT в Iori](../../internal/vaultgrant/grant.go) · [Профиль Vault](https://developer.hashicorp.com/vault/api-docs/system/config-oauth-resource-server) · [Семантика RAR](https://developer.hashicorp.com/vault/ai/iam/concepts/rar)

В `roleOwner.owner` закрепите `origin`, `peerUri` и `tls` внешнего владельца проекции. Iori вызывает `POST /v1/read-back-projection`, проверяет свидетельство по `roleKey` и передаёт его Kaname вместе с метаданными, подписанными `metadataKey`. Kaname должен вернуть JWT с теми же `projection_revision` и `projection_digest` и точным ограничением KV. [Интерфейс владельца проекции](../product/production/kaname-adapter.md#интерфейс-владельца-проекции-vault)

До открытия production-доступа подтвердите на целевой установке выдачу от Kaname и ответ внешнего владельца проекции, отказ при отзыве и потере свежести на защищённом KV-маршруте, защиту тела записи, CAS и повторного предъявления. Доставку JWT и точной версии значения в Pod квалифицирует D6. [Живая приёмка D1–D6](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

### Лабораторный JWT login

Для стенда с Vault Community оставьте `authMode` пустым, укажите JWT auth mount и допустимые положительные TTL. При пустом `vaultIssuerMethod` этот профиль выбирает тестовый метод `ExchangeVaultGrant`. Iori вызывает `POST /v1/read-back-role` и получает `auth.client_token` при входе в Vault. [Лабораторный профиль](../product/production/kaname-adapter.md#лабораторный-jwt-login)

## Манифест Kubernetes

Опубликуйте проверенный OCI-образ в целевом реестре и сверьте digest. Подготовьте защищённый каталог `IORI_API_MATERIAL` с `config.json`, `kaname-api.pb` и файлами TLS, ключей, контроллеров и DSN. Создайте Secret с отдельным именем на каждую конфигурацию. Рендерер монтирует его только для чтения с группой `65532`. Для публичного и приватного входов отдельно укажите точные namespace и метки Pod, которым разрешён доступ. Повторите флаг для каждого разрешённого набора.

```bash
kubectl -n "$IORI_NAMESPACE" create secret generic "$IORI_API_SECRET" \
  --from-file="$IORI_API_MATERIAL" --dry-run=client -o json \
  | jq '.immutable = true' | kubectl create -f -

python3 scripts/render-release-components.py api --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_API_IMAGE_REPOSITORY" \
  --secret "$IORI_API_SECRET" \
  --public-peer 'edge:app=iori-ingress' --private-peer 'controllers:app=iori-controller' \
  > "$IORI_API_MANIFEST"

jq '.items[] | select(.kind == "NetworkPolicy")' "$IORI_API_MANIFEST" | kubectl apply -f -
kubectl apply -f "$IORI_API_MANIFEST"
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-api
```

Манифест создаёт Deployment и сервисы `iori-api:443` для HTTPS и `iori-api-private:9443` для gRPC с mTLS. Закрепите сертификаты за именами, по которым клиенты обращаются к сервисам. Перед открытием входов подтвердите действие NetworkPolicy в используемом CNI, включая отказ из Pod без нужной метки. TLS должен доходить до процесса Iori. Для приватного канала сертификат и Kaname-удостоверение предъявляет контроллер. Служебный порт доступен для проб kubelet, Service для него отсутствует. Лимиты контейнера в манифесте служат исходными значениями для приёмки нагрузки.

Если нужен операторский интерфейс, настройте `maintenance.listen.address` на `127.0.0.1:10443`, отдельные TLS-материалы и узкий контур операций. `--with-maintenance` объявляет порт контейнера для доступа через разрешённый оператору port-forward к Pod. При пробросе сохраните проверку DNS-имени в сертификате API, mTLS и полномочия оператора. [Закрытие зависшего намерения Vault](platform.md#закрыть-зависшее-намерение-vault)

## Проверка установки

Сверьте digest запущенного контейнера с паспортом. На служебном входе проверьте `/livez` и `/readyz`, включая `mutationsReady`. На HTTPS потребуйте `401` с `WWW-Authenticate` без bearer, затем выполните штатное чтение под допущенным пользователем. На приватном gRPC проверьте отказ при отсутствии клиентского сертификата и отсутствие доступа к вызовам с одной лишь TLS-идентичностью. В положительном сценарии контроллер с обоими удостоверениями получает каноническое назначение. Операционная приёмка отдельно проверяет недоступность Kaname и PostgreSQL, переключение WAL, восстановление и отзыв полномочий. [Сценарии живой приёмки](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

Для изолированной проверки процесса передайте абсолютный путь к исполняемому `iori-api` той же редакции через `IORI_API_TEST_BINARY`. Скрипт поднимает временный PostgreSQL 18 с TLS на loopback. Он проверяет отказ запуска при неверном пине или mTLS-профиле, входы HTTPS и gRPC, отказ при недоступном WAL и завершение по `SIGTERM`. Дескриптор в этой проверке синтетический. Для проверки нужны OpenSSL, Python 3 и PostgreSQL 18 в `PG_BINDIR`.

```bash
IORI_API_TEST_BINARY="$IORI_API_BINARY" GOFLAGS=-race ./scripts/test-dl01.sh
```
