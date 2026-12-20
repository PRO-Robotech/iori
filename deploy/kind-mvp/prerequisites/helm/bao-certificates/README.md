# Сертификаты OpenBao для Kind

## Родительские релизы Kind

В последовательности установки Kind Helm резервирует каталог CA в релизе `trust-manager` и объявляет Bundle в релизе OpenBao. Постоянный `openbao-platform-controller` публикует открытый каталог. Сертификаты компонентов объявляют родительские чарты CNPG, Zot, Envoy, Victoria, Kyverno, Kaname, издателя образов, Iori и самого OpenBao. [Порядок установки](../../../../../docs/deployment/openbao-kind.md#последовательность-установки) · [Каталог релизов](../../../../platform/installations.json) · [Общий шаблон выпуска](../../../../platform/shared/templates/certificates.yaml)

### Каталог и распространение доверия

В профиле `iori-database` в `prt-trust-manager/openbao-trust-source` ожидаются 29 публичных сертификатов с привязкой к UID ConfigMap и SHA-256 содержимого. Самоподписанный корень удостоверяет 26 промежуточных CA с отдельными ключами ECDSA P-256. Из них 24 выпускают системные сертификаты, `d5-binding-client` предназначен для клиентов подтверждённых заказов, а `operator-client` задаёт доверие для обслуживания. Два оставшихся сертификата каталога — самоподписанные якоря PostgreSQL. Каждый сохраняет ключ и subject своего промежуточного CA. CNPG получает якорь для проверки цепочки OpenSSL. У PostgreSQL Iori и Kaname отдельные издатели. Закрытые ключи CA остаются в OpenBao. [Подготовка PKI](../../../../../internal/kindidentity/bao_pki.go) · [Проверка цепочек](../../../../../internal/kindidentity/bao_verify.go)

Для `iori-database` 29 Bundle доставляют по одному сертификату в 71 целевую ConfigMap. Для `iori-base` ожидаются 28 Bundle и 65 целевых ConfigMap. У каждого Bundle есть целевая проекция в `prt-openbao`. Локальные копии определяются назначениями из инвентаря. В `prt-cnpg` профиль `iori-database` получает четыре локальные проекции, включая якорь PostgreSQL Iori. В `prt-observability` `trust-proxy-client` нужен для клиентского TLS. Запись целей trust-manager ограничена их именами. Типовое имя — `trust-<назначение>` с ключом `ca.crt`. [Селекторы Bundle](../../../../platform/openbao/templates/trust-bundles.yaml) · [Правила распределения](../../../../platform/shared/templates/_trust-manager.tpl)

### Почему число Bundle отличается от числа CA

Bundle определяет, какие открытые сертификаты попадут к получателям. В [trust-manager](https://cert-manager.io/docs/trust/trust-manager/) один Bundle может содержать несколько сертификатов. В профиле Kind получатель монтирует только нужных ему издателей. Например, доверие к ключу подписи образа не даёт этому ключу права удостоверять клиента PostgreSQL.

Число Bundle определяется ключами открытого каталога. Две самоподписанные формы PostgreSQL имеют отдельные проекции. В `iori-base` статические сертификаты используют 23 промежуточных CA. Профиль сохраняет `d5-binding-client` для выдачи по подтверждённым заказам и `operator-client` для обслуживания. `iori-database` добавляет `d5-lease-client` для выделенных клиентов аренды. [Роли базового профиля](files/iori-base.yaml) · [Роли выдачи](files/inventory.yaml)

| Проекция | Действующий потребитель |
|---|---|
| `trust-openbao-root` | Проверка происхождения сертификатов из каталога и подписывающих ключей. Проекция доступна в `prt-openbao`, `prt-iori`, `prt-kaname`, `prt-oci-publish` и `prt-zot`. |
| `trust-openbao-server` | TLS OpenBao для управляющих компонентов, Kaname, Iori и Envoy. По этому CA проверяется HTTPS `:8200` перед публикацией `prt-openbao/openbao-serving-ca`. |
| `trust-kaname-server` и `trust-kaname-login-edge` | Первый проверяет сервер Kaname, в том числе при чтении JWKS профилем OpenBao. Второй используется на слушателе Kaname для mTLS-входа шлюза с проверкой URI. |
| `trust-d5-binding-client` | Проверка клиентского сертификата конкретного заказа контроллером и прокси Iori. Bundle публикуется в `prt-openbao` и `prt-iori`. |
| `trust-zot-server` | Проверка Zot в Iori, контроллере издателя, его задачах копирования и Kyverno. Zot публикует доверие к своему endpoint для kubelet. |
| `trust-backend-servers` и `trust-application-publisher-client` | Издатель проверяет сервер Iori при чтении очереди импорта. API проверяет клиентский CA издателя и его URI. |
| `bao-certificates-trust` с ключом `kaname-postgres.ca.crt` | Единственное поле Bundle для совместимости с закреплённым чартом Kaname. Оно публикуется в `prt-kaname` и `prt-openbao` и содержит подписанный корнем CA PostgreSQL Kaname. |
| `trust-kaname-postgres-anchor`, `trust-iori-postgres-anchor` | Центральный контроллер проверяет оба самоподписанных якоря против соответствующих промежуточных CA и публикует `kaname-postgres-ca` и `iori-postgres-ca` с ключом `ca.crt` для CNPG. Клиенты PostgreSQL в Iori также читают собственный anchor напрямую. |
| `trust-kyverno-admission`, `trust-kyverno-cleanup` | Центральный контроллер подготавливает два именованных Secret Kyverno с публичным `tls.crt`. У webhook разные ключи выпуска. |

Корень подтверждает происхождение промежуточных CA. Для серверного TLS, клиентского mTLS, вебхуков, подписи и каждой базы используются закреплённые назначения. Слушатели mTLS сверяют CA разрешённой клиентской роли и URI, а PostgreSQL применяет правила входа по CN. Доверие к клиентам обслуживания ограничивается `operator-client`. [Подготовка CA для потребителей](../../../../../internal/kindidentity/consumer_ca.go)

### Выпуск и проверка сертификатов

Первый Vault Issuer подписывает `tls-openbao-server` через начальный TLS на `8215`. При переходе на рабочий TLS контроллер проверяет `GET /v1/sys/health` на `8200` с CA из `trust-openbao-server` и публикует неизменяемый `openbao-serving-ca`. Issuer `bao-managed-https-issuer-server` читает этот Secret через `caBundleSecretRef`. Чарты следующих релизов получают `caBundle` из проверенной проекции `trust-openbao-server`. cert-manager использует короткоживущий токен назначенного ServiceAccount для именованной роли подписи. Для Kubernetes-вебхуков cainjector доставляет CA по аннотации Certificate. [Сертификаты OpenBao](../../../../platform/openbao/templates/working-certificates.yaml) · [Сверка публичных проекций](../../../../platform/shared/templates/_public-trust.tpl)

В `prt-iori` профиль `iori-base` объявляет 34 сертификата. Две другие роли из [базового списка](files/iori-base.yaml) выпускаются в `prt-openbao` для сверки OAuth. Профиль `iori-database` добавляет в `prt-iori` 14 ролей и доводит число сертификатов до 48. По всем системным namespace ожидается 64 или 90 сертификатов соответственно. Пара вебхука trust-manager и сертификаты пользовательских ресурсов учитываются отдельно. В `prt-iori` имя Secret совпадает с `certificateName`. В других namespace имя задаётся через `secretName` или выводится из роли. Для ролей с `persistent` общий шаблон сохраняет ключ при перевыпуске. [Инвентарь Kind](../../../../../docs/deployment/kind-certificates.md) · [Выбор добавочных ролей](../../../../platform/shared/templates/_trust-manager.tpl)

Родительские релизы объявляют ожидаемые сертификаты. Чарты для OpenBao, Kaname, издателя и Iori резервируют ConfigMap для публикации открытых материалов. `openbao-platform-controller` сверяет актуальный `CertificateRequest`, публичный ключ CSR, SAN, назначения и цепочку, затем заполняет зарезервированные ConfigMap и подтверждает результат повторным чтением. Закрытые ключи остаются в TLS Secret потребителей. [Публикация публичных материалов](../../../../../internal/kindidentity/bao_verify.go) · [Цикл сверки](../../../../../cmd/iori-adapter/bao_controller.go)

Профиль V3 с `nativeJobs` и настроенной миграцией PostgreSQL отдельно добавляет `tls-iori-api-migration-approval-signer` от `iori-signing`. В изменении `a9829a91` закрытый ключ из этого Secret монтирует только основной контейнер API. Для проверки контроллер читает `iori-api-migration-approval.ed25519` из публичной проекции. [Назначения и монтирования](../../../../../docs/deployment/kind-certificates.md#v3-и-nativejobs)

| Certificate и Secret в `prt-iori` | CA | SAN |
|---|---|---|
| `tls-iori-gateway-server` | `backend-servers` | `iori-gateway.prt-iori.svc.cluster.local` |
| `tls-iori-gateway-to-kaname-client` | `kaname-internal` | `spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway` |
| `tls-iori-gateway-to-kaname-login-client` | `kaname-login-edge` | `spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway` |

В `prt-openbao` цикл `openbao-platform-controller` использует `tls-iori-oauth-bootstrap-to-kaname-client` с URI `spiffe://kaname.local/ns/prt-kaname/sa/kacho-bootstrap-seeder` для выпуска токена и `tls-iori-bootstrap-to-kaname-client` с URI `spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway` для регистрации OAuth. Чарт проецирует обе пары в основной контейнер контроллера. [Контракт публикации OAuth](../../../../../internal/apiconfig/gateway_bootstrap.go) · [Шаблон контроллера](../../../../platform/openbao/templates/platform-controller.yaml)

При импорте образа постоянный `application-publisher` в `prt-oci-publish` читает очередь на `iori-api.prt-iori.svc.cluster.local:18443`. Для mTLS он монтирует `tls-application-publisher-client` с URI `spiffe://iori-kind.local/owners/application-publication-client` и проверяет API по `trust-backend-servers`, DNS и URI `spiffe://iori-kind.local/owners/iori-api`. На стороне API тот же порт использует `tls-iori-api-server` и допускает только клиентский CA и URI издателя. [Шаблон издателя](../../../../platform/oci-publish/templates/publisher.yaml) · [Настройки TLS сервера](../../../../../internal/applicationpublish/owner.go)

Оба ключа подписи OCI находятся в `prt-oci-publish`. `tls-iori-launch-publisher-signer` выдаётся в Secret `tls-launch-publisher`, которым постоянный издатель подписывает launcher. `tls-iori-application-publisher-signer` выдаётся в Secret `tls-application-publisher` с отдельным постоянным ключом ECDSA P-256 для OCI-образов приложений. Его открытый ключ публикует контроллер OpenBao в `application-publisher-public/publisher-public.pem`. Квитанцию публикации launcher в `prt-zot/iori-launch-publisher` заполняет постоянный издатель. [Выпуск ключей](files/inventory.yaml) · [Задание импорта](../../../../../internal/applicationjob/template.go) · [Резерв квитанции Zot](../../../../platform/zot/templates/publish.yaml)

Для вебхука Victoria чарт создаёт `Certificate/tls-victoria-operator-webhook-server` с `Issuer/bao-victoria-webhook`. Оператор читает `Secret/iori-victoria-operator-validation`. Вебхук контроллера Iori использует `Secret/tls-iori-controller-admission-server`. Аннотация `cert-manager.io/inject-ca-from` указывает на `prt-iori/tls-iori-controller-admission-server`. [Шаблон вебхука Victoria](../../../../platform/observability/templates/victoria-webhook.yaml) · [Вебхук Iori](../../../../../docs/deployment/openbao-bootstrap-calls.md#как-kubernetes-вызывает-вебхук)

## Отдельный чарт `bao-certificates`

Этот каталог также сохраняет самостоятельный чарт для профиля с отдельными релизами `bao-certificates` в пространствах из [инвентаря](files/inventory.yaml). Он ожидает опубликованные `openbao-ca` и `openbao-pki` в `prt-openbao`. Первый экземпляр обслуживает сам OpenBao, остальные — потребителей. В этом режиме `bao-certificates-trust` — неизменяемая ConfigMap релиза, которая хранит `root.crt` и `<authority>.ca.crt` для источников из инвентаря. `kindZotTrust=true` относится к экземпляру в `prt-zot`. Профиль `iori-base` выбирается только при первой установке отдельного релиза Iori, а по умолчанию действует `full`. [Шаблон отдельного чарта](templates/certificates.yaml), [отдельный JWT-профиль](../openbao-jwt-bootstrap/README.md#отдельный-чарт-с-сертификатами-из-bao-certificates).
