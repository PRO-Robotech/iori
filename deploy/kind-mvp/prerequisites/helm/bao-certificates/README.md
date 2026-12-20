# Сертификаты OpenBao для Kind

## Kind v60

[Последовательность установки Kind](../../../../../docs/deployment/openbao-kind.md#последовательность-установки) задаёт 11 родительских релизов Helm и точный образ адаптера. `iori-trust-manager` резервирует источник CA, `iori-openbao` публикует каталог и объявляет все Bundle. Сертификаты компонентов выпускаются в родительских чартах CNPG, Zot, Envoy, Victoria, Kyverno, Kaname, издателя образов и Iori. OpenBao заказывает рабочие сертификаты в собственном релизе. [Каталог релизов](../../../../platform/installations.json), общий шаблон выпуска (`deploy/platform/shared/templates/certificates.yaml`).

### Каталог и распространение доверия

В `prt-trust-manager/openbao-trust-source` OpenBao публикует 29 публичных сертификатов с привязкой к UID ConfigMap и SHA-256 содержимого. У каталога 27 разных открытых ключей. Корень самоподписан. Он подписывает 26 промежуточных CA на отдельных ключах ECDSA P-256. Из них 24 выпускают сертификаты компонентов. `d5-binding-client` служит для выпуска клиентских сертификатов подтверждённых заказов, а `operator-client` задаёт доверие к оператору обслуживания. Ещё два сертификата — самоподписанные якоря PostgreSQL. Каждый использует тот же ключ и subject, что и промежуточный CA своей базы. Рабочие сертификаты PostgreSQL выпускают соответствующие промежуточные CA. CNPG получает самоподписанный якорь для полной проверки цепочки OpenSSL. У Iori и Kaname разные ключи выпуска. В обеих базах роль репликации называется `streaming_replica`. Подписывающие ключи CA остаются в OpenBao. Код выпуска (`internal/kindidentity/bao_pki.go`), проверка цепочек (`internal/kindidentity/bao_verify.go`).

29 Bundle распределяют по одному сертификату в 66 целевых ConfigMap. Все 29 проекций доступны в `prt-openbao`. Дополнительные копии определяются назначениями из инвентаря. В `prt-cnpg` и `prt-observability` Helm читает центральные проекции. В остальных пространствах запись целей trust-manager ограничена именами. Типовое имя — `trust-<назначение>` с ключом `ca.crt`. Селекторы Bundle (`deploy/platform/openbao/templates/trust-bundles.yaml`), карта назначения (`deploy/platform/shared/templates/_trust-manager.tpl`).

### Почему число Bundle отличается от числа CA

Bundle определяет, какие открытые сертификаты попадут к получателям. В [trust-manager](https://cert-manager.io/docs/trust/trust-manager/) один Bundle может содержать несколько сертификатов. В профиле Kind получатель монтирует только нужных ему издателей. Например, доверие к ключу подписи образа не даёт этому ключу права удостоверять клиента PostgreSQL.

В ревизии `a93d5280` у 34 Bundle было 33 разных сертификата CA и 31 открытый ключ. `trust-kaname-postgres` и `bao-certificates-trust` доставляли один и тот же CA. Сейчас обеим целям его доставляет `bao-certificates-trust`. Базовый профиль включает промежуточный `d5-binding-client`. Роль подписи для него появляется после подтверждения заказа. Из базового профиля исключены `d5-lease-client`, `d5-reference-client`, `owner-control-client` и `plan-owner-client`. Сравнение относится к базовой конфигурации. Отдельный профиль `full` расширяет [список ролей Iori](files/iori-base.yaml).

| Проекция | Действующий потребитель |
|---|---|
| `trust-openbao-root` | Проверка происхождения сертификатов из каталога. Корень отдельно монтируют проверка сертификатов OpenBao, верификаторы Kaname, Iori и издателя, издатель заданий Iori и Zot. |
| `trust-openbao-server` | TLS OpenBao для управляющих компонентов, Kaname, Iori и Envoy. По этому CA проверяется HTTPS `:8200` перед публикацией `prt-openbao/openbao-serving-ca`. |
| `trust-kaname-server` и `trust-kaname-login-edge` | Первый проверяет сервер Kaname, в том числе при чтении JWKS профилем OpenBao. Второй используется на слушателе Kaname для mTLS-входа шлюза с проверкой URI. |
| `trust-d5-binding-client` | Проверка клиентского сертификата конкретного заказа контроллером и прокси Iori. Bundle публикуется в `prt-openbao` и `prt-iori`. |
| `trust-zot-server` | Проверка Zot в Iori, издателе образов и заданиях издателя. Kyverno использует тот же узкий CA при проверке образов. Zot публикует доверие к собственному endpoint для kubelet. |
| `trust-application-publisher-server` и `trust-application-publisher-client` | Iori проверяет HTTPS издателя. Издатель проверяет выделенный клиент Iori и его URI. |
| `bao-certificates-trust` с ключом `kaname-postgres.ca.crt` | Единственное поле Bundle для совместимости с закреплённым чартом Kaname. Оно публикуется в `prt-kaname` и `prt-openbao` и содержит подписанный корнем CA PostgreSQL Kaname. |
| `trust-kaname-postgres-anchor`, `trust-iori-postgres-anchor` | Центральный контроллер проверяет оба самоподписанных якоря против соответствующих промежуточных CA и публикует `kaname-postgres-ca` и `iori-postgres-ca` с ключом `ca.crt` для CNPG. Клиенты PostgreSQL в Iori также читают собственный anchor напрямую. |
| `trust-kyverno-admission`, `trust-kyverno-cleanup` | Центральный контроллер подготавливает два именованных Secret Kyverno с публичным `tls.crt`. У webhook разные ключи выпуска. |

Корень подтверждает происхождение промежуточных CA. Для серверного TLS, клиентского mTLS, вебхуков, подписи и каждой базы используются свои закреплённые назначения. Для `clientIssuers` нужен CA разрешённой клиентской роли, а слушатель дополнительно сверяет URI клиента. Доверие к клиентам обслуживания ограничивается `operator-client`. Подготовка CA для потребителей (`internal/kindidentity/consumer_ca.go`), публичные материалы заданий издателя (`internal/applicationjob/template.go`).

### Выпуск и проверка сертификатов

Первый Vault Issuer подписывает `tls-openbao-server` через начальный TLS на `8215`. При переходе на рабочий TLS контроллер проверяет `GET /v1/sys/health` на `8200` с CA из `trust-openbao-server` и публикует неизменяемый `openbao-serving-ca`. Issuer `bao-managed-https-issuer-server` наблюдает этот Secret через `caBundleSecretRef`. Чарты следующих релизов получают `caBundle` из проверенной проекции `trust-openbao-server`. cert-manager использует короткоживущий токен назначенного ServiceAccount для именованной роли подписи. Для Kubernetes-вебхуков cainjector доставляет CA по аннотации Certificate. Сертификаты OpenBao (`deploy/platform/openbao/templates/working-certificates.yaml`), проверка публичных проекций (`deploy/platform/shared/templates/_public-trust.tpl`).

Текущий профиль Iori (`deploy/platform/iori/values.yaml`) выбирает `iori-base` и 36 ролей из [инвентаря](files/inventory.yaml). Профиль `iori-database` добавляет 10 ролей для работы с PostgreSQL и выпускает 46 сертификатов. В профиле `full` 58 ролей, включая выделенных владельцев контроллера и PostgreSQL-клиента проверки проекции. Слушатель проверки проекции работает в `iori-proxy` во всех трёх профилях. В `prt-iori` имя Secret совпадает с `certificateName`. В других пространствах имя задаётся через `secretName` или выводится из роли. Суффиксы `-server`, `-client`, `-peer` и `-signer` обозначают серверный TLS, клиентский mTLS, двусторонний TLS и подпись соответственно. В общем шаблоне выпуска ключ обновляется при перевыпуске. Для ролей с `persistent` в инвентаре ключ сохраняется.

Проверки `bao-certificates-verify` читают открытые `tls.crt`, корень и промежуточный CA для каждой роли. В релизе OpenBao это установочный hook. В downstream-релизах Kaname, издателя и Iori это задания проверяемой публикации, которые учитывает `--wait-for-jobs` в инструкции стенда. Базовая проверка Iori сверяет SHA-256 списка ролей. Отпечатки и открытые ключи публикуются только после проверки цепочек и профилей сертификатов.

| Certificate и Secret в `prt-iori` | CA | SAN |
|---|---|---|
| `tls-iori-gateway-server` | `backend-servers` | `iori-gateway.prt-iori.svc.cluster.local` |
| `tls-iori-gateway-to-kaname-client` | `kaname-internal` | `spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway` |
| `tls-iori-gateway-to-kaname-login-client` | `kaname-login-edge` | `spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway` |

Выпуск OAuth-клиентов использует `tls-iori-oauth-bootstrap-to-kaname-client` с URI `spiffe://kaname.local/ns/prt-kaname/sa/kacho-bootstrap-seeder`. Сертификат `tls-iori-bootstrap-to-kaname-client` обслуживает другое соединение с собственным URI и правами.

Издатель в `prt-oci-publish` предъявляет `tls-application-publisher-server` на `application-publisher.prt-oci-publish.svc.cluster.local`. Сертификат `tls-iori-application-publisher-signer` выпускается в Secret `tls-application-publisher` на отдельном постоянном ключе ECDSA P-256. Задание публикует открытый ключ подписи в `application-publisher-public/publisher-public.pem`. Клиент `tls-iori-api-to-application-publisher-client` предъявляет `spiffe://iori-kind.local/owners/application-publication-client`. Чарт издателя (`deploy/platform/oci-publish/templates/publisher.yaml`).

Для вебхука Victoria чарт создаёт `Certificate/tls-victoria-operator-webhook-server` с `Issuer/bao-victoria-webhook`. Оператор читает `Secret/iori-victoria-operator-validation`. Его 27 правил формируются из CRD того же закреплённого архива. Вебхук контроллера Iori использует `Secret/tls-iori-controller-admission-server`. Аннотация `cert-manager.io/inject-ca-from` указывает на `prt-iori/tls-iori-controller-admission-server`. Вебхук Victoria (`deploy/platform/observability/templates/victoria-webhook.yaml`), [вебхук Iori](../../../../../docs/deployment/openbao-kind.md#вебхук-контроллера).

## Отдельный чарт `bao-certificates`

Этот каталог также сохраняет самостоятельный чарт для профиля с отдельными релизами `bao-certificates` в пространствах из [инвентаря](files/inventory.yaml). Он ожидает опубликованные `openbao-ca` и `openbao-pki` в `prt-openbao`. Первый экземпляр обслуживает сам OpenBao, остальные — потребителей. В этом режиме `bao-certificates-trust` — неизменяемая ConfigMap релиза, которая хранит `root.crt` и `<authority>.ca.crt` для источников из инвентаря. `kindZotTrust=true` относится к экземпляру в `prt-zot`. Профиль `iori-base` выбирается только при первой установке отдельного релиза Iori, а по умолчанию действует `full`. [Шаблон отдельного чарта](templates/certificates.yaml), [отдельный JWT-профиль](../openbao-jwt-bootstrap/README.md#отдельный-чарт-с-сертификатами-из-bao-certificates).
