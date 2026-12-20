# Сертификаты Iori и служб Kind

В [полной установке Kind с PostgreSQL](openbao-kind.md) до первого пользовательского заказа ожидаются **90 системных Certificate и 91 Issuer**. Один Issuer в `prt-cnpg` предназначен для будущих серверов PostgreSQL. Пару вебхука trust-manager проверяем отдельно.

| Namespace | Базовый профиль | С PostgreSQL |
|---|---:|---:|
| `prt-iori` | 37 | 51 |
| `prt-kaname` | 10 | 10 |
| `prt-cnpg` | 1 | 9 |
| `prt-openbao` | 4 | 8 |
| `prt-envoy` | 4 | 4 |
| `prt-kyverno` | 2 | 2 |
| `prt-observability` | 2 | 2 |
| `prt-oci-publish` | 2 | 2 |
| `prt-zot` | 2 | 2 |
| **Итого** | **64** | **90** |

В полном профиле 49 клиентских сертификатов, 24 серверных, три с обоими назначениями, 13 для подписи и один начальный CA. Из них 88 выпущены через 25 промежуточных центров OpenBao. Две начальные пары позволяют поднять сам OpenBao. Профиль добавляет 26 сертификатов независимо от количества заказов. Сертификаты созданных пользователем ресурсов учитываются отдельно.

При удалении окружения API Iori подписывает разрешение. Kaname подписывает подтверждение отзыва. Каждый закрытый ключ доступен только своей стороне. Оба профиля используют существующий промежуточный центр `iori-signing`.

[Проверка публичных данных](../../scripts/verify-kind-pki.py) сверяет подпись запроса, открытый ключ, CN, SAN, назначение выданного X.509 и цепочку доверия. У каждого из 90 сертификатов должен быть собственный ключ. Имя Secret берётся из `spec.secretName`. Доступ к закрытым ключам для этой проверки не требуется.

Для вызова [вебхука Iori](openbao-bootstrap-calls.md#как-kubernetes-вызывает-вебхук) Kubernetes проверяет серверный сертификат `tls-iori-controller-admission-server`. Cert-manager подставляет его CA во все записи обеих конфигураций вебхука. Клиентский ключ для этого соединения не выпускается.

## Как читать имена

В `prt-iori` базовый профиль выпускает **37 сертификатов**. У 34 пар есть ссылки из рабочих Pod или настроек CNPG. Ещё три нужны только для первичной регистрации OAuth и запуска проверки WAL. Каждый Secret называется так же, как Certificate. Две реплики API предъявляют `tls-iori-api-server` на четырёх слушателях, proxy предъявляет `tls-iori-proxy-server` на девяти. Две реплики прикладного API Gateway предъявляют `tls-iori-gateway-server` на порту `8443`.

| Что делает компонент | Кто предъявляет клиентский сертификат | Что предъявляет сервер |
|---|---|---|
| API обращается к Kaname | `tls-iori-api-to-kaname-client` | `tls-kaname-server` |
| API просит proxy подтвердить WAL | `tls-iori-api-to-proxy-client` | `tls-iori-proxy-server` |
| Proxy обращается к API | `tls-iori-proxy-to-api-client` | `tls-iori-api-server` |
| Контроллер обращается к proxy | `tls-iori-controller-to-proxy-client` | `tls-iori-proxy-server` |
| Envoy обращается к прикладному API Gateway | — | `tls-iori-gateway-server` |
| Прикладной API Gateway обращается к внутреннему API Kaname | `tls-iori-gateway-to-kaname-client` | `tls-kaname-server` |
| Прикладной API Gateway передаёт формы входа Kaname | `tls-iori-gateway-to-kaname-login-client` | `tls-kaname-server` |

Сертификат для внутреннего API Kaname подписывает CA `kaname-internal`. Его URI — `spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway`. Клиент для форм входа использует CA `kaname-login-edge` и сохраняет URI, который проверяет слушатель Kaname, `spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway`. Публичный CA для этого слушателя входит в `peerTrust` пространства `prt-kaname`.

`-peer` означает оба назначения TLS. `-signer` обозначает, что компонент подписывает данные. У `-ca` установлен признак центра сертификации. Для отдельных вызовов, HTTP-маршрутов и портов новые ключи не выпускаются. Отдельные удостоверения сохраняются там, где меняется роль PostgreSQL, субъект Kaname, политика OpenBao или назначение подписи.

## Кто отвечает за ключи и доступ

Имя читается со стороны предъявителя. `tls-iori-api-to-kaname-client` предъявляет API Iori, `tls-kaname-server` предъявляет Kaname. Для клиента указываем получателя, если от него зависит политика доступа. Новый порт или операция с теми же полномочиями используют уже выданную пару. Объединение допустимо, пока совпадают владелец закрытого ключа, проверяемый субъект, назначение и права. Например, выдавать приложению ключ репликации PostgreSQL или использовать ключ подписи данных для TLS нельзя.

| Материал | Кто создаёт и хранит | Кто получает и как проверяет |
|---|---|---|
| Первичный TLS OpenBao | cert-manager создаёт `tls-openbao-bootstrap-ca` и `tls-openbao-bootstrap-server` до инициализации OpenBao | Хук проверяет имя сервера и цепочку при первом обращении. Для рабочего сервера выпускается `tls-openbao-server`. |
| Доли Shamir | [Хук OpenBao](../../internal/kindidentity/shamir.go) после резервирования имени `openbao-shamir` один раз вызывает `sys/init`, сохраняет пять долей и после настройки фиксирует идентификатор хранилища | [postStart](../../deploy/kind-mvp/prerequisites/openbao-kind.yaml) при повторном старте сверяет исходный Secret и хранилище. Порог распечатывания равен трём. При потере долей повторный `sys/init` на существующем хранилище запрещён. |
| Базовые политики и роли | Инициализатор OpenBao устанавливает KV v2, обязательный CAS, PKI, политики и Kubernetes auth. После первичной настройки он отзывает начальный токен | [Контроллер в prt-openbao](../../deploy/kind-mvp/prerequisites/helm/bao-platform-controller/templates/controller.yaml) проверяет конфигурацию через Agent чтения. Отдельный Agent [восстанавливает отсутствующие роли](../../internal/kindidentity/bao_reconcile.go) по каталогу. У обоих один ServiceAccount и разные роли и аудитории. |
| Рабочие пары X.509 | cert-manager генерирует пару для Certificate. Issuer направляет запрос на подпись в OpenBao PKI. У Kaname и Iori один рабочий корень, промежуточные центры ограничивают области выдачи | Закрытый ключ попадает в Secret, указанный в `spec.secretName`. Получатель монтирует только нужные пары. Для проверки цепочки другому компоненту достаточно открытого CA. [Как работает выдача](https://cert-manager.io/docs/configuration/vault/) и [жизненный цикл Certificate](https://cert-manager.io/docs/usage/certificate/) |
| HMAC, шифрование сессий и другие симметричные ключи | Инициализатор создаёт значение в OpenBao KV v2 с условием `cas=0`. При повторном запуске используется уже записанная версия. [Каталог путей](../../internal/platformsecrets/catalog.go) разделяет, в частности, `prt-envoy/envoy-oidc/v1`, `prt-kaname/mail-codes/v1` и `prt-iori/cli-session/v1` | [Системные получатели](../../internal/kindidentity/bao_foundation.go) используют OpenBao Agent с отдельными ролями. Для HMAC один секрет нужен для расчёта и проверки кода. Для симметричного шифрования один ключ нужен для шифрования и расшифрования. Эти операции используют разные значения. |
| Secret и Config приложения | Значения имеют версии и выдаются с учётом привязки к ревизии приложения | Механизм доставки Iori проверяет полномочия Kaname, актуальную политику OpenBao и принадлежность Pod. В проверке `worker` опубликованная версия 2 не заменила закреплённую версию 1. |

**Граница доверия Kind.** Все пять долей доступны из одного Kubernetes Secret. Доступ к нему даёт достаточно материала для самостоятельного снятия печати. Порог 3 из 5 здесь не обеспечивает разделения полномочий между людьми. Значения долей и ключей не входят в чарт или values. Для промышленной площадки нужно отдельно проверить защиту etcd и резервных копий, доступ на чтение Secret и создание Pod в этом пространстве имён, а также утрату или компрометацию узла. Если требуется независимость от администратора кластера, распечатывание должно зависеть от внешней службы ключей либо раздельно хранимых долей. [Модель печати OpenBao](https://openbao.org/docs/concepts/seal/) и [защита Secret в Kubernetes](https://kubernetes.io/docs/concepts/security/secrets-good-practices/).

## Как повторить проверку

В каталоге отчёта выберите контекст уже установленного Kind. Нужны Python 3.11+, пакет `cryptography` с поддержкой `verify_directly_issued_by` и `not_valid_before_utc`, kubectl, чтение Certificate, Issuer, CertificateRequest, Bundle, ConfigMap, Service и Pod, а также право на перенаправление портов на loopback. Для сверки доверия к OpenBao дополнительно нужны права GET на публичный Secret, Role и RoleBinding с именем `openbao-serving-ca` в `prt-openbao`, а также на ClusterRole и ClusterRoleBinding с именем `openbao-public-ca-namespaces`. Чтение остальных Secret не требуется. Проверка не изменяет ресурсы.

```sh
python3 -IB scripts/test-verify-kind-pki.py
python3 -IB scripts/verify-kind-pki.py --context kind-iori-rollout
```

Проверка подключается к двум готовым репликам API, одной реплике proxy и двум репликам прикладного API Gateway. Она открывает 19 соединений TLS 1.3. Для шлюза проверяются порт `8443` и DNS-имя `iori-gateway.prt-iori.svc.cluster.local`. Для каждого слушателя тест проверяет DNS, цепочку до корня OpenBao и точное совпадение предъявленного сертификата с текущим ответом на запрос cert-manager. Клиентские права и доступ к данным проверяют отдельные [сценарии из Pod admin](openbao-kind.md#приёмка-из-pod-admin).

## Сертификат приложения

Для каждого web-компонента Iori вычисляет одно имя из идентификаторов установки, кластера, аккаунта, проекта, приложения, окружения и компонента. В профиле Kind адрес имеет вид `https://iori-web-<32 шестнадцатеричных знака>.prt-envoy.svc.cluster.local`. Это внутренний DNS-адрес кластера. Смена версии приложения сохраняет имя. Для сверки уже созданной пары к команде проверки добавьте `--managed-https-route ACCOUNT/PROJECT/APPLICATION/ENVIRONMENT` для каждого ожидаемого адреса. Неожиданные пары прерывают проверку.

Контроллер использует имеющееся удостоверение `tls-iori-controller-to-api-client` на приватном канале к владельцу Issuer. Сервер предъявляет `tls-iori-managed-https-issuer-server`. Перед записью обе стороны сверяют назначение или состояние объектов Kubernetes. Политика OpenBao в пространстве `iori-managed-https` разрешает подпись для одного имени. По запросу Certificate cert-manager создаёт закрытый ключ в пространстве приложения и отправляет в OpenBao запрос подписи. Контроллеру Iori запрещено чтение Secret. У вебхука при этом остаётся отдельный серверный сертификат, а аутентификацию обращений контроллера к Kubernetes выполняет API-сервер по токену ServiceAccount.

## Получатели базового профиля в prt-iori

Всего 27 клиентских, 5 серверных и 5 для подписи. Три нужны только при инициализации. Последний столбец показывает ServiceAccount и контейнер либо поле CNPG. `iori-migrate` входит в init-контейнеры обоих Pod API с `restartPolicy: Always`.

| Certificate и Secret | Роль | Потребители |
|---|---|---|
| `tls-iori-acl-controller-to-api-client` | Клиент | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-acl-controller-to-openbao-metadata-client` | Клиент | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-acl-controller-to-openbao-profile-client` | Клиент | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-acl-controller-to-postgres-client` | Клиент | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-acl-controller-to-proxy-client` | Клиент | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-api-route-signer` | Подпись | `iori-api/iori-api` |
| `tls-iori-api-server` | Сервер | `iori-api/iori-api` |
| `tls-iori-api-to-application-publisher-client` | Клиент | `iori-api/iori-api` |
| `tls-iori-api-to-kaname-client` | Клиент | `iori-api/iori-api` |
| `tls-iori-api-to-postgres-client` | Клиент | `iori-api/iori-api` |
| `tls-iori-api-to-proxy-client` | Клиент | `iori-api/iori-api` |
| `tls-iori-bootstrap-to-kaname-client` | Клиент | `iori-oauth-initializer/enroll` (только при инициализации) |
| `tls-iori-controller-admission-server` | Сервер | `iori-controller/iori-controller` |
| `tls-iori-controller-to-api-client` | Клиент | `iori-controller/iori-controller` |
| `tls-iori-controller-to-postgres-client` | Клиент | `iori-controller/iori-controller` |
| `tls-iori-controller-to-proxy-client` | Клиент | `iori-controller/iori-controller` |
| `tls-iori-controller-workload-signer` | Подпись | `iori-controller/iori-controller` |
| `tls-iori-environment-withdrawal-permit-signer` | Подпись разрешения на удаление | `iori-api/iori-api` |
| `tls-iori-gateway-server` | Сервер | `iori-gateway/iori-gateway` |
| `tls-iori-gateway-to-kaname-client` | Клиент | `iori-gateway/iori-gateway` |
| `tls-iori-gateway-to-kaname-login-client` | Клиент | `iori-gateway/iori-gateway` |
| `tls-iori-migrator-to-postgres-client` | Клиент | `iori-api/iori-migrate` |
| `tls-iori-oauth-bootstrap-to-kaname-client` | Клиент | `iori-oauth-initializer/enroll` (только при инициализации) |
| `tls-iori-postgres-replication-client` | Клиент | `CNPG/replicationTLSSecret`, `iori-proxy/genesis` (только открытый сертификат), `iori-proxy/iori-proxy` (только открытый сертификат) |
| `tls-iori-postgres-server` | Сервер | `CNPG/serverTLSSecret`, `iori-proxy/genesis` (только открытый сертификат), `iori-proxy/iori-proxy` (только открытый сертификат) |
| `tls-iori-proxy-delivery-signer` | Подпись | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-internal-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-server` | Сервер | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-api-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-kaname-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-openbao-metadata-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-openbao-profile-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-postgres-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-vault-projection-signer` | Подпись | `iori-proxy/iori-proxy` |
| `tls-iori-registration-to-kaname-client` | Клиент | `iori-api/iori-api` |
| `tls-iori-wal-genesis-to-postgres-client` | Клиент | `iori-proxy/genesis` (только при инициализации) |
| `tls-iori-wal-observer-to-postgres-client` | Клиент | `iori-proxy/genesis`, `iori-proxy/iori-proxy` |

У API клиент регистрации `tls-iori-registration-to-kaname-client` читает подтверждения от имени отдельного субъекта. Два клиента первичной настройки Kaname нужны для разных ролей входа и публикации OAuth. Удалён дублирующий Certificate `tls-kaname-bootstrap-seeder-client` из `prt-kaname`. Сертификат `tls-iori-oauth-bootstrap-to-kaname-client` в `prt-iori` обслуживает тот же субъект.

## Остальные службы базового профиля

Среди 64 системных сертификатов базового профиля 32 клиентских, 19 серверных, 3 с обоими назначениями, 9 для подписи и 1 CA. Для 62 рабочих сертификатов цепочки сходятся к единому корню OpenBao. Два объекта для первого старта в `prt-openbao` образуют отдельную начальную цепочку.

Вне `prt-iori` у 17 объектов имена Secret и Certificate различаются. Таблица перечисляет выходные Secret для проверки установленных потребителей.

| Namespace | Certificate | Роль | Secret |
|---|---|---|---|
| `prt-cnpg` | `tls-cnpg-webhook-server` | Сервер | `cnpg-webhook-cert` |
| `prt-envoy` | `tls-envoy-gateway-peer` | Клиент и сервер | `envoy-gateway` |
| `prt-envoy` | `tls-envoy-peer` | Клиент и сервер | `envoy` |
| `prt-envoy` | `tls-envoy-rate-limit-peer` | Клиент и сервер | `envoy-rate-limit` |
| `prt-envoy` | `tls-public-gateway-server` | Сервер | `tls-public-gateway` |
| `prt-kaname` | `tls-kaname-bootstrap-signer` | Подпись | совпадает |
| `prt-kaname` | `tls-kaname-environment-withdrawal-receipt-signer` | Подпись подтверждения отзыва | совпадает |
| `prt-kaname` | `tls-kaname-client` | Клиент | совпадает |
| `prt-kaname` | `tls-kaname-mailbox-server` | Сервер | `tls-kaname-mailbox` |
| `prt-kaname` | `tls-kaname-postgres-server` | Сервер | совпадает |
| `prt-kaname` | `tls-kaname-server` | Сервер | совпадает |
| `prt-kaname` | `tls-kaname-to-postgres-migrator-client` | Клиент | `tls-kaname-postgres-migrator` |
| `prt-kaname` | `tls-kaname-to-postgres-replication-client` | Клиент | `tls-kaname-postgres-replication` |
| `prt-kaname` | `tls-kaname-to-postgres-role-writer-client` | Клиент | `tls-kaname-postgres-role-writer` |
| `prt-kaname` | `tls-kaname-to-postgres-runtime-client` | Клиент | `tls-kaname-postgres-runtime` |
| `prt-kyverno` | `tls-kyverno-admission-server` | Сервер | `iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-pair` |
| `prt-kyverno` | `tls-kyverno-cleanup-server` | Сервер | `kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-pair` |
| `prt-observability` | `tls-iori-observability-query-server` | Сервер | совпадает |
| `prt-observability` | `tls-victoria-operator-webhook-server` | Сервер | `iori-victoria-operator-validation` |
| `prt-oci-publish` | `tls-application-publisher-server` | Сервер | совпадает |
| `prt-oci-publish` | `tls-iori-application-publisher-signer` | Подпись | `tls-application-publisher` |
| `prt-openbao` | `tls-iori-managed-https-issuer-server` | Сервер | совпадает |
| `prt-openbao` | `tls-openbao-bootstrap-ca` | Удостоверяющий центр | `iori-kind-openbao-ca` |
| `prt-openbao` | `tls-openbao-bootstrap-server` | Сервер | `openbao-tls` |
| `prt-openbao` | `tls-openbao-server` | Сервер | совпадает |
| `prt-zot` | `tls-iori-launch-publisher-signer` | Подпись | `tls-launch-publisher` |
| `prt-zot` | `tls-zot-server` | Сервер | совпадает |

В профиле Kaname `tls-kaname-postgres-server` обслуживает PostgreSQL. Четыре сертификата для подключения к PostgreSQL соответствуют ролям репликации, миграции, исполнения и записи. Клиент репликации принадлежит CNPG. Стадии публикации используют отдельный сертификат `role-writer`. Внутри API Kaname пул записи наследует TLS основного пула. [Правило PostgreSQL](../../deploy/kind-mvp/prerequisites/kaname/templates/postgresql.yaml) разрешает `kaname_runtime` вход от имени `kaname_role_writer`. Разделение этих двух SQL-логинов внутри API ограничено.

## Границы проверки

Проверка серверных соединений сверяет сертификаты слушателей. Для 27 клиентских пар базового профиля в `prt-iori` инвентарь закрепляет имена, профили и выходные Secret. Аутентификацию клиентских соединений проверяют сценарии приложений.

В [профилях выдачи](../../deploy/kind-mvp/prerequisites/helm/bao-certificates/files/inventory.yaml) двум издателям образов задано назначение `CodeSigning`. У четырёх подписантов Iori и `tls-kaname-bootstrap-signer` задано `DigitalSignature`, расширение EKU отсутствует. Само отсутствие EKU не исключает TLS. Клиенты и серверы должны проверять удостоверение своего контрагента, включая ожидаемую роль, имя или URI. Разные политики двух Agent [контроллера OpenBao](../../deploy/kind-mvp/prerequisites/helm/bao-platform-controller/templates/controller.yaml) ограничивают действия на стороне OpenBao. Одному процессу контроллера доступны оба сокета.

Для пакета, у которого SHA-256 файла `SHA256SUMS` равен `bf771b4a1815349958156ddb7294e163542a2067f830ffee3792b0594138d9a3`, ранее проверены чистая установка с профилем `iori-base` и ссылки на установленные удостоверения. В том прогоне было 59 сертификатов и 17 слушателей API и proxy.
