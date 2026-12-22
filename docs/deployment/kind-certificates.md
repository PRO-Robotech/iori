# Сертификаты Iori и служб Kind

В профиле поставки v88 [чарты Kind](openbao-kind.md) объявляют **57 системных Certificate** для `iori-base` и **86** для `iori-database` без native Jobs. Расчёт выполнен до первого заказа пользовательской базы. В профиле БД дополнительный Issuer в `prt-cnpg` предназначен для будущих серверных сертификатов PostgreSQL, всего 87 Issuer. В поставляемом профиле с native Jobs миграции добавляют два сертификата и четыре Issuer. Получается **88 Certificate и 91 Issuer** плюс отдельная пара Certificate и Issuer вебхука trust-manager. Это ожидаемый состав по чартам. [Инвентарь базовой установки](../../deploy/iori/tests/test_accept_openbao_kind.py) · [Проверка трёх профилей](../../deploy/iori/tests/accept_openbao_kind.py)

| Namespace | `iori-base` | `iori-database` |
|---|---:|---:|
| `prt-iori` | 27 | 45 |
| `prt-kaname` | 10 | 10 |
| `prt-cnpg` | 1 | 9 |
| `prt-openbao` | 6 | 9 |
| `prt-envoy` | 4 | 4 |
| `prt-kyverno` | 2 | 2 |
| `prt-observability` | 3 | 3 |
| `prt-oci-publish` | 3 | 3 |
| `prt-zot` | 1 | 1 |
| **Итого** | **57** | **86** |

Для `iori-database` без native Jobs предусмотрены 47 клиентских сертификатов, 23 серверных, 3 с обоими назначениями и 13 для подписи. В число серверных входит самоподписанный сертификат первого запуска OpenBao. Остальные 85 сертификатов выпускает OpenBao. Пользовательские сертификаты для PostgreSQL и HTTPS учитываются по фактически созданным ресурсам.

В v86 сертификаты физической репликации различаются по имени клиента. В каждом Cluster карта `cnpg_streaming_replica` связывает CN этого кластера с ролью репликации. Роль PostgreSQL остаётся `streaming_replica`. Наблюдатель WAL сверяет имя клиента, издателя и серийный номер с активным TLS-соединением.

| Cluster | CN клиента | Secret |
|---|---|---|
| `iori-postgres` | `iori-postgres-replication` | `tls-iori-postgres-replication-client` |
| `kaname-postgres` | `kaname-postgres-replication` | `tls-kaname-postgres-replication` |

[CNPG 1.31](https://cloudnative-pg.io/docs/1.31/certificates/#customizing-the-streaming_replica-client-certificate) сохраняет встроенную карту для CN `streaming_replica`. Поэтому каждый профиль выдачи OpenBao обязан запрещать этот CN. Только издатель соответствующего кластера вправе выпустить его сертификат репликации. Смена `pg_ident` сама по себе сохраняет доступ старого клиента с общим именем, пока его цепочка доверена. Для чистого стенда нужен новый корень. Чарты v86 сохраняют отдельные якоря БД до проверки смены доверия и изоляции подключений. Сверять следует обе сессии, обычную к базе `postgres` и физическую репликацию.

При включённом заказе баз `iori-controller` использует три раздельных ключа PostgreSQL. Писатель фиксирует состояние заказа. С `tls-iori-database-reader-to-postgres-client` контроллер проверяет метаданные под именем и OID читателя назначенного окружения. С `tls-iori-database-lease-manager-to-postgres-client` он вызывает только `activate_publication` в схеме аренды. Подписывать аренду может отдельный `iori-openbao-binding-lease`. У двух новых клиентов общий издатель PostgreSQL, дополнительные корни и Bundle не нужны.

Вебхуки CNPG, Victoria и два вебхука Kyverno получают серверные сертификаты прямо от системного корня OpenBao. У каждого сервиса собственные ключ и DNS-имена. В `tls.crt` серверной пары находится только сертификат сервиса. При проверке каждого из четырёх подключений требуется DNS-имя конкретного сервиса.

Каталог доверия `iori-database` распространяется через 24 Bundle в 67 целевых ConfigMap. Все 24 проекции доступны в `prt-openbao`. В остальных namespace чарт оставляет только проекции, предусмотренные для их потребителей. [Правила распределения](../../deploy/platform/shared/templates/_trust-manager.tpl) · [Каталог OpenBao](../../deploy/kind-mvp/prerequisites/helm/bao-certificates/README.md)

В профиле базы только API Iori получает ключ `tls-iori-cnpg-operator-fence-signer` в `prt-iori`. Сборщик подтверждений CNPG запрашивает его подпись по отдельному маршруту на порту `11443`. Контроллер OpenBao запрашивает через этот же API список назначений и подтверждает актуальность пары ролей PostgreSQL. Клиенты предъявляют разные сертификаты. URI и отпечаток открытого ключа проверяются для каждого назначения. [Проверка полномочий CNPG](cnpg-writer-fence.md)

В этом профиле открытый ключ `tls-iori-api-server` закреплён у клиентов. cert-manager продлевает сертификат с сохранением ключа. При смене ключа требуется согласованное обновление отпечатка у клиентов. Отпечаток прежнего ключа не разрешает подключение к новому.

При удалении окружения API Iori подписывает разрешение. Kaname подписывает подтверждение отзыва. Каждый закрытый ключ доступен только своей стороне. Оба профиля используют существующий промежуточный центр `iori-signing`.

Проверка публичных данных сверяет подпись запроса, открытый ключ, CN, SAN, назначения выданного X.509 и цепочку доверия. У каждой выданной пары свой ключ. Имя Secret берётся из `spec.secretName`. Для сверки достаточно сертификатов и открытых ключей. [Проверка PKI](../../scripts/verify-kind-pki.py)

Для вызова [вебхука Iori](openbao-bootstrap-calls.md#как-kubernetes-вызывает-вебхук) Kubernetes проверяет серверный сертификат `tls-iori-controller-admission-server`. Cert-manager подставляет его CA во все записи обеих конфигураций вебхука. Клиентский ключ для этого соединения не выпускается.

## Как читать имена

В `prt-iori` имя TLS Secret совпадает с именем Certificate. Две реплики `iori-api` используют `tls-iori-api-server` на пяти TLS-слушателях. Девять TLS-слушателей `iori-proxy` используют `tls-iori-proxy-server`. Две реплики прикладного `iori-gateway` используют `tls-iori-gateway-server` на `8443`.

| Что делает компонент | Кто предъявляет клиентский сертификат | Что предъявляет сервер |
|---|---|---|
| API обращается к Kaname | `tls-iori-api-to-kaname-client` | `tls-kaname-server` |
| API просит proxy подтвердить WAL | `tls-iori-api-to-proxy-client` | `tls-iori-proxy-server` |
| Proxy обращается к API | `tls-iori-proxy-to-api-client` | `tls-iori-api-server` |
| Контроллер обращается к API | `tls-iori-controller-to-api-client` | `tls-iori-api-server` |
| Контроллер обращается к proxy | `tls-iori-controller-to-proxy-client` | `tls-iori-proxy-server` |
| Издатель забирает из API заявки на импорт образов | `tls-application-publisher-client` в `prt-oci-publish` | `tls-iori-api-server` на `iori-api.prt-iori.svc.cluster.local:18443` |
| Envoy обращается к прикладному API Gateway | — | `tls-iori-gateway-server` |
| Прикладной API Gateway обращается к внутреннему API Kaname | `tls-iori-gateway-to-kaname-client` | `tls-kaname-server` |
| Прикладной API Gateway передаёт формы входа Kaname | `tls-iori-gateway-to-kaname-login-client` | `tls-kaname-server` |

Сертификат для внутреннего API Kaname подписывает CA `kaname-internal`. Его URI — `spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway`. Клиент для форм входа использует CA `kaname-login-edge` и сохраняет URI, который проверяет слушатель Kaname, `spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway`. Публичный CA для этого слушателя входит в `peerTrust` пространства `prt-kaname`.

Обратный канал импорта инициирует `application-publisher` из `prt-oci-publish`. API проверяет клиентский CA `application-publisher-client` и URI `spiffe://iori-kind.local/owners/application-publication-client`. Издатель проверяет DNS API, CA `backend-servers` и URI `spiffe://iori-kind.local/owners/iori-api`. NetworkPolicy для TCP `18443` разрешает вход к API только Pod этого издателя. Сертификаты TLS и ключи подписи OCI расходятся по отдельным Secret. [Слушатель API](../../internal/applicationpublish/owner.go) · [Клиент издателя](../../internal/applicationpublish/client.go) · [Шаблон издателя](../../deploy/platform/oci-publish/templates/publisher.yaml)

`-peer` означает оба назначения TLS. `-signer` обозначает, что компонент подписывает данные. У `-ca` установлен признак центра сертификации. Для отдельных вызовов, HTTP-маршрутов и портов новые ключи не выпускаются. Отдельные удостоверения сохраняются там, где меняется роль PostgreSQL, субъект Kaname, политика OpenBao или назначение подписи.

## Кто отвечает за ключи и доступ

Имя читается со стороны предъявителя. `tls-iori-api-to-kaname-client` предъявляет API Iori, `tls-kaname-server` предъявляет Kaname. Для клиента указываем получателя, если от него зависит политика доступа. Новый порт или операция с теми же полномочиями используют уже выданную пару. Объединение допустимо, пока совпадают владелец закрытого ключа, проверяемый субъект, назначение и права. Например, выдавать приложению ключ репликации PostgreSQL или использовать ключ подписи данных для TLS нельзя.

| Материал | Кто создаёт и хранит | Кто получает и как проверяет |
|---|---|---|
| Первичный TLS OpenBao | cert-manager выпускает `tls-openbao-bootstrap-server` без полномочий CA | Контроллер сверяет открытый сертификат с текущим одобренным запросом. Для рабочего слушателя cert-manager выпускает `tls-openbao-server` через отдельный [порт продления](openbao-bootstrap-calls.md#первичная-инициализация-и-повторный-запуск) |
| Доли Shamir | Контроллер платформы резервирует `openbao-shamir`, вызывает `sys/init`, сохраняет пять долей и после отзыва root-токена публикует привязку к хранилищу | Kubelet монтирует три доли и открытый `cluster-id`. Хук `postStart` снимает печать через локальный OpenBao и сверяет идентификатор. [Повторный запуск](openbao-bootstrap-calls.md#первичная-инициализация-и-повторный-запуск) |
| Базовые политики и роли | Контроллер платформы включает обязательный CAS для KV v2, создаёт PKI, политики и Kubernetes Auth, затем отзывает начальный токен | Постоянный цикл сверяет установленную конфигурацию с каталогом. [Контроллер OpenBao](../../cmd/iori-adapter/bao_controller.go) |
| Рабочие пары X.509 | cert-manager генерирует пару для Certificate. Issuer направляет запрос на подпись в OpenBao PKI. У Kaname и Iori один рабочий корень, промежуточные центры ограничивают области выдачи | Закрытый ключ попадает в Secret, указанный в `spec.secretName`. Получатель монтирует только нужные пары. Для проверки цепочки другому компоненту достаточно открытого CA. [Как работает выдача](https://cert-manager.io/docs/configuration/vault/) и [жизненный цикл Certificate](https://cert-manager.io/docs/usage/certificate/) |
| HMAC, шифрование сессий и другие симметричные ключи | Контроллер платформы создаёт значение в OpenBao KV v2 с условием `cas=0` и при повторном запуске сверяет исходную версию | Рабочие компоненты получают нужный материал через OpenBao Agent с отдельными ролями. [Каталог путей](../../internal/platformsecrets/catalog.go) |
| Secret и Config приложения | Значения имеют версии и выдаются с учётом привязки к ревизии приложения | Механизм доставки Iori проверяет полномочия Kaname, актуальную политику OpenBao и принадлежность Pod. |

**Граница доверия Kind.** Все пять долей доступны из одного Kubernetes Secret. Доступ к нему даёт достаточно материала для самостоятельного снятия печати. Порог 3 из 5 здесь не обеспечивает разделения полномочий между людьми. Значения долей и ключей не входят в чарт или values. Для промышленной площадки нужно отдельно проверить защиту etcd и резервных копий, доступ на чтение Secret и создание Pod в этом пространстве имён, а также утрату или компрометацию узла. Если требуется независимость от администратора кластера, распечатывание должно зависеть от внешней службы ключей либо раздельно хранимых долей. [Модель печати OpenBao](https://openbao.org/docs/concepts/seal/) и [защита Secret в Kubernetes](https://kubernetes.io/docs/concepts/security/secrets-good-practices/).

## Как повторить проверку

В каталоге отчёта выберите контекст уже установленного Kind. Нужны Python 3.11+, пакет `cryptography` с поддержкой `verify_directly_issued_by` и `not_valid_before_utc`, kubectl, чтение Certificate, Issuer, CertificateRequest, Bundle, ConfigMap, Service и Pod, а также право на перенаправление портов на loopback. Для сверки доверия к OpenBao дополнительно нужны права GET на публичный Secret, Role и RoleBinding с именем `openbao-serving-ca` в `prt-openbao`, а также на ClusterRole и ClusterRoleBinding с именем `openbao-public-ca-namespaces`. Чтение остальных Secret не требуется. Проверка не изменяет ресурсы.

```sh
python3 -IB scripts/test-verify-kind-pki.py
python3 -IB scripts/verify-kind-pki.py --context kind-iori-rollout
```

Проверка серверного удостоверения по профилю `iori-database` охватывает 21 TLS-слушатель на Pod API, proxy и API Gateway, включая `18443` на каждой реплике API. Для каждого слушателя проверяются DNS, цепочка до корня OpenBao и совпадение предъявленного сертификата с действующим ответом на запрос cert-manager. Для проверки клиентского допуска к каналу импорта используется отдельная HTTPS-фикстура. Права пользователя и доступ к данным проверяются сценариями приёмки. [Тест mTLS импорта](../../internal/applicationpublish/owner_tls_test.go) · [Приёмка из Pod admin](openbao-kind.md#приёмка-из-pod-admin)

## Сертификат приложения

Для каждого web-компонента Iori вычисляет одно имя из идентификаторов установки, кластера, аккаунта, проекта, приложения, окружения и компонента. В профиле Kind адрес имеет вид `https://iori-web-<32 шестнадцатеричных знака>.prt-envoy.svc.cluster.local`. Это внутренний DNS-адрес кластера. Смена версии приложения сохраняет имя. Для сверки уже созданной пары к команде проверки добавьте `--managed-https-route ACCOUNT/PROJECT/APPLICATION/ENVIRONMENT` для каждого ожидаемого адреса. Неожиданные пары прерывают проверку.

Релиз `openbao` из чарта `iori-openbao` в `prt-openbao` устанавливает контроллер выпуска HTTPS, его ServiceAccount и политики допуска. Отдельного чарта и второго шага установки для этого контроллера нет.

Контроллер приложения читает подтверждённый UID издателя через `GetTarget`. Контроллер выпуска с удостоверением `tls-iori-managed-https-issuer-client` сам запрашивает у Iori API задания на порту `18443`. У него нет входящего Service. Удостоверения издателя образов и контроллера выпуска проверяются по разным промежуточным CA и точным SPIFFE URI. Каждый клиент имеет доступ только к своим методам.

Iori API получает декларацию из базы, сверяет текущие полномочия Kaname, регистрацию приложения и Kubernetes UID. Для операции выделяется уникальное назначение с SHA-256 от параметров, версии и идентификаторов ресурсов. Контроллер использует методы `pull`, `recheck` и `report` под `/v1/managed-https/assignments/`. Перед каждой записью он заново подтверждает назначение. Истечение окна допуска в 12 секунд останавливает попытку. Подтверждённый результат хранится в PostgreSQL с проверкой WAL. Повторный отчёт по той же версии может подтвердить только прежний UID. Потеря связи с API не разрешает удаление ресурсов.

Политика OpenBao в пространстве `iori-managed-https` разрешает подпись для одного имени. По запросу Certificate cert-manager создаёт закрытый ключ в пространстве приложения и отправляет в OpenBao запрос подписи. Контроллеру Iori запрещено чтение Secret. У вебхука при этом остаётся отдельный серверный сертификат, а аутентификацию обращений контроллера к Kubernetes выполняет API-сервер по токену ServiceAccount.

## Получатели базового профиля в prt-iori

Всего 17 клиентских, 5 серверных и 5 для подписи. Последний столбец показывает ServiceAccount и контейнер либо поле CNPG. `iori-migrate` — конечный init-контейнер каждого Pod API. Он монтирует отдельную пару для миграции PostgreSQL. Закрытые ключи TLS и подписи основного контейнера API проецируются отдельно. [Шаблон API](../../deploy/iori/templates/api.yaml)

| Certificate и Secret | Роль | Потребители |
|---|---|---|
| `tls-iori-api-route-signer` | Подпись | `iori-api/iori-api` |
| `tls-iori-api-server` | Сервер | `iori-api/iori-api` |
| `tls-iori-api-to-kaname-client` | Клиент | `iori-api/iori-api` |
| `tls-iori-api-to-postgres-client` | Клиент | `iori-api/iori-api` |
| `tls-iori-api-to-proxy-client` | Клиент | `iori-api/iori-api` |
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
| `tls-iori-postgres-replication-client` | Клиент | `CNPG/replicationTLSSecret`, `iori-controller/iori-controller` и `iori-proxy/iori-proxy` (в обоих только открытый `tls.crt` для сверки WAL) |
| `tls-iori-postgres-server` | Сервер | `CNPG/serverTLSSecret`, `iori-controller/iori-controller` и `iori-proxy/iori-proxy` (в обоих только открытый `tls.crt` для сверки WAL) |
| `tls-iori-proxy-delivery-signer` | Подпись | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-internal-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-server` | Сервер | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-api-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-kaname-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-postgres-client` | Клиент | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-vault-projection-signer` | Подпись | `iori-proxy/iori-proxy` |
| `tls-iori-registration-to-kaname-client` | Клиент | `iori-api/iori-api` |
| `tls-iori-wal-genesis-to-postgres-client` | Клиент | `iori-controller/iori-controller`, начальная публикация `WALAdmission` |
| `tls-iori-wal-observer-to-postgres-client` | Клиент | `iori-controller/iori-controller`, `iori-proxy/iori-proxy` |

Клиент `tls-iori-registration-to-kaname-client` выполняет чтение регистрации от имени отдельного субъекта API. Две пары первичной настройки OAuth относятся к серверному контроллеру платформы в `prt-openbao`. Сверку начального WAL ведёт постоянный `iori-controller` с `--wal-controller`, а TLS-сервис текущего чтения остаётся в `iori-proxy`. [Проекции WAL](../../deploy/iori/templates/wal-owner.yaml) · [Цикл контроллера](../../deploy/iori/templates/assignment-controller.yaml)

### V3 и nativeJobs

При включённом профиле V3 миграций PostgreSQL и `nativeJobs` чарт добавляет в `prt-iori` отдельный `Certificate/tls-iori-api-migration-approval-signer` от `iori-signing` для подписи решения пользователя о миграции. В изменении `a9829a91` ключ `tls.key` проецируется только в основной контейнер `iori-api` через выделенный read-only volume по пути `/var/run/iori/database-migration-approval/migration-approval.seed`. Контроллер получает открытый ключ `iori-api-migration-approval.ed25519` через проекцию публичных данных. В `prt-openbao` профиль выпускает также `tls-openbao-platform-to-iori-postgres-client`. Значения для `prt-iori` и `prt-openbao` в этом варианте составляют 53 и 11. Клиент `tls-iori-database-reference-to-kaname-client` нужен контроллеру для подтверждения полномочий на миграцию. Он входит в 52 пары профиля `iori-database`. [Условие выпуска](../../deploy/platform/shared/templates/certificates.yaml) · [Чтение открытого ключа в контроллере](../../internal/apiconfig/assignment_native_job_migration.go)

## Остальные службы базового профиля

Базовый профиль содержит 27 клиентских сертификатов, 18 серверных, 3 с обоими назначениями и 9 для подписи. Из них 56 выпускаются через PKI OpenBao. Сертификат первичного запуска в `prt-openbao` самоподписанный, его право выпуска отключено.

Таблица перечисляет выходные Secret для проверки потребителей за пределами `prt-iori`.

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
| `prt-observability` | `tls-victoria-logs-server` | Сервер | совпадает |
| `prt-observability` | `tls-victoria-metrics-server` | Сервер | совпадает |
| `prt-observability` | `tls-victoria-operator-webhook-server` | Сервер | `iori-victoria-operator-validation` |
| `prt-oci-publish` | `tls-application-publisher-client` | Клиент канала импорта | совпадает |
| `prt-oci-publish` | `tls-iori-application-publisher-signer` | Подпись | `tls-application-publisher` |
| `prt-oci-publish` | `tls-iori-launch-publisher-signer` | Подпись | `tls-launch-publisher` |
| `prt-openbao` | `tls-iori-managed-https-issuer-client` | Клиент | совпадает |
| `prt-openbao` | `tls-iori-bootstrap-to-kaname-client` | Клиент регистрации OAuth | совпадает |
| `prt-openbao` | `tls-iori-oauth-bootstrap-to-kaname-client` | Клиент выпуска токена для OAuth | совпадает |
| `prt-openbao` | `tls-openbao-bootstrap-server` | Сервер | `openbao-tls` |
| `prt-openbao` | `tls-openbao-platform-to-kaname-postgres-client` | Клиент чтения публичной квитанции модели Kaname | совпадает |
| `prt-openbao` | `tls-openbao-server` | Сервер | совпадает |
| `prt-zot` | `tls-zot-server` | Сервер | совпадает |

Постоянный `openbao-platform-controller` монтирует обе пары OAuth и отдельную пару PostgreSQL для `kaname_publication_reader`. Канонический `kaname-migrator` использует роли мигратора и записи при публикации моделей. Клиент репликации принадлежит CNPG. PostgreSQL также допускает внутри API Kaname вход `kaname_runtime` в роль `kaname_role_writer` через карту `kaname_writer`. [Проекции контроллера OpenBao](../../deploy/platform/openbao/templates/platform-controller.yaml) · [Публикация модели](../../deploy/platform/kaname/templates/_publication.tpl) · [Правило PostgreSQL](../../deploy/platform/kaname/templates/postgresql.yaml)

## Границы проверки

Инвентарь закрепляет роль каждого сертификата, ожидаемый SAN и выходной Secret. Сертификатам двух издателей образов задано назначение `CodeSigning`. Для подписей API, контроллера, proxy и Kaname действуют отдельные проверки подписи и открытого ключа. Для TLS компоненты сверяют CA и ожидаемое имя или URI. [Профили выдачи](../../deploy/kind-mvp/prerequisites/helm/bao-certificates/files/inventory.yaml)
