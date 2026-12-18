# Сертификаты Iori и служб Kind

В [профиле Kind](openbao-kind.md) до первой пользовательской выкладки ожидаются 59 Certificate и 59 Issuer. [Проверка публичных данных](../../scripts/verify-kind-pki.py) сверяет подпись запроса, открытый ключ, CN, SAN, назначение выданного X.509 и цепочку доверия. Все 59 ключей должны различаться. Имя Secret берётся из `spec.secretName`. Доступ к закрытым ключам для этой проверки не требуется.

Для вызова [вебхука Iori](openbao-bootstrap-calls.md#как-kubernetes-вызывает-вебхук) Kubernetes проверяет серверный сертификат `tls-iori-controller-admission-server`. Cert-manager подставляет его CA во все записи обеих конфигураций вебхука. Клиентский ключ для этого соединения не выпускается.

## Как читать имена

В `prt-iori` осталось **33 сертификата вместо 74**. Убрана 41 пара ключей, или 55,4 %. У 30 пар есть ссылки из рабочих Pod или настроек CNPG. Ещё три нужны только для первичной регистрации OAuth и запуска проверки WAL. Каждый из 33 Secret называется так же, как Certificate. Для двух реплик API и четырёх слушателей достаточно `tls-iori-api-server`. Девять слушателей proxy предъявляют `tls-iori-proxy-server`. На этих портах проверены 17 соединений TLS 1.3, DNS-имена и удостоверения SPIFFE.

| Что делает компонент | Кто предъявляет клиентский сертификат | Что предъявляет сервер |
|---|---|---|
| API обращается к Kaname | `tls-iori-api-to-kaname-client` | `tls-kaname-server` |
| API просит proxy подтвердить WAL | `tls-iori-api-to-proxy-client` | `tls-iori-proxy-server` |
| Proxy обращается к API | `tls-iori-proxy-to-api-client` | `tls-iori-api-server` |
| Контроллер обращается к proxy | `tls-iori-controller-to-proxy-client` | `tls-iori-proxy-server` |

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

В каталоге отчёта выберите контекст уже установленного Kind. Нужны Python 3.11+, пакет `cryptography` с поддержкой `verify_directly_issued_by` и `not_valid_before_utc`, kubectl, чтение Certificate, Issuer, CertificateRequest, ConfigMap, Service и Pod, а также право на перенаправление портов на loopback. Проверка не изменяет ресурсы.

```sh
python3 -IB scripts/test-verify-kind-pki.py
python3 -IB scripts/verify-kind-pki.py --context kind-iori-rollout
```

Для API проверяются две готовые реплики, для proxy одна. На каждом порту тест проверяет DNS, цепочку до корня OpenBao и точное совпадение предъявленного сертификата с текущим ответом на запрос cert-manager. Это проверка серверного удостоверения. Клиентские права и доступ к данным проверяют отдельные [сценарии из Pod admin](openbao-kind.md#приёмка-из-pod-admin).

## Сертификат приложения

Для каждого web-компонента Iori вычисляет одно имя из идентификаторов установки, кластера, аккаунта, проекта, приложения, окружения и компонента. В профиле Kind адрес имеет вид `https://iori-web-<32 шестнадцатеричных знака>.prt-envoy.svc.cluster.local`. Это внутренний DNS-адрес кластера. Смена версии приложения сохраняет имя. Для сверки уже созданной пары к команде проверки добавьте `--managed-https-route ACCOUNT/PROJECT/APPLICATION/ENVIRONMENT` для каждого ожидаемого адреса. Неожиданные пары прерывают проверку.

Контроллер использует имеющееся удостоверение `tls-iori-controller-to-api-client` на приватном канале к владельцу Issuer. Сервер предъявляет `tls-iori-managed-https-issuer-server`. Перед записью обе стороны сверяют назначение или состояние объектов Kubernetes. Политика OpenBao в пространстве `iori-managed-https` разрешает подпись для одного имени. По запросу Certificate cert-manager создаёт закрытый ключ в пространстве приложения и отправляет в OpenBao запрос подписи. Контроллеру Iori запрещено чтение Secret. У вебхука при этом остаётся отдельный серверный сертификат, а аутентификацию обращений контроллера к Kubernetes выполняет API-сервер по токену ServiceAccount.

## Получатели в prt-iori

Всего 25 клиентских, 4 серверных и 4 для подписи. По ссылкам в Pod и CNPG найдены получатели всех 33. Три нужны только при инициализации. Последний столбец показывает ServiceAccount и контейнер либо поле CNPG. `iori-migrate` входит в init-контейнеры обоих Pod API с `restartPolicy: Always`.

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

## Остальные службы стенда

Среди всех 59 системных сертификатов есть 31 клиент, 17 серверов, 3 участника с обоими назначениями, 7 ключей подписи и 1 CA. У 57 рабочих сертификатов цепочки через 24 промежуточных центра сходятся к единому корню OpenBao. Два объекта для первого старта в `prt-openbao` образуют отдельную начальную цепочку.

Вне `prt-iori` у 18 объектов имена Secret и Certificate различаются. Таблица перечисляет выходные Secret для проверки установленных потребителей.

| Namespace | Certificate | Роль | Secret |
|---|---|---|---|
| `prt-cnpg` | `tls-cnpg-webhook-server` | Сервер | `cnpg-webhook-cert` |
| `prt-envoy` | `tls-envoy-gateway-peer` | Клиент и сервер | `envoy-gateway` |
| `prt-envoy` | `tls-envoy-peer` | Клиент и сервер | `envoy` |
| `prt-envoy` | `tls-envoy-rate-limit-peer` | Клиент и сервер | `envoy-rate-limit` |
| `prt-envoy` | `tls-public-gateway-server` | Сервер | `tls-public-gateway` |
| `prt-kaname` | `tls-envoy-to-kaname-client` | Клиент | `tls-kaname-login-edge` |
| `prt-kaname` | `tls-kaname-bootstrap-signer` | Подпись | совпадает |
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

Проверка 17 серверных соединений подтверждает сертификат каждой стороны, принимающей соединение. Для 25 клиентских пар отдельно сверены имена, профили и ссылки потребителей. Сама ссылка не подтверждает успешную аутентификацию клиента на каждой службе.

В [профилях выдачи](../../deploy/kind-mvp/prerequisites/helm/bao-certificates/files/inventory.yaml) двум издателям образов задано назначение `CodeSigning`. У четырёх подписантов Iori и `tls-kaname-bootstrap-signer` задано `DigitalSignature`, расширение EKU отсутствует. Само отсутствие EKU не исключает TLS. Клиенты и серверы должны проверять удостоверение своего контрагента, включая ожидаемую роль, имя или URI. Разные политики двух Agent [контроллера OpenBao](../../deploy/kind-mvp/prerequisites/helm/bao-platform-controller/templates/controller.yaml) ограничивают действия на стороне OpenBao. Одному процессу контроллера доступны оба сокета.

Проверены чистая установка с профилем `iori-base` и ссылки на установленные удостоверения. Результат не распространяется на перенос прежних ключей и закреплённых отпечатков при обновлении старого профиля `full`. SHA-256 файла `SHA256SUMS` проверенного пакета равен `bf771b4a1815349958156ddb7294e163542a2067f830ffee3792b0594138d9a3`.
