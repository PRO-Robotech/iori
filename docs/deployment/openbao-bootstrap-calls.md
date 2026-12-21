# Кто вызывает API при установке Iori на Kind

[Последовательность Helm](openbao-kind.md) определяет ресурсы и границы полномочий. Состояние Kubernetes изменяют Helm и контроллеры с постоянным циклом сверки. Вручную Helm запускают через `helm install`. При автоматизированной доставке эту роль выполняет Flux или Argo CD. Для чистого прогона Kind действует последовательность из инструкции.

## Как открывается доступ к PostgreSQL

1. Helm создаёт один Cluster CNPG для Iori, объект `WALAdmission` с закрытым допуском и политику `prt-iori/iori-postgres-clients` без разрешённых прикладных источников. CNPG отвечает за экземпляры, репликацию и выбор primary. Параллельная разрешающая NetworkPolicy обошла бы этот порядок, поскольку разрешения Kubernetes складываются.
2. [Контроллер Iori](../../internal/apiconfig/wal_controller.go) сверяет исходную установку и идентификаторы объектов, дожидается готовности CNPG и подтверждает исходное состояние WAL через SQL. Он публикует допуск с проверкой версии. После потери ответа проверяет результат чтением.
3. [Тот же контроллер](../../internal/kubeobserve/wal_database_clients.go) читает допуск и текущую политику. Только для подтверждённой установки и ожидаемой исходной спецификации он отправляет `PUT` именованной NetworkPolicy с текущей `resourceVersion`. После записи проверяет UID и фактическую спецификацию. Право изменения выдано ServiceAccount контроллера. Политика допуска Kubernetes ограничивает переход разрешёнными списками клиентов.
4. `iori-migrate` получает только DSN без пароля, CA и клиентский сертификат с ключом. Он подключается к PostgreSQL по TLS и выполняет миграции. Если соединение недоступно или транзакция завершается ошибкой, kubelet повторяет запуск init-контейнера. API стартует после его успешного завершения. Мигратор не получает Kubernetes-токен и не обращается за допуском.
5. После первого успешного прохода контроллер повторяет сверку каждые 30 секунд. Подтверждённый отзыв исходного допуска приводит к закрытию доступа. При потере связи, замене UID или чужой спецификации контроллер останавливает зависимые обработчики и сообщает об ошибке. Последняя сохранённая NetworkPolicy может оставаться открытой, пока API недоступен. Остановка процесса сама по себе не отзывает сетевой доступ.

В полном профиле Kind открытие слушателей `iori-proxy` не зависит от ожидания публикации WAL. При первом авторизованном запросе к обработчику WAL он открывает каналы наблюдения в пределах срока запроса. Если контроллер ещё не опубликовал размещение, операция получает отказ `503`. Следующее обращение может повторить открытие. Каждое подтверждение заново сверяет допуск и состояние репликации. Отзыв исключает положительное решение и при уже открытом соединении.

## Кто разрешает доступ к пользовательской базе

Для собственной базы Iori действует `WALAdmission` из предыдущего раздела. Для PostgreSQL пользовательских приложений и миграций [`iori-controller`](../../internal/apiconfig/cnpg_ingress_controller_linux.go) управляет `NetworkPolicy` в `prt-cnpg`. Только он получает права на чтение и изменение этих правил и чтение политик допуска CNPG ingress. Для этой задачи не создаются дополнительные Pod, Job и служебные учётные записи.

| Событие | Что хранит или получает центральный API | Что делает `iori-controller` |
|---|---|---|
| Приложение запрашивает подключение | Проверяет полномочия в Kaname и соответствие параметров заказу. Передаёт публичные координаты привязки и ждёт свежего результата | Получает [действующее назначение](../../internal/apiconfig/cnpg_workload_network_source_linux.go), сверяет кластер, ревизию и привязки, подтверждает правило и его защиту в Kubernetes |
| Готовится миграция | Сохраняет квитанцию `Prepare` и координаты доступа в одной транзакции с выдачей аренды. Возвращает параметры только при действующей аренде и подтверждённом доступе | Получает [записи журнала](../../internal/apiconfig/cnpg_ingress_migration_api_linux.go), проверяет точную аренду, конкретный запуск Job и изоляцию трафика, включая другие разрешающие правила |
| Полномочия отозваны | Повторно сверяет сохранённое намерение и причину отказа перед переводом аренды в закрытие | Сначала закрывает точное правило и подтверждает результат. После подтверждения отзыва аренды удаляет закрытое правило |
| Контроллер перезапустился | Сохраняет подтверждённые данные в PostgreSQL. Повторное действие пользователя для восстановления правил не требуется | Читает фактические правила, заново получает желаемое состояние, закрывает устаревшие разрешения и восстанавливает недостающие после проверки полномочий |

Для обычного приложения реплики с одной федеративной учётной записью используют общий доступ в пределах разрешённой ревизии. Для миграции действуют ограничения по запуску и сроку аренды. Значения DSN, пароли и токены не включаются в аннотации, сетевые политики и сообщения о состоянии.

Контроллер обращается к [приватному API](../../internal/apiconfig/cnpg_ingress_api_linux.go) на существующем слушателе метаданных `iori-proxy`, порт `19443`, путь `/internal/iori/v1/database-ingress`. Для запросов требуется сертификат контроллера с ролью provisioner, точным URI и закреплённым открытым ключом. Через `workloads.list`, `workloads.desired` и `workloads.confirm` контроллер получает адреса, желаемые привязки и срок подтверждения. Для миграций используются `migrations.list`, `migrations.confirm` и `migrations.closed`. Чтение статуса не меняет аренду. При расхождении решения с записью в PostgreSQL отзыв через `migrations.closed` запрещён.

Через `status.pending` контроллер получает [одноразовый идентификатор ожидания](../../internal/apiconfig/cnpg_ingress_wait_linux.go). После новой сверки он публикует результат через `status.observed`. Прокси получает статус сетевого правила без собственного обращения к Kubernetes и без обратного вызова к сетевому контроллеру за этим статусом. Ответ от прежнего запроса или уже истёкшее подтверждение не открывают доступ. В профиле Kind очередь ожидания принадлежит единственной реплике прокси. При потере сообщения контроллер может повторно получить запрос в пределах исходного срока. Каждая попытка имеет собственный идентификатор. При потере процесса незавершённая операция выдачи прерывается, а журнал и цикл сверки продолжают определять доступ независимо от очереди.

После окончательного отказа при выдаче параметров сама операция `Prepare` сразу блокирует повторную выдачу в SQL, в том числе если сетевое правило ещё открыто. Контроллер при сверке закрывает доступ. Для сетевого отзыва через `migrations.closed` порядок обратный. Контроллер сначала подтверждает закрытие правила. Неполный ответ зависимостей прекращает выдачу параметров и не считается доказательством отзыва.

[Контроллер](../../internal/apiconfig/cnpg_workload_network_reconcile_linux.go) не открывает заменяющее правило до подтверждения отзыва старого. При неполном `LIST` он пытается закрыть известные правила точечными запросами. Если Kubernetes API недоступен целиком, в кластере продолжает действовать последняя принятая политика. При восстановлении связи контроллер повторяет сверку.

## Кто публикует исходное состояние аудита CNPG

Helm резервирует две ConfigMap для начального состояния журнала и открытых ключей. [Контроллер внутри службы аудита](../../internal/apiconfig/cnpg_kind_publication.go) сверяет исходный файл, период непрерывного наблюдения и публичные удостоверения OpenBao. Он заполняет только пустые резервы, проверяет UID и результат записи и регулярно перечитывает их. При конфликте с уже закреплённым значением перезапись запрещена. Обработчики запросов и проверка готовности получают результат последней сверки. Потеря подтверждения закрывает зависимые операции.

## Как создаётся и распространяется доверие OpenBao

### Первичная инициализация и повторный запуск

[Контроллер платформы](../../internal/kindidentity/bao_platform_bootstrap.go) до первого вызова `sys/init` проверяет сертификат cert-manager, загрузочный CA, статус OpenBao и исходную ConfigMap каталога доверия. Он обращается к `openbao.prt-openbao.svc.cluster.local:8200`. Для работающего хранилища требуется исходная завершённая запись Shamir. Подмена хранилища под уже опубликованным CA останавливает инициализацию.

| Владелец | Вызов | Проверяемый результат |
|---|---|---|
| Контроллер | `GET /v1/sys/seal-status`, Kubernetes GET и PATCH `prt-openbao/openbao-shamir` | Резервирует попытку с привязкой к UID и версии Secret. |
| Контроллер | `PUT /v1/sys/init`, `PUT /v1/sys/unseal` | Создаёт пять долей с порогом три, сохраняет согласованный набор в защищённом Secret, проверяет связку с хранилищем. |
| Контроллер | `POST /v1/sys/mounts/<mount>`, создание корня и промежуточных CA, настройка Kubernetes Auth, ACL и KV | Готовит исходные полномочия и PKI. Закрытый ключ корня остаётся в OpenBao. |
| Контроллер | Kubernetes GET и PATCH `prt-trust-manager/openbao-trust-source` | Запечатывает открытый каталог доверия и проверяет владельца при повторном чтении. |
| Контроллер | `POST /v1/auth/token/revoke-self` | Отзывает начальный root-токен. В Kubernetes он не сохраняется. |
| Локальный `postStart` | Kubernetes GET только `openbao-shamir`, локальные `GET /v1/sys/seal-status` и `PUT /v1/sys/unseal` | При перезапуске [распечатывает исходное хранилище](../../internal/kindidentity/shamir.go) через `127.0.0.1:8216`. На первом старте возвращает управление контроллеру. |

Восстановление требует сохранности исходного Secret и данных OpenBao. Потеря требуемых долей или неоднозначная незавершённая инициализация требует разбора. Контроллер не создаёт новое хранилище поверх старого. Наличие порогового числа долей в одном Secret означает, что доступ на его чтение даёт возможность распечатать хранилище. Доступ к этому объекту и резервным копиям Kubernetes нужно защищать как доступ к ключам распечатывания.

Источником служит `prt-trust-manager/openbao-trust-source`. В `iori-base` каталог содержит 28 полей `data`, в `iori-database` — 29. В обоих профилях он включает `root.crt`, отдельные `<issuer>.ca.crt` и два PostgreSQL `<issuer>.anchor.crt`. `PATCH` допускается для пустого резерва с ожидаемым владельцем Helm, прежним UID и текущей `resourceVersion`. Он одновременно устанавливает `immutable: true`, аннотацию `iori.pro-robotech.io/openbao-pki-uid` с UID объекта и `iori.pro-robotech.io/openbao-pki-sha256` с SHA-256 сериализованной JSON-карты PEM. При чтении проверяются владелец, UID, отпечаток и сертификаты. При активном namespace admission-политика запрещает удаление и пересоздание источника и допускает только начальную запись от OpenBao. Для целевых ConfigMap она разрешает запись только от trust-manager. Отдельная неизменяемая квитанция `prt-openbao/openbao-iori-jwt-bootstrap` сохраняет UID и отпечаток каталога, отпечаток CA Kaname и параметры сверки JWT без копии PEM. [Публикация и проверка каталога](../../internal/kindidentity/shamir_ca.go) · [Правила admission](../../deploy/platform/openbao/templates/trust-guard.yaml) · [Квитанция JWT](../../internal/kindidentity/bao_login_public.go)

Для каждого CA OpenBao подготавливает один блок PEM с переносами LF между строками. Сразу после `-----END CERTIFICATE-----` данные заканчиваются. Это формат, который trust-manager 0.26.0 выдаёт для одиночного CA. До публикации и первой настройки JWT используется одинаковое представление. Контроллер проверяет SHA-256 точных байтов и цепочку каждого сертификата. Дополнительный перевод строки, повторный PEM-блок или несовпадение дайджеста останавливают выдачу публичных CA потребителям. При действительной ошибке формата исправьте исходную поставку и повторите установку на чистом стенде. Правка ConfigMap вручную нарушит проверку.

### Cert-manager и выпуск конечных сертификатов

Для обычных платформенных сертификатов Helm через `lookup` читает исходный каталог и целевые ConfigMap в `prt-openbao`. Шаблон сверяет UID и отпечаток каталога, владельца Bundle, его хеш и точное совпадение PEM с одним полем источника. Из `trust-openbao-server` он берёт CA для `spec.vault.caBundle` локального `Issuer`. Так `Issuer` получает доверие к рабочему OpenBao на `:8200` ещё при установке релиза, до появления копий CA в своём namespace. Для самого рабочего сертификата OpenBao `Issuer` использует отдельный listener `:8215` и начальный TLS CA. [Проверка Helm `lookup`](../../deploy/platform/shared/templates/_public-trust.tpl), [профили Issuer](../../deploy/platform/shared/templates/certificates.yaml), [сертификаты OpenBao](../../deploy/platform/openbao/templates/working-certificates.yaml).

Cert-manager создаёт ключ и CSR. Через `POST /api/v1/namespaces/<namespace>/serviceaccounts/bao-<role>/token` он получает временный JWT конкретной роли. OpenBao проверяет его через Kubernetes TokenReview при входе в `/v1/auth/k8s-kind/login` и выдаёт токен с разрешением на `/v1/pki-<issuer>/sign/<role>`. Cert-manager отправляет CSR на этот путь и сохраняет выданный сертификат вместе с ключом в TLS Secret данного профиля. Для вебхуков CA injector заполняет `clientConfig.caBundle` по аннотации соответствующего объекта. Для вебхука самого trust-manager используется его собственный `SelfSigned` Issuer и `Secret/trust-manager-tls` в `prt-trust-manager`. [Профили TLS](../../deploy/platform/shared/templates/certificates.yaml), [настройка trust-manager](../../deploy/platform/trust-manager/values.yaml).

### Какие CA распространяет trust-manager

До инициализации OpenBao и при последующей сверке `openbao-platform-controller` читает неизменяемый план `prt-openbao/openbao-trust-plan`. Через Kubernetes API он получает `ValidatingWebhookConfiguration/trust-manager` и UID `ClusterRole/trust-manager-platform-owners`. В план входят точные имена источников и списки пространств имён. Для каждого источника контроллер запрашивает `GET /apis/trust.cert-manager.io/v1alpha1/bundles/{name}`.

Ответ `404` разрешает именованный `PATCH` с типом `application/apply-patch+yaml` и `fieldManager=iori-openbao-trust`. Контроллер создаёт объект без `force`. Политика `openbao-trust-bundles` не разрешает этому ServiceAccount изменять существующий Bundle. После потери ответа контроллер перечитывает объект и сверяет его спецификацию и владельца. Чужой объект или другое назначение блокируют готовность. Недоступность вебхука при создании останавливает текущую попытку. Контроллер повторяет её самостоятельно.

Готовый Bundle распространяет trust-manager. Приложения используют смонтированные CA. Для диагностики проверьте `Synced`, UID владельца и ключи целевых ConfigMap. [Создание Bundle и сверка владельца](../../internal/kindidentity/platform_trust_bundles.go) · [Правила создания](../../deploy/platform/openbao/templates/trust-bundle-guard.yaml)

В `iori-base` ожидаются 28 Bundle, 67 целевых ConfigMap и 26 разных открытых ключей. В `iori-database` ожидаются 29 Bundle, 73 целевые ConfigMap и 27 ключей. Две проекции якорей PostgreSQL используют ключи соответствующих промежуточных CA. Каждый клиент получает CA, предусмотренные его ролью. [Состав каталога](../../deploy/kind-mvp/prerequisites/helm/bao-certificates/README.md#каталог-и-распространение-доверия)

Для установки с пользовательскими заказами PostgreSQL последовательность Kind согласует `certificateProfile=iori-database` в trust-manager, OpenBao и Iori. Она также задаёт `openbao.server.extraEnvironmentVars.IORI_CERTIFICATE_PROFILE=iori-database` и включает `openBaoBindingLease` в Iori. Расхождение профилей останавливает установку. Для заказа пользовательской базы требуется полномочный обработчик заказа. [Параметры первой установки](openbao-kind.md#последовательность-установки)

Для `root.crt` цель называется `trust-openbao-root`, для `<issuer>.ca.crt` — `trust-<issuer>`, для `<issuer>.anchor.crt` — `trust-<issuer>-anchor`. Каждая целевая ConfigMap содержит ровно один сертификат. Стандартный ключ — `ca.crt`. Для PostgreSQL Kaname закреплённый дочерний чарт ожидает `bao-certificates-trust` и ключ `kaname-postgres.ca.crt`. Один Bundle доставляет его в `prt-kaname` и `prt-openbao`. [План и права на Bundle](../../deploy/platform/openbao/templates/trust-bundles.yaml), [правило формирования целей](../../deploy/platform/shared/templates/_trust-manager.tpl), [патч PostgreSQL Kaname](../../deploy/kind-mvp/prerequisites/kaname/patches/postgres-mtls.patch).

ServiceAccount trust-manager читает ConfigMap, Namespace и Bundle, обновляет статус Bundle и публикует события. Права на запись ограничены именованными ConfigMap в тех namespace, где чарт создаёт `RoleBinding`. Контроллер применяет `PATCH /api/v1/namespaces/<namespace>/configmaps/<bundle>` с Server-Side Apply. Если цель ещё отсутствует, Kubernetes проверяет также `create` того же имени из URL. Для `bundles/finalizers` чарт закрепляет имена Bundle выбранного профиля, 28 в `iori-base` или 29 в `iori-database`. Это позволяет установить ссылку владельца с `blockOwnerDeletion`. Контроллер отбрасывает просроченные сертификаты и сертификаты без признаков CA. Чтение Secret ограничено собственным namespace trust-manager. [Настройки и RBAC](../../deploy/platform/trust-manager/templates/rbac.yaml) · [Права целей](../../deploy/platform/shared/templates/_trust-manager.tpl)

### Пять публичных CA Secret для cert-manager, PostgreSQL и Kyverno

CloudNativePG и вебхуки Kyverno ожидают доверенный CA в Secret. Доставку выполняет `openbao-platform-controller`. Он читает центральные проекции, 28 в `iori-base` или 29 в `iori-database`, и сверяет общий SHA-256 с `openbao-iori-jwt-bootstrap` до проверки цепочек и публикации целей. Для PostgreSQL контроллер сверяет, что самоподписанный якорь имеет тот же ключ, что и соответствующий издатель под корнем OpenBao. Для двух вебхуков Kyverno он проверяет раздельные CA. [Проекции Deployment](../../deploy/platform/openbao/templates/platform-controller.yaml) · [Проверка и публикация CA](../../internal/kindidentity/consumer_ca.go)

| Namespace | Имя Secret | Поле `data` |
|---|---|---|
| `prt-openbao` | `openbao-serving-ca` | `ca.crt` |
| `prt-iori` | `iori-postgres-ca` | `ca.crt` |
| `prt-kaname` | `kaname-postgres-ca` | `ca.crt` |
| `prt-kyverno` | `iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca` | `tls.crt` |
| `prt-kyverno` | `kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca` | `tls.crt` |

Для `openbao-serving-ca` контроллер ждёт успешной проверки настроек платформы. Когда именованный GET возвращает 404, контроллер устанавливает новое TLS-соединение с `openbao.prt-openbao.svc.cluster.local:8200`. Единственный доверенный издатель взят из `trust-openbao-server`. Для публикации требуется успешный `GET /v1/sys/health` без токена и перенаправлений с HTTP 200 и подтверждением, что узел инициализирован, распечатан и активен. При ошибке начальная цепочка доверия не используется. Существующий Secret с тем же CA сохраняется. [Проверка TLS](../../internal/kindidentity/consumer_ca_serving.go).

В том же релизе Vault Issuer `bao-managed-https-issuer-client` ссылается на `openbao-serving-ca/ca.crt`. Появление источника доверия после перехода порта 8200 на рабочую пару вызывает повторную проверку Issuer. [Выбор Issuer по Secret](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/issuers/checks.go#L107-L133) · [Обработка события](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/issuers/controller.go#L111-L134)

Контроллер через `GET /api/v1/namespaces/<namespace>` проверяет, что конкретный namespace существует и имеет фазу `Active`. После `GET /api/v1/namespaces/<namespace>/secrets/<name>` именованный SSA `PATCH` допускается только при подтверждённом 404. Следующий GET сверяет владельца, неизменяемость и точное содержимое публичного `Opaque` Secret. Совпадающие объекты сохраняются как есть, расхождение останавливает проверку. Роль разрешает `get`, `create` и `patch` только этих имён, без `list`, `watch`, `delete` или создания через POST коллекции. Эти пять объектов содержат только сертификаты CA из проверенных проекций trust-manager. `openbao-platform-controller` продолжает аудит ролей OpenBao и сообщает готовность после проверки обеих частей. Вместо прежних Job публикации профилей работает этот цикл сверки. [Ограничение Role](../../deploy/platform/shared/templates/consumer-ca.yaml), [цикл контроллера](../../cmd/iori-adapter/bao_controller.go).

### Проверка выданных сертификатов

cert-manager управляет закрытыми ключами и выпуском конечных сертификатов. trust-manager распространяет публичные CA. Для отдельных протоколов приложениям требуется ещё открытый ключ или отпечаток конкретного сервиса. [Контроллер платформы](../../cmd/iori-adapter/bao_controller.go) проверяет текущий CertificateRequest по UID владельца, ревизии Certificate, подтверждению выпуска, публичному ключу CSR, SAN, назначениям и цепочке. После повторной сверки он публикует только согласованные публичные поля в заранее выделенных ConfigMap. Отдельного `bao-certificates-verify` нет. Для этой проверки контроллеру не требуется читать TLS Secret с закрытым ключом.

Рабочий сертификат OpenBao сначала выпускается через доступный загрузочный слушатель на 8215. До готовности платформы контроллер проверяет, что рабочее соединение на 8200 уже предъявляет выданный сертификат. Проверки остальных потребителей выполняются независимо по мере установки их релизов.

## Когда контроллер HTTPS меняет OpenBao

В штатном Kind активный компонент `componentId: app` с `kind: web` без поля `route` запрашивает управляемый входящий HTTPS. Отдельного действия пользователя для настройки OpenBao или cert-manager нет. Явный `route` ссылается на уже зарегистрированный маршрут. Приостановка компонента сама по себе не означает отзыв.

[Контроллер HTTPS](../../internal/issuercontrol/reconciler.go) в `prt-openbao` работает одним процессом в Pod `iori-managed-https-issuer-owner`. Через две секунды после завершения цикла он снова читает назначения из Iori API. При ошибке получения заданий пауза увеличивается до пяти секунд. До каждого изменения контроллер заново проверяет назначение, идентичность нагрузки и исходный срок допуска.

Kubernetes проецирует три короткоживущих JWT одного ServiceAccount. Первый используется только с kube-apiserver, два других имеют разные аудитории OpenBao. [Сам контроллер](../../internal/kindidentity/bao_route_issuer_login.go) через HTTPS выполняет `POST /v1/iori-managed-https/auth/k8s-managed-https/login` с полями `role` и `jwt`. OpenBao обращается к Kubernetes TokenReview. Контроллер проверяет роль, ServiceAccount, UID, политику и срок ответа. Токены OpenBao остаются в памяти. При следующем входе файлы JWT открываются заново.

| Условие | Действие в пространстве OpenBao `iori-managed-https` |
|---|---|
| Есть актуальное назначение | От имени `iori-managed-https-issuer-reader` контроллер читает CA и политики, затем выполняет `GET` ролей по `pki-managed-https/roles/<namespace>-<sa>` и `auth/k8s-managed-https/role/bao-<sa>`. |
| Роль отсутствует, получен HTTP 404 | После повторной проверки назначения контроллер входит с ролью `iori-managed-https-issuer-owner`, выполняет `POST` на точный путь и сверяет результат через `GET`. При потере ответа состояние проверяется до повторной записи. |
| Обе роли уже совпадают | Запись и новый вход с правами записи не требуются. Контроллер проверяет объекты Kubernetes и сообщает UID Issuer в Iori API. Получение сертификата выполняет cert-manager. |
| Значения расходятся, чтение запрещено или API недоступен | Контроллер останавливает изменение. При HTTP 401 или 403 он сбрасывает только отклонённый токен. Следующий цикл заново проверяет состояние и полномочия. |
| Iori API подтвердил отзыв прежнего назначения | Контроллер проверяет владельца и идентичность удаляемых объектов, отзывает доступ и выполняет `DELETE` только для собственных совпадающих ролей. Уже отсутствующая роль не требует записи. |

Раздельные роли нужны для правил OpenBao. На версии 2.7.3 обязательные параметры записи на общем токене блокируют обычный GET этих же путей. Две роли одного контроллера сохраняют ограничения на запись без отдельных контейнеров. [Политики](../../internal/kindidentity/bao_route_issuer_policy.go) · [Проверка ролей и отзыва на OpenBao](../../internal/kindidentity/bao_route_issuer_integration_test.go) · [Kubernetes Auth](https://openbao.org/docs/auth/kubernetes/)

## Регистрация пользовательской базы

В профиле `iori-database` контроллер платформы OpenBao обращается к `iori-api-projection.prt-iori.svc.cluster.local:11443`. API проверяет назначение клиентского сертификата, его SPIFFE URI и закреплённый открытый ключ. Удостоверение, с которым контроллер CNPG запрашивает состояние проверки записи на этом же порту, не даёт доступа к методам регистрации.

| Запрос к Iori API | Что означает успешный ответ |
|---|---|
| `POST /internal/iori/v1/database-controller-work` | Получена ограниченная страница кандидатов для сверки. Курсор привязан к установке, клиенту и цели. |
| `POST /internal/iori/v1/database-enrollment-confirm` | API повторно сверил актуальное поколение регистрации, адрес окружения и назначение с подтверждённым WAL. |
| `POST /internal/iori/v1/database-enrollment-report` | Приняты открытые данные аудита для этого поколения. `pending` требует независимого подтверждения, `revoked` прекращает допуск. |
| `POST /internal/iori/v1/database-enrollment-witness` | Исполнитель записи прочитал подтверждение конкретного назначения. Для этого метода требуется отдельное удостоверение и аудитория `iori://kind/database-writer-evidence`. |
| `POST /internal/iori/v1/database-initial-binding-confirm` | Активный писатель подтвердил принятый заказ до первой записи в KV. |
| `POST /internal/iori/v1/database-publication-confirm` | Подтверждены публикация и актуальное назначение того же окружения. |
| `POST /internal/iori/v1/database-current-publication-confirm` | Контроллер получил состояние заказа для текущей выдачи или перепроверки права. |
| `POST /internal/iori/v1/database-publication-read-claim` и `database-publication-read-complete` | Писатель назначенного окружения получил запрос чтения и вернул публичное подтверждение. |
| `POST /internal/iori/v1/database-publication-activate` | Контроллер OpenBao передал квитанцию публикации. Ответ с `completed=false` означает, что исполнитель ещё не подтвердил активацию. |
| `POST /internal/iori/v1/database-publication-activation-pull` | Исполнитель получил ожидающую квитанцию для своей сессии и области действия либо подтверждение отсутствия работы. |
| `POST /internal/iori/v1/database-publication-activation-complete` | Исполнитель подтвердил обработку той же квитанции. API повторно сверил действующее назначение. |

Для чтения перед записью и после неё контроллер OpenBao обращается к [центральному API](../../internal/apiruntime/database_publication_reads.go). Тот сохраняет запрос с уникальным nonce не более чем на три секунды действия и принимает результат только от занявшей запрос сессии писателя. Перед ответом он заново сверяет назначение, ревизию, поколение WAL и отзыв регистрации. В журнале нет паролей, токенов или DSN. Прямого доступа от контроллера OpenBao к порту 20443 контроллера Iori нет.

[Исполнитель активации](../../internal/apiconfig/assignment_database_publication_activation.go) работает в текущей сессии контроллера Iori. Он проверяет публикацию через закреплённые имя и OID читателя окружения. Отдельный клиент PostgreSQL получает в схеме аренды только EXECUTE на `activate_publication`. [Проверка полномочий](../../internal/dborderowner/openbao_publication_activator.go) выполняется при подключении и перед записью. Изменение разрешений, устаревшее решение и конфликт поколения останавливают активацию. После потери подтверждения WAL повтор сверяет ту же пару. Отдельный релиз и Job для активации удалены.

[Обработчик активации](../../internal/apiruntime/database_publication_activations.go) связывает квитанцию с поколениями регистрации, назначения и WAL, сессией записи и сроком действия. Повторная отправка совпадающей квитанции возвращает актуальный статус. При конфликте API возвращает HTTP 409. Если ответ потерялся, контроллер повторяет сверку с тем же запросом. Изменение прав или назначенной пары ролей закрывает доступ и к ранее зафиксированному результату.

До записи отчёта API проверяет срок действия, поколение и привязку к серверу OpenBao. При смене назначения прежнее подтверждение использовать нельзя. Получение `pending` само по себе не открывает доступ к базе. При расхождении проверьте состояние WALAdmission, поколение назначения и срок действия сертификатов. Токены OpenBao, секреты базы и закрытые ключи в журнал отчёта не входят.

[Обработчик API](../../internal/apiruntime/database_enrollment_submission.go) · [Чтение и повторная проверка](../../internal/apiconfig/database_enrollment_reports.go) · [Блокировка поколения](../../internal/dborderowner/scope_directory_enrollment_witness.sql)

## Как Kubernetes вызывает вебхук

Вебхук работает в `iori-controller` на порту Pod `9444` через порт Service `443` по обычному серверному TLS. Он предъявляет пару `tls-iori-controller-admission-server`.

| Направление | Что проверяется |
|---|---|
| Контроллер → Kubernetes API | Kubernetes проверяет токен ServiceAccount `prt-iori/iori-controller` и применяет RBAC. |
| Kubernetes API → `iori-controller-native-create.prt-iori.svc:443` | Клиент Kubernetes проверяет имя Service и цепочку серверного сертификата. Для этого соединения достаточно обычного TLS. |

Родительский чарт Iori по [инвентарю bao-certificates](../../deploy/kind-mvp/prerequisites/helm/bao-certificates/files/inventory.yaml) заказывает у OpenBao через `Issuer/bao-native-admission` один серверный сертификат. Cert-manager сохраняет пару в `Secret/tls-iori-controller-admission-server`. На обеих конфигурациях вебхука чарт Iori указывает `cert-manager.io/inject-ca-from: prt-iori/tls-iori-controller-admission-server`. [CA Injector](https://cert-manager.io/docs/concepts/ca-injector/) использует указанный в аннотации объект `Certificate` как источник CA, заполняет `clientConfig.caBundle` всех шести записей и обновляет его при смене CA. [Слушатель](../../internal/apiconfig/admission_listener.go) перечитывает пару при новом соединении. При неверной паре TLS завершается ошибкой. Ключ на узел управления не копируется.

Kubernetes передаёт в `POST` объект `AdmissionReview`. Поле `request.userInfo` описывает инициатора исходной операции и не удостоверяет отправителя HTTP-запроса. Например, Deployment создаёт контроллер Iori, а Pod его ReplicaSet обычно создаёт контроллер Kubernetes. Исходный токен не пересылается. Вход ограничен внутренним Service и NetworkPolicy на TCP 9444. В профиле одного узла Kind для этого разрешён адрес шлюза `10.244.0.1/32`. Сам узел и его привилегированные процессы входят в границу доверия. Обычные приложения не должны получать сеть узла или привилегии узла. На другой площадке проверьте фактический источник запросов и исполнение сетевых правил CNI.

Обработчик сверяет операцию и объект с подготовленным планом и текущим состоянием. Проверки Pod учитывают владельца и ServiceAccount приложения. При недоступности вебхука действует `failurePolicy: Fail`. [Тест транспорта](../../internal/apiconfig/native_create_transport_unix_test.go) проверяет установку соединения без ключа клиента, доверие к CA, имя сервиса, ротацию и отказ при недопустимой операции.

Обработчики и их действия определены в [регистрации маршрутов](../../internal/apiconfig/native_create_admission.go) и [чарте контроллера](../../deploy/iori/templates/assignment-controller.yaml).

| Путь | Действие |
|---|---|
| `/validate/native-create` | Сверяет подготовленное создание Namespace, ServiceAccount или Deployment с фактической операцией. Перед разрешением реального CREATE сохраняет UID запроса и предполагаемого объекта. При dry-run пропускает запись. |
| `/validate/native-update` | Проверяет изменение Deployment и его подресурса scale по действующему назначению. |
| `/validate/native-material-create` | Проверяет создание ConfigMap с материалами доставки. |
| [`/validate/managed-https-create`](../../internal/nativeadmission/managed_https_admission.go) | Сверяет создание Service, NetworkPolicy, Certificate, EnvoyProxy, Gateway и HTTPRoute с планом HTTPS конкретного компонента. Для Service, NetworkPolicy и HTTPRoute также проверяет UPDATE. |
| `/mutate`, `/validate` | Подготавливает и проверяет управляемый Pod. Для реального разрешённого Pod Deployment связывает UID с проверенным планом и существующей идентичностью приложения. |

[Решение о допуске](../../internal/assignmentcontroller/native_create_witness.go) ещё не доказывает, что Kubernetes сохранил объект. Контроллер отдельно проверяет объект и его владельца. UID экземпляра нужен для этого сопоставления. Права на секреты выдаются общей учётной записи приложения.

## Откуда берутся ключи приложений

В базовом профиле Pod содержит только `controller`. Для [аудита настроек](../../internal/kindidentity/bao_audit.go) контроллер сам входит через `POST /v1/auth/k8s-kind/login` с ролью `openbao-platform-controller`. Kubernetes выдаёт ограниченный Pod и аудиторией JWT на 600 секунд. Контроллер заново открывает файл при каждом входе, сверяет UID Pod, привязку роли к ServiceAccount и срок ответа. В памяти остаётся ограниченный сроком токен отдельной операции. Только подтверждённое отсутствие роли в OpenBao допускает вход с полномочиями `openbao-platform-role-writer`. При недоступности API, отказе в доступе или расхождении параметров контроллер не перезаписывает роль.

В профиле `iori-database` первым запускается тот же контроллер в режиме [постоянного init-контейнера](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/). После успешной сверки по TLS его `startupProbe` получает HTTP 200 на `/readyz`. Тогда kubelet запускает один OpenBao Agent для доставки двух ключей подписи БД в каталог в памяти. У агента только его собственная проекция JWT и два разрешённых пути чтения. Для первоначальной публикации CA и проверки политик эти ключи не требуются.

[Сверка ключей](../../internal/kindidentity/bao_platform_keys.go) выполняется в существующем `openbao-platform-controller`. Для Envoy, Kaname и Iori он проверяет активность namespace, ожидаемый Deployment и его UID, владельца ConfigMap `bao-agent-keys-state` и наличие исходных версий в KV. Один Job на каждый namespace больше не требуется.

| Действие | Для чего оно нужно |
|---|---|
| Контроллер с ролью чтения выполняет `GET /v1/platform-secrets/config` и `GET /v1/platform-secrets/metadata/<K>` | Проверка обязательного CAS, существования и пригодности исходной версии без чтения материала ключа. |
| Контроллер через `POST /v1/auth/k8s-kind/login` получает отдельный ограниченный токен записи | Разрешена первоначальная запись только по путям каталога. У потребителей свои роли чтения. |
| При подтверждённом отсутствии ключа до запечатывания контроллер вызывает `POST /v1/platform-secrets/data/<K>` с `cas=0` | Первая запись выигрывает гонку. При повторе проверяется версия, перезапись существующего ключа запрещена. |
| После проверки всех ключей контроллер повторно читает Deployment и запечатывает `bao-agent-keys-state` | Ожидаются `immutable=true`, `phase=ready` и `format=1`. При утрате ключа после подтверждения установка требует восстановления исходной версии. |
| Agent приложения выполняет Kubernetes Auth и читает собственные пути KV | Доставляет файлы в Pod. Helm хранит ссылки и публичные параметры. |

### Для чего нужны девять записей

| Путь K в [каталоге](../../internal/platformsecrets/catalog.go) | Что использует ключ |
|---|---|
| `prt-envoy/envoy-oidc/v1` | Envoy проверяет целостность данных OIDC. При загрузке Wasm он также использует ключ как соль для формирования непредсказуемых путей. |
| `prt-kaname/jwks-encryption/v1` | Kaname защищает закрытый ключевой материал, связанный с публикуемым набором JWKS. |
| `prt-kaname/second-factor-encryption/v1` | Kaname шифрует данные второго фактора. |
| `prt-kaname/mail-codes/v1` | Kaname защищает коды подтверждения электронной почты. |
| `prt-iori/preconditions/v1` | [HMAC предусловий](../../internal/service/precondition.go) позволяет выявить подмену условия изменения ресурса. |
| `prt-iori/cursors/v1` | [Курсоры списков](../../internal/service/catalog.go) защищены AES-GCM, что исключает незаметное редактирование позиции чтения клиентом. |
| `prt-iori/vault-digests/v1` | [HMAC входных данных](../../internal/vaultinput/input.go) используется для сверки повторов запроса без помещения исходного секрета в отпечаток операции. |
| `prt-iori/cli-session/v1` | [Защита сессий CLI](../../internal/cliportal/session_seal.go) позволяет разным репликам API расшифровать одну сессию. |
| `prt-iori/vault-route-body/v1` | API и прокси сверяют HMAC тела запроса к хранилищу. Из этих девяти записей роль прокси читает только эту. |

Ключ подписи аренды БД создаётся отдельно при подготовке профиля БД. В `prt-iori/iori-d5-lease-key` хранится только открытый ключ Ed25519 с привязкой к установке. Контроллер подтверждает исходную запись в OpenBao и не заменяет её при утрате.

## Как Kaname публикует модель

Helm передаёт три манифеста через `kaname-authority-delivery`. В Pod Kaname работают OpenBao Agent, конечный init-контейнер Goose, нативный мигратор модели и основной процесс. Бинарников Iori в этом Pod нет.

[Контроллер платформы](../../internal/kindidentity/kaname_model.go) проверяет UID и состояние `kaname-postgres`. Клиентский сертификат допускает роль `kaname_publication_reader`, которая читает только идентификаторы базы и публичное подтверждение установки через две SQL-функции. До запуска миграций контроллер фиксирует UID Cluster, system identifier и OID базы в `kaname-model-database`. После применения модельный мигратор ждёт подтверждения. Контроллер сверяет три манифеста, миграцию, привязку федерации и исходную ревизию модели и запечатывает `kaname-publication-receipt`. Лишь затем мигратор завершает работу. При повторном запуске проверяется сохранённое происхождение модели.

## Регистрация трёх клиентов CLI

[Контроллер OpenBao](../../internal/apiconfig/gateway_bootstrap.go) регистрирует три клиента Kaname. Проверка модели и выдача клиентских TLS-сертификатов разрешают служебный вызов. Для пользовательского входа нужны отдельные адреса возврата, аудитории и реквизиты зарегистрированных клиентов.

| Назначение | Клиент в Kaname | Origin портала для `/cli/v1/oauth/callback` | Ожидаемый `aud` |
|---|---|---|---|
| `primary` | `iori-cli-primary` | `https://iori-api.prt-iori.svc.cluster.local` | `https://iori-api.prt-iori.svc.cluster.local` |
| `registration` | `iori-cli-registration` | `https://iori-registration-login.prt-iori.svc.cluster.local` | `https://kaname.prt-kaname.svc.cluster.local:9096` |
| `vault` | `iori-cli-vault` | `https://iori-vault-portal.prt-iori.svc.cluster.local` | `https://openbao.prt-openbao.svc.cluster.local:8200` |

### Какие запросы выполняет регистрация

1. Через Kubernetes GET контроллер проверяет все три записи `prt-iori/iori-api-oauth-<purpose>-receipt`. По отдельной роли Kubernetes Auth он проверяет `claim` и метаданные `credentials` в `platform-secrets` под `prt-iori/cli-oauth/<purpose>/v1`. Роль записи не читает сохранённый client secret.
2. По mTLS на `kaname-internal.prt-kaname.svc.cluster.local:9091` вызывается gRPC `/kaname.cloud.iam.v1.InternalBootstrapTokenService/MintBootstrapToken`. Затем `GET https://kaname.prt-kaname.svc.cluster.local:9098/iam/v1/me` подтверждает служебный субъект токена по отдельному TLS-каналу. [Получение и проверка токена](../../internal/kanameauthority/interactive_client_identity.go).
3. Контроллер резервирует попытку через Kubernetes PUT с `resourceVersion`, читает результат и создаёт `claim` с `cas=0`. В привязку входят UID записи, установка, профиль и адрес возврата.
4. [Клиент Kaname](../../internal/kanameauthority/interactive_client.go) ровно один раз для этой попытки вызывает gRPC `/kaname.cloud.iam.v1.InternalInteractiveClientService/Create`. Передаются имя, redirect URI и метки. Основной профиль использует аудиторию по умолчанию, два других выбирают её явно. Ответ проверяется вызовом `/kaname.cloud.iam.v1.InternalInteractiveClientService/Get` по ID созданного ресурса.
5. Контроллер сохраняет реквизиты через POST с `cas=0`, проверяет метаданные KV и запечатывает публичные идентификаторы. При потере ответа на запись сверяет исходную попытку. Если исход создания клиента в Kaname неизвестен, повторная регистрация блокируется. [Правила возобновления](../../internal/kubeobserve/portal_enrollment_publisher.go).
6. OpenBao Agent API читает сохранённые реквизиты. В Pod `iori-gateway` kubelet монтирует `client-id` из двух квитанций `primary` и `registration`. Оба поля обязательны. До их появления kubelet повторяет монтирование. В шлюзе один основной контейнер без init-контейнеров, токена и разрешений Kubernetes API. Он читает свои файлы один раз при запуске. Проекции идентификаторов `primary` и `vault` для маршрута OpenBao в `iori-proxy` также обязательны.

### Куда направляет запросы готовый gateway

Envoy передаёт эти публичные маршруты в `Service/iori-gateway:443` по HTTPS. Сетевые правила разрешают вход в gateway от Pod публичного Envoy, а в `iori-api` на публичный порт приложений — от Pod `iori-gateway`. Gateway проверяет разрешённые хосты и маршруты и сохраняет внешний `Host` для OAuth. Для входа пользователей он передаёт только проверенный адрес клиента из `X-Iori-Gateway-Client-IP`, который устанавливает Envoy. [Маршруты Iori](../../deploy/iori/templates/portal-edge.yaml), [маршруты Kaname](../../deploy/platform/kaname/templates/auth-edge.yaml), [обработка HTTP](../../internal/platformgateway/proxy.go).

| Назначение | Соединение от gateway |
|---|---|
| API Iori, включая порталы CLI | HTTPS к `iori-api.prt-iori.svc.cluster.local:443` с CA `backend-servers`. |
| Вход Kaname | mTLS к `kaname-internal.prt-kaname.svc.cluster.local:9100` с выделенной идентичностью для Login. |
| OAuth discovery, authorize и token | HTTPS к `kaname.prt-kaname.svc.cluster.local:9096`. |
| Каталог Kaname | HTTPS к `kaname.prt-kaname.svc.cluster.local:9098`. |
| Проверка доступа gateway | Внутренний IAM gRPC на `kaname-internal.prt-kaname.svc.cluster.local:9091` и HTTPS introspection на `:9097/internal/tokens/introspect` с отдельной клиентской TLS-идентичностью. Проверки API Iori и каталога имеют разные `aud` и client ID. |

В родительском чарте Kaname из пакета v68 параметр `authEdge.projectCreationEnabled` включает точный `POST /iam/v1/projects` для запросов с `Content-Type: application/json` и Bearer-токеном, а также `GET /operations/<id>` для идентификаторов операций Kaname с префиксом `iop`. Для включения нужны `authEdge.enabled` и `authEdge.catalogReadsEnabled`. При отключении создания проектов чтение операции остаётся доступно, если включён профиль регистрации дочерних ресурсов, членства или выдачи прав на Project. [Шаблон HTTPRoute](../../deploy/platform/kaname/templates/auth-edge.yaml).

В пакете v69 профиль `authEdge.projectGrants.enabled` добавляет в HTTPRoute чтение `GET /iam/v1/projects/{projectId}/ioriGrants`. Envoy требует Origin профиля Kaname и Bearer. Iori Gateway обращается к `GET /iam/v1/accessBindings:listByScope` от имени текущего пользователя. Из единственного ID проекта он формирует область `iam.project` и ресурс `project`. В ответ попадают только видимые назначения ролей, которые создаёт `project grant`. Метки, идентификаторы страниц Kaname и другие роли в CLI не передаются. Прямой доступ к методу перечисления Kaname через этот маршрут закрыт.

## Как активируется вход пользователей в OpenBao

[Второй цикл того же контроллера](../../internal/kindidentity/bao_authorization.go) работает независимо от регистрации клиентов. Для него предусмотрена собственная аудитория Kubernetes Auth. Контроллер перепроверяет UID и версии исходных записей перед публикацией `profile.json`.

1. Контроллер читает через Kubernetes GET две ConfigMap в `prt-iori` — `iori-api-oauth-vault-receipt` и `iori-projection-public`. Проверяет привязку квитанции и открытые отпечатки ключей.
2. Через HTTPS проверяет OpenBao `GET /v1/sys/health` и Kaname `GET https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json`.
3. С отдельным токеном выполняет GET путей `/v1/auth/iori-kind/config`, `/v1/auth/iori-workload/config`, `/v1/auth/iori-workload/role/kaname` и `/v1/auth/iori-kind/role/kaname`. При подтверждённом отсутствии последней роли создаёт её через POST по тому же пути и повторяет GET. Существующая роль с другими параметрами останавливает установку.
4. [Роль пользователя](../../internal/kindidentity/bao_login.go) ограничена аудиторией OpenBao, точным `client_id` клиента `vault` и `kaname_principal_type=user`. Субъект берётся из `sub`. Рабочие процессы используют отдельный путь `iori-workload`, аудиторию с суффиксом `/workload` и тип `service_account`.
5. [Проверка профиля политик](../../internal/kindidentity/bao_projection_readback.go) читает `GET /v1/sys/mounts/auth/<mount>`. Для четырёх служебных ролей сверяются `GET /v1/auth/iori-projection-cert/certs/<role>`, `GET /v1/sys/policies/acl/<role>` и `GET /v1/identity/entity/name/<role>`. После перепроверки входных ConfigMap Job впервые публикует через PATCH и контрольный GET открытый профиль `prt-iori/openbao-iori-projection-cert-profile`. Совпадающий неизменяемый профиль повторно не записывается.
6. Во время работы [защищённый маршрут](../../internal/vaultpath/openbao.go) передаёт в OpenBao JWT пользователя вместе с запросом к KV через inline authentication для `auth/iori-kind/login`, роль `kaname`. Права на конкретные объекты проверяются отдельно.
