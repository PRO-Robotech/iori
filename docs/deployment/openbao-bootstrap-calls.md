# Кто вызывает API при установке Iori на Kind

Команды Helm приведены в [инструкции установки](openbao-kind.md). Здесь описаны вызовы, предусмотренные текущими шаблонами Kind и кодом адаптера для OpenBao 2.7.3. Измерения раннего прогона вынесены отдельно. В путях OpenBao префикс `/v1` относится к HTTP API, а `/v1` на конце некоторых логических имён обозначает версию формата Iori.

## Как создаётся и распространяется доверие OpenBao

[Порядок релизов](../../scripts/release_namespace_charts.py) начинается с `cert-manager`, `trust-manager` и `openbao`. Релиз `trust-manager` заранее резервирует пустую ConfigMap `prt-trust-manager/openbao-trust-source` с владельцем Helm. Релиз OpenBao определяет PKI и правила её распространения. Потребители устанавливаются после него. [Шаблон резервации](../../deploy/platform/trust-manager/templates/openbao-trust-source.yaml), [шаблон Bundle](../../deploy/platform/openbao/templates/trust-bundles.yaml).

### OpenBao postStart и исходный каталог CA

`openbao-post-start` работает в контейнере OpenBao. Локальное HTTPS-соединение идёт на `127.0.0.1:8216` с проверкой имени OpenBao по начальному CA. Для Kubernetes API используются отдельно доверенный CA и токен ServiceAccount `prt-openbao/openbao`. Cert-manager до первого запуска OpenBao выпускает начальный CA и серверный сертификат через локальные `Issuer`. Начальная пара хранится в Secret, а публичный каталог PKI появляется после инициализации. [Слушатели OpenBao](../../deploy/platform/openbao/values.yaml), [bootstrap-сертификаты](../../deploy/platform/openbao/templates/bootstrap-certificates.yaml), [код postStart](../../internal/kindidentity/shamir.go).

| Вызов | Действие |
|---|---|
| OpenBao `GET /v1/sys/seal-status` | Читает статус перед начальной записью и проверяет состояние после unseal. |
| Kubernetes `GET` и `PATCH /api/v1/namespaces/prt-openbao/secrets/openbao-shamir` | Проверяет и фиксирует попытку инициализации с привязкой к UID и `resourceVersion`. Для первичной резервации выполняет `POST /api/v1/namespaces/prt-openbao/secrets`, ограниченный admission-политикой. |
| OpenBao `PUT /v1/sys/init`, `PUT /v1/sys/unseal` | `sys/init` выдаёт пять долей Shamir с порогом три. Bootstrap сохраняет их в `openbao-shamir` и передаёт необходимое число долей локальному OpenBao. При неопределённом исходе `sys/init` запуск останавливается с записанной попыткой. При обычном перезапуске используется исходный завершённый Secret с идентификатором `cluster_id` OpenBao в аннотации. |
| OpenBao `POST /v1/sys/mounts/<mount>`, `POST /v1/pki-root/root/generate/internal` и операции промежуточных CA | Создаёт корень и выделенные центры. Промежуточные CA генерируются через `POST /v1/pki-<issuer>/intermediate/generate/internal`, подписываются через `POST /v1/pki-root/issuer/<id>/sign-intermediate` и устанавливаются через `POST /v1/pki-<issuer>/intermediate/set-signed`. Bootstrap сверяет публичные ключи, цепочки и ограничения CA. Закрытые ключи PKI остаются в OpenBao. |
| Kubernetes `GET` и `PATCH /api/v1/namespaces/prt-trust-manager/configmaps/openbao-trust-source` | Заполняет заранее созданную ConfigMap единственным полным набором CA, фиксирует её неизменяемость и подтверждает результат через GET. OpenBao имеет только `get` и `patch` этого имени в `prt-trust-manager`. |
| OpenBao `POST /v1/auth/token/revoke-self` | Отзывает начальный root-токен. Он не записывается в Kubernetes. После успешной настройки и отзыва postStart завершает запись состояния Shamir. |

Источником служит только `prt-trust-manager/openbao-trust-source`. В `prt-openbao` больше нет ConfigMap `openbao-pki` и `openbao-ca`. Базовый каталог содержит ровно 29 полей `data`, включая `root.crt`, отдельные `<issuer>.ca.crt` и два PostgreSQL `<issuer>.anchor.crt`. `PATCH` допускается для пустого резерва с ожидаемым владельцем Helm, прежним UID и текущей `resourceVersion`. Он одновременно устанавливает `immutable: true`, аннотацию `iori.pro-robotech.io/openbao-pki-uid` с UID объекта и `iori.pro-robotech.io/openbao-pki-sha256` с SHA-256 сериализованной JSON-карты PEM. При чтении проверяются владелец, UID, отпечаток и сертификаты. При активном namespace admission-политика запрещает удаление и пересоздание источника и допускает только начальную запись от OpenBao. Для целевых ConfigMap она разрешает запись только от trust-manager. Отдельная неизменяемая квитанция `prt-openbao/openbao-iori-jwt-bootstrap` сохраняет UID и отпечаток каталога, отпечаток CA Kaname и параметры сверки JWT без копии PEM. [Публикация и проверка каталога](../../internal/kindidentity/shamir_ca.go), [правила admission](../../deploy/platform/openbao/templates/trust-guard.yaml), [квитанция JWT](../../internal/kindidentity/bao_login_public.go).

Для каждого CA OpenBao подготавливает один блок PEM с переносами LF между строками. Сразу после `-----END CERTIFICATE-----` данные заканчиваются. Это формат, который trust-manager 0.26.0 выдаёт для одиночного CA. До публикации и первой настройки JWT используется одинаковое представление. Контроллер проверяет SHA-256 точных байтов и цепочку каждого сертификата. Дополнительный перевод строки, повторный PEM-блок или несовпадение дайджеста останавливают выдачу публичных CA потребителям. При действительной ошибке формата исправьте исходную поставку и повторите установку на чистом стенде. Правка ConfigMap вручную нарушит проверку.

### Cert-manager и выпуск конечных сертификатов

Для обычных платформенных сертификатов Helm через `lookup` читает исходный каталог и целевые ConfigMap в `prt-openbao`. Шаблон сверяет UID и отпечаток каталога, владельца Bundle, его хеш и точное совпадение PEM с одним полем источника. Из `trust-openbao-server` он берёт CA для `spec.vault.caBundle` локального `Issuer`. Так `Issuer` получает доверие к рабочему OpenBao на `:8200` ещё при установке релиза, до появления копий CA в своём namespace. Для самого рабочего сертификата OpenBao `Issuer` использует отдельный listener `:8215` и начальный TLS CA. [Проверка Helm `lookup`](../../deploy/platform/shared/templates/_public-trust.tpl), [профили Issuer](../../deploy/platform/shared/templates/certificates.yaml), [сертификаты OpenBao](../../deploy/platform/openbao/templates/working-certificates.yaml).

Cert-manager создаёт ключ и CSR. Через `POST /api/v1/namespaces/<namespace>/serviceaccounts/bao-<role>/token` он получает временный JWT конкретной роли. OpenBao проверяет его через Kubernetes TokenReview при входе в `/v1/auth/k8s-kind/login` и выдаёт токен с разрешением на `/v1/pki-<issuer>/sign/<role>`. Cert-manager отправляет CSR на этот путь и сохраняет выданный сертификат вместе с ключом в TLS Secret данного профиля. Для вебхуков CA injector заполняет `clientConfig.caBundle` по аннотации соответствующего объекта. Для вебхука самого trust-manager используется его собственный `SelfSigned` Issuer и `Secret/trust-manager-tls` в `prt-trust-manager`. [Профили TLS](../../deploy/platform/shared/templates/certificates.yaml), [настройка trust-manager](../../deploy/platform/trust-manager/values.yaml).

### Какие CA распространяет trust-manager

В базовом профиле 29 объектов `Bundle`, по одному на каждое поле каталога. Один корень OpenBao подписывает 26 промежуточных CA. Для выпуска 60 сертификатов компонентов по инвентарю нужны 24 из них. В частности, девять сертификатов Iori PostgreSQL выпущены одним CA, ещё пять сертификатов Kaname PostgreSQL другим. Дополнительный `operator-client` служит для проверки клиента обслуживания. Два самоподписанных сертификата PostgreSQL используют существующие ключи соответствующих CA. Благодаря раздельным хранилищам доверия один кластер не принимает сертификат реплики другого кластера с тем же именем `streaming_replica`.

В поставляемой установке список из 36 ролей Iori задан [профилем iori-base](../../deploy/kind-mvp/prerequisites/helm/bao-certificates/files/iori-base.yaml). Центр `d5-binding-client` уже включён для проверки клиентских сертификатов OpenBao. Базовый профиль исключает центры `d5-lease-client`, `d5-reference-client`, `owner-control-client` и `plan-owner-client`. Проверка полного каталога выполняется отдельно.

В отдельном профиле `iori-database` [инвентарь](../../deploy/platform/shared/templates/_trust-manager.tpl) добавляет десять ролей Iori и один Bundle `trust-d5-lease-client` для `prt-openbao` и `prt-iori`. Верификатор сверяет SHA-256 отсортированных имён 46 ролей и проверяет каждый сертификат до публикации восьми записей Iori и семи отпечатков D5. Прокси получает из этих двух карт открытые отпечатки трёх клиентов и двух серверов. При каждом TLS-соединении он проверяет выпустивший CA, DNS, SPIFFE, назначение и ключ предъявленного сервером сертификата. Такой же ключ при продлении сохраняет доступ. Смена ключа требует новой подтверждённой привязки.

Для этого профиля при **первой** установке выбирают `certificateProfile=iori-database` в trust-manager, OpenBao и Iori, а также `openbao.server.extraEnvironmentVars.IORI_CERTIFICATE_PROFILE=iori-database` в OpenBao и `openBaoBindingLease.enabled=true` в Iori. Расхождение профилей останавливает установку. Этот режим проверен отдельно на уровне шаблонов и Go. Для заказа пользовательской базы ещё требуется полномочный обработчик заказа. В опубликованной последовательности установки сохранён базовый профиль.

Для `root.crt` цель называется `trust-openbao-root`, для `<issuer>.ca.crt` — `trust-<issuer>`, для `<issuer>.anchor.crt` — `trust-<issuer>-anchor`. Каждая целевая ConfigMap содержит ровно один сертификат. Стандартный ключ — `ca.crt`. Для PostgreSQL Kaname закреплённый дочерний чарт ожидает `bao-certificates-trust` и ключ `kaname-postgres.ca.crt`. Один Bundle доставляет его в `prt-kaname` и `prt-openbao`. [Шаблоны Bundle и выбора namespace](../../deploy/platform/openbao/templates/trust-bundles.yaml), [правило формирования целей](../../deploy/platform/shared/templates/_trust-manager.tpl), [патч PostgreSQL Kaname](../../deploy/kind-mvp/prerequisites/kaname/patches/postgres-mtls.patch).

ServiceAccount trust-manager читает ConfigMap, Namespace и Bundle, обновляет статус Bundle и публикует события. Права на запись ограничены именованными ConfigMap в тех namespace, где чарт создаёт `RoleBinding`. Контроллер применяет `PATCH /api/v1/namespaces/<namespace>/configmaps/<bundle>` с Server-Side Apply. Если цель ещё отсутствует, Kubernetes проверяет также `create` того же имени из URL. Права на `bundles/finalizers` в базовом профиле выданы только для 29 конкретных Bundle, чтобы установить ссылку владельца с `blockOwnerDeletion`. Контроллер отбрасывает просроченные сертификаты и сертификаты без признаков CA. Системный набор корней и цели типа Secret отключены, чтение Secret ограничено собственным namespace trust-manager. [Настройки и RBAC](../../deploy/platform/trust-manager/templates/rbac.yaml), [права целей](../../deploy/platform/shared/templates/_trust-manager.tpl).

### Пять публичных CA Secret для cert-manager, PostgreSQL и Kyverno

CloudNativePG и вебхуки Kyverno ожидают доверенный CA в Secret. Вместо выдачи trust-manager доступа к Secret приложений эту доставку выполняет существующий Deployment `openbao-platform-controller`. В базовом профиле он читает 29 проекций из Bundle и сверяет общий SHA-256 с `openbao-iori-jwt-bootstrap` до проверки цепочек и публикации хотя бы одной цели. Для PostgreSQL контроллер сверяет, что самоподписанный trust anchor имеет тот же ключ, что и соответствующий издатель под корнем OpenBao. Для двух вебхуков Kyverno он проверяет раздельные CA. [Проекции Deployment](../../deploy/platform/openbao/templates/platform-controller.yaml), [проверка и публикация CA](../../internal/kindidentity/consumer_ca.go).

| Namespace | Имя Secret | Поле `data` |
|---|---|---|
| `prt-openbao` | `openbao-serving-ca` | `ca.crt` |
| `prt-iori` | `iori-postgres-ca` | `ca.crt` |
| `prt-kaname` | `kaname-postgres-ca` | `ca.crt` |
| `prt-kyverno` | `iori-kyverno-svc.prt-kyverno.svc.kyverno-tls-ca` | `tls.crt` |
| `prt-kyverno` | `kyverno-cleanup-controller.prt-kyverno.svc.kyverno-tls-ca` | `tls.crt` |

Для `openbao-serving-ca` контроллер ждёт успешной проверки настроек платформы. Когда именованный GET возвращает 404, контроллер устанавливает новое TLS-соединение с `openbao.prt-openbao.svc.cluster.local:8200`. Единственный доверенный издатель взят из `trust-openbao-server`. Для публикации требуется успешный `GET /v1/sys/health` без токена и перенаправлений с HTTP 200 и подтверждением, что узел инициализирован, распечатан и активен. При ошибке начальная цепочка доверия не используется. Существующий Secret с тем же CA сохраняется. [Проверка TLS](../../internal/kindidentity/consumer_ca_serving.go).

Внутри этого же релиза Issuer `bao-managed-https-issuer-server` ссылается на `openbao-serving-ca/ca.crt`. Появление источника доверия после перехода порта 8200 на рабочую пару вызывает повторную проверку Issuer. Ранее публикация серверного сертификата могла опережать его загрузку в OpenBao. [Выбор Issuer по Secret](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/issuers/checks.go#L107-L133), [обработка события](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/issuers/controller.go#L111-L134), [интервалы повторов](https://github.com/cert-manager/cert-manager/blob/v1.21.3/pkg/controller/util.go).

Контроллер через `GET /api/v1/namespaces/<namespace>` проверяет, что конкретный namespace существует и имеет фазу `Active`. После `GET /api/v1/namespaces/<namespace>/secrets/<name>` именованный SSA `PATCH` допускается только при подтверждённом 404. Следующий GET сверяет владельца, неизменяемость и точное содержимое публичного `Opaque` Secret. Совпадающие объекты сохраняются как есть, расхождение останавливает проверку. Роль разрешает `get`, `create` и `patch` только этих имён, без `list`, `watch`, `delete` или создания через POST коллекции. Эти пять объектов содержат только сертификаты CA из проверенных проекций trust-manager. `openbao-platform-controller` продолжает аудит ролей OpenBao и сообщает готовность после проверки обеих частей. Вместо прежних Job публикации профилей работает этот цикл сверки. [Ограничение Role](../../deploy/platform/shared/templates/consumer-ca.yaml), [цикл контроллера](../../cmd/iori-adapter/bao_controller.go).

Три обычных Job `bao-certificates-verify` остаются в `prt-kaname`, `prt-oci-publish` и `prt-iori`. Они получают открытые части сертификатов и CA из проекций, проверяют профиль и публикуют через `GET` → `PATCH` → `GET` закреплённые открытые данные. Kaname получает отпечатки bootstrap-ключа и TLS сервера, издатель — свой открытый ключ, Iori — пины сертификатов и проекции, в полном профиле также пины D5. Отдельный одноимённый Job релиза OpenBao выполняется как Helm `post-install` hook и проверяет собственный TLS bootstrap. [Обычные Job](../../deploy/platform/shared/templates/certificates.yaml), [валидация сертификатов](../../internal/kindidentity/bao_verify.go), [hook OpenBao](../../deploy/platform/openbao/templates/working-certificates.yaml).

### Переход с загрузочного сертификата OpenBao на рабочий

В чистом прогоне `b2b1f310` рабочий сертификат сервера был готов в 05:31:04 МСК,
OpenBao перечитал его в 05:32:08, а контроллер проверил активный TLS и опубликовал
`openbao-serving-ca` в 05:32:55. В ту же секунду cert-manager подтвердил Issuer
и выпустил `tls-iori-managed-https-issuer-server`. От перечитывания до выдачи
прошло 47 секунд. У предыдущего кандидата `8c6b6e8d` этот интервал составлял
255 секунд. До появления публичного Secret Issuer сообщал об отсутствии входных
данных. Событий `x509` от этого Issuer в прогоне `b2b1f310` не было.

У контроллера осталась отдельная причина обращений к ещё не готовому серверу.
При неудаче первого запроса через Agent он каждые пять секунд продолжал
запрашивать 69 ролей. Пока сервер предъявлял загрузочный сертификат, OpenBao
зафиксировал 1 068 отказов TLS от Pod контроллера, в том числе попытки самих
Agent. Проверка подлинности сервера оставалась включённой.

В рабочей версии контроллер начинает попытку с `GET /v1/platform-secrets/config`.
При недоступном Agent, ошибке входа, неверном ответе или отсутствии
`cas_required=true` он сразу снимает готовность и откладывает проверку ролей.
При потере транспорта в середине проверки он прекращает оставшиеся запросы.
После восстановления следующая попытка заново проверяет весь список ролей.
Проверка адресных расхождений по доступным ролям сохраняется.
Эту поправку проверяют тесты с локальным сокетом. Число запросов на чистом
стенде после неё нужно измерить на следующей сборке.

## Как Kubernetes вызывает вебхук

Вебхук работает в `iori-controller` на порту 9444. Пользовательский API Iori в этом обмене не участвует.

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

## Как работают системные Job

В каждом из трёх доменов один [Job `bao-agent-keys`](../../deploy/platform/shared/templates/initialize-keys.yaml) отвечает за первичное создание ключей. В сборке с единым чартом на namespace Job входит в свой родительский релиз. Имя Job одинаковое. Kubernetes разделяет ServiceAccount и состояние по namespace. Ключи относятся к сервису, а все его реплики используют одну версию. Перезапуск Pod приложения не запускает Job.

### Кто имеет доступ

| Namespace | Проверяемый Deployment | ServiceAccount Job | Роль записи в OpenBao | Роль чтения приложения |
|---|---|---|---|---|
| `prt-envoy` | `envoy-gateway` | `envoy-gateway-initializer` | `envoy-initializer` | `envoy-reader` |
| `prt-kaname` | `kaname` | `kaname-initializer` | `kaname-initializer` | `kaname-reader`, `kaname-signing` для почтовых кодов |
| `prt-iori` | `iori-api` | `iori-api-initializer` | `iori-initializer` | `iori-reader`, у прокси отдельная `iori-proxy-reader` |

При первом запуске [обработчик postStart OpenBao](../../internal/kindidentity/shamir.go) включает KV v2, обязывает клиентов указывать ожидаемую версию при записи и устанавливает [политики доступа](../../internal/kindidentity/bao_foundation.go). [Контроллер платформы](../../internal/kindidentity/bao_audit.go) проверяет эту настройку и параметры ролей Kubernetes Auth. Из шести ролей для трёх пар «инициализатор и читатель» он создаёт лишь отсутствующие. Если параметры существующей роли отличаются, контроллер сообщает об ошибке и остаётся неготовым.

В опубликованной последовательности Helm дожидается готовности релиза OpenBao до установки потребителей. Сам Job не опрашивает контроллер платформы. Здесь `R` обозначает конкретное имя роли из таблицы.

| Кто вызывает | Запрос к OpenBao | Назначение |
|---|---|---|
| Обработчик postStart | `POST /v1/sys/auth/k8s-kind`, `POST /v1/auth/k8s-kind/config` | Включает вход по JWT Kubernetes и настраивает доверие к API кластера. |
| Обработчик postStart | `POST /v1/sys/mounts/platform-secrets`, `GET` и при необходимости `POST /v1/platform-secrets/config` | Включает KV v2 и проверяет обязательность указания версии при записи. |
| Обработчик postStart | `POST /v1/sys/policies/acl/R` | Привязывает разрешения к нужным путям KV в политике с именем роли. |
| Контроллер, Agent аудитора | `GET /v1/platform-secrets/config`, `GET /v1/auth/k8s-kind/role/R` | Проверяет защиту записи, имена ServiceAccount и namespace, аудиторию, срок токена и политики. |
| Контроллер, [Agent создания ролей](../../internal/kindidentity/bao_reconcile.go) | `POST /v1/auth/k8s-kind/role/R` | Создаёт отсутствующую роль только после подтверждённого 404. Аудитор повторно читает результат и проверяет его целиком. |

Инициализатор получает `create` и `read` для точных путей данных и `read` для их метаданных. Ему недоступны обновление существующей записи, перечисление чужих путей, уничтожение версий и изменение самих политик. Kubernetes RBAC разрешает ему читать один Deployment и читать и менять одну ConfigMap в своём namespace. Закрывает возможность первичного создания в алгоритме Job неизменяемая отметка. Сама по себе отметка не удаляет роль в OpenBao.

### Какие вызовы выполняются и зачем

1. Init-контейнер `wait-for-consumer` вызывает `GET /apis/apps/v1/namespaces/{namespace}/deployments/{deployment}`. Он проверяет владельца Helm, ServiceAccount, образ и команду Agent, наличие реплики актуального поколения. Envoy дополнительно требует закреплённого образа и тома HMAC в памяти. Готовность приложения здесь ещё не требуется, поскольку его собственный Agent ждёт ключи.
2. Контейнер `openbao-agent` получает отдельный JWT с аудиторией `iori://kind/{роль}` на 600 секунд. Kubernetes выдаёт его через projected volume. В OpenBao 2.7.3 [метод входа](https://github.com/openbao/openbao/blob/v2.7.3/internal/command/agentproxyshared/auth/kubernetes/kubernetes.go#L72-L84) передаёт имя роли и JWT. [Agent](https://github.com/openbao/openbao/blob/v2.7.3/internal/command/agentproxyshared/auth/auth.go#L284) вызывает [WriteWithContext](https://github.com/openbao/openbao/blob/v2.7.3/api/logical.go#L311), который отправляет `PUT /v1/auth/k8s-kind/login`. В [справке Kubernetes Auth](https://openbao.org/docs/api/auth/kubernetes/) эта операция приведена с методом `POST`. OpenBao проверяет JWT через Kubernetes `POST /apis/authentication.k8s.io/v1/tokenreviews` и сверяет namespace, ServiceAccount и аудиторию с ролью. Срок токена OpenBao ограничен 300 секундами.
3. [Инициализатор](../../internal/kindidentity/bao_initializer.go) вызывает `GET /api/v1/namespaces/{namespace}/configmaps/bao-agent-keys-state` и повторно проверяет Deployment. Для этих запросов есть отдельный JWT с аудиторией Kubernetes. Запросы к хранилищу идут через Unix-сокет Agent `/var/run/iori/bao-agent/initializer.sock` с правами `0600`. Agent сам добавляет токен OpenBao и устанавливает TLS до `openbao.prt-openbao.svc.cluster.local:8200`.
4. [Клиент KV](../../internal/platformsecrets/agent.go) проверяет доступность Agent чтением первого ключа. Затем для каждого пути `K` из таблицы ниже выполняет `GET /v1/platform-secrets/metadata/K` и `GET /v1/platform-secrets/data/K`. Первый запрос проверяет номер, удаление и уничтожение версии. Второй проверяет поле `value`, кодировку и длину. При недоступности, отказе в доступе или неожиданном ответе нельзя считать ключ отсутствующим.
5. Лишь при двух подтверждённых ответах об отсутствии и открытой инициализации [код Job](../../internal/platformsecrets/ensure.go) генерирует 32 байта через Go `crypto/rand`. На каждое назначение приходится независимое значение. Для двух ключей шифрования Kaname используется строчный hex, для остальных семи ключей стандартный Base64. Это кодировка для хранения. За конфиденциальность отвечают TLS, хранилище OpenBao и ACL.
6. `POST /v1/platform-secrets/data/K` передаёт `options.cas=0` и `data.value`. [KV v2](https://openbao.org/docs/api/secret/kv/kv-v2/) принимает запись только при отсутствии ключа. После успешного ответа Job сверяет записанное значение с созданным. При гонке или потере ответа он перечитывает фактическую запись. Существующая корректная версия 1 переиспользуется. Если после ответа 404 на запрос метаданных уже видны данные версии 1, Job повторно читает метаданные. Так он учитывает запись в промежутке между чтениями. Удаление, уничтожение, другая версия или неподтверждённое расхождение останавливают проверку.
7. После полного проверочного чтения Job вызывает `PATCH` той же ConfigMap с проверкой `uid` и `resourceVersion`, устанавливает `immutable=true`, `data.phase=ready`, `data.format=1` и подтверждает результат через `GET`. Здесь находятся только две служебные строки. Во время начальной записи Job также сверяет, что Kubernetes не заменил Deployment или саму ConfigMap.
8. Job имеет `completions: 2`, `parallelism: 1`. Второй Pod заново входит в OpenBao и выполняет проверку без создания записей. Значение `2/2` означает два успешных завершения. Отдельно проверьте число неудачных попыток. Agent приложения может начать чтение, как только в томе появится поле `phase` после первого успешного прохода.

Родительские чарты поддерживают установку через `helm install`. Если отметка уже существует, общий шаблон Job проверяет, что сохранённая ConfigMap принадлежит этому релизу, неизменяема и содержит только `phase=ready` и `format=1`. Аннотацию `helm.sh/resource-policy: keep` чарт задаёт сам. Если первый Pod завершился с ошибкой до отметки, повторная попытка проверит уже созданные записи и создаст только недостающие. При запуске по сохранённой отметке каждый Pod только проверяет существующие записи, выполняя два GET на ключ без POST в KV и без PATCH ConfigMap. Завершившийся Job не следит за хранилищем и не ротирует ключи. Если ключ исчезнет, следующее проверочное чтение завершится ошибкой. В отметке отсутствует отпечаток ключа, поэтому она не доказывает тождество байтов после внешней замены записи другой корректной версией 1. Для восстановления сессий и зашифрованных данных нужен исходный ключ.

### Где искать вызовы в коде

В [шаблоне Job](../../deploy/platform/shared/templates/initialize-keys.yaml) есть три контейнера. Две команды [`iori-adapter`](../../cmd/iori-adapter/main.go) получают только имя namespace. Соответствие namespace, ролей и ключей фиксирует [`FoundationConsumers()`](../../internal/kindidentity/bao_foundation.go). Произвольный путь KV в команду передать нельзя.

| Этап | Метод | Проверяемый результат |
|---|---|---|
| `wait-for-consumer` | `wait-platform-key-consumer` → `WaitForPlatformKeyConsumer` → `waitForPlatformKeyConsumer` → `platformKeyConsumerUID` | Контроллер Deployment увидел текущую конфигурацию и создал хотя бы одну реплику этого поколения. Если Deployment ещё не создан или ожидает реплику, повторная проверка происходит раз в секунду. |
| `openbao-agent` | `bao agent -config=/etc/iori/bao-agent/agent.hcl` → Kubernetes Auth → локальный прокси | Agent работает как перезапускаемый init-контейнер рядом с основным контейнером. Только Agent получает JWT для входа в OpenBao. |
| `initializer` | `initialize-platform-keys` → [`InitializePlatformKeys`](../../internal/kindidentity/bao_initializer.go) → `initializePlatformKeys` | `readPlatformKeyState` проверяет владельца ConfigMap и её состояние. `platformKeyConsumerUID` фиксирует UID потребителя. `waitForPlatformAgent` проверяет доступность первого пути в режиме чтения. |
| Проверка записи | [`EnsureWithAgent`](../../internal/platformsecrets/agent.go) → [`Ensure`](../../internal/platformsecrets/ensure.go) → `readCurrent` | `agentStore.Metadata` и `agentStore.Read` проверяют единственную действующую версию и формат 32 байт. При `ModeVerify` отказ заканчивается без записи. |
| Первое создание | `Ensure` с `ModeBootstrap` → `crypto/rand.Read` → `agentStore.Create` → `readCurrent` | Перед вызовом ещё раз сверяются UID Deployment и состояние ConfigMap. Создаётся только подтверждённо отсутствующий ключ. При сбое записи следующий шаг — контрольное чтение. |
| Завершение | `confirmPlatformKeyState` → `readPlatformKeyState` | После изменения состояние должно быть неизменяемым, с прежним UID и новой `resourceVersion`. Так разрешается и ситуация, когда Kubernetes сохранил отметку, а клиент потерял ответ. |

Обе команды адаптера ограничены четырьмя минутами каждая. Внутри инициализации на ожидание Agent отведена минута. На одно обращение к локальному прокси отведено до десяти секунд, из них до трёх секунд на подключение к сокету. У Job общий предел 600 секунд и `backoffLimit: 2`.

### Исторические измерения комплекта `e2ef7c2a`

В том чистом запуске все три Job завершились с `2/2`, без неудачных попыток и без перезапуска `initializer`. Время Job включает оба Pod, запуск Agent и ожидания Kubernetes. Результаты относятся к комплекту `e2ef7c2a`. [История приёмки на Kind](openbao-kind.md#чистый-kind-с-пакетом-e2ef7c2a).

| Релиз | Полное время Job | Первый `initializer` | Второй `initializer` |
|---|---:|---:|---:|
| `envoy` | 14 с | 1 с | 2 с |
| `kaname` | 15 с | 2 с | 2 с |
| `iori` | 10 с | 1 с | начало и конец в одну секунду |

Время контейнеров рассчитано по `startedAt` и `finishedAt` с точностью до секунды. В этом же запуске cert-manager ожидал 300 секунд между отказом TLS на входе в OpenBao и следующей успешной проверкой Issuer. Все три Job запустились уже после выдачи сертификата.

### Сколько обращений приходится на один ключ

Например, для сессий CLI инициализатор Iori читает `GET /v1/platform-secrets/metadata/prt-iori/cli-session/v1` и `GET /v1/platform-secrets/data/prt-iori/cli-session/v1`. Признаком отсутствия для каждого вызова служит HTTP 404 с JSON `{"errors":[]}` без других полей. После `POST` по второму пути с `{"options":{"cas":0},"data":{"value":"<значение Base64>"}}` он повторяет оба чтения. Следующая пара чтений проверяет ключ в составе полного набора перед публикацией готовности. Ещё одна пара приходится на второй Pod. В запросах к сокету Agent выставляется `X-Vault-Request: true`.

В таблице приведено суммарное число операций **обоих Pod одной Job** при первой установке. В начале KV пуст, Deployment уже имеет реплику, Agent отвечает сразу. Подсчитаны вызовы инициализатора и его init-контейнера. Вход Agent, TokenReview, настройка ролей контроллером и последующие чтения самого приложения учитываются отдельно.

| Namespace | GET метаданных KV | GET данных KV | POST данных KV | GET Deployment | GET ConfigMap | PATCH ConfigMap |
|---|---:|---:|---:|---:|---:|---:|
| `prt-envoy` | 5 | 5 | 1 | 5 | 5 | 1 |
| `prt-kaname` | 13 | 13 | 3 | 7 | 7 | 1 |
| `prt-iori` | 21 | 21 | 5 | 9 | 9 | 1 |

На каждый ключ приходится четыре пары чтений KV. Первый Pod выясняет, существует ли ключ, сверяет его сразу после записи и проверяет полный набор. Второй Pod читает каждый ключ ещё раз. Отдельная пара чтений первого ключа в первом Pod проверяет готовность Agent. Во втором Pod эта пара уже входит в проверку полного набора. Пока Agent запускается, проверка может повторяться раз в секунду в течение минуты.

Каждый Pod дважды читает Deployment и ConfigMap. Первый Pod дополнительно перечитывает оба объекта перед созданием каждого ключа. Если в начале уже стоит отметка `ready/1`, каждый Pod выполняет только эти два чтения каждого объекта Kubernetes и одну пару чтений KV на ключ. Записей в KV и изменений ConfigMap в этом случае нет.

[Тест двух последовательных запусков](../../internal/kindidentity/bao_key_job_test.go) подсчитывает вызовы обоих Pod на тестовых реализациях хранилища и Kubernetes API. Затем он проверяет ещё один запуск с готовой отметкой и отказ после удаления последнего ключа. Отдельно [проверяется HTTP через Unix-сокет](../../internal/platformsecrets/agent_test.go). Счётчики в таблице описывают успешный алгоритм без повторов. Время работы на Kind измеряется по Job.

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

На старте приложения его собственный Agent проходит вход под ролью чтения. Envoy получает файл `hmac-secret`, Iori получает двоичные файлы в памяти Pod. Для двух ключей Kaname [адаптер запуска](../../internal/platformsecrets/kaname_linux.go) преобразует файлы в переменные окружения процесса согласно контракту закреплённого образа. Ключ почтовых кодов запрашивается отдельно через приватный Agent. Эти Job не вызывают API Kaname, не выпускают TLS-сертификаты, не регистрируют OAuth-клиентов и не обрабатывают доли Shamir.

Для проверки достаточно `kubectl -n prt-iori get job bao-agent-keys` и `kubectl -n prt-iori get configmap bao-agent-keys-state -o jsonpath='{.immutable} {.data.phase} {.data.format}'`. Ожидаются `2/2` и `true ready 1`. Повторите чтение в `prt-envoy` и `prt-kaname`. Содержимое ключей, JWT и файлы Agent для такой проверки не требуются.

## Как `iori-gateway` регистрирует три OAuth-клиента Kaname

Регистрация выполняется при запуске двух реплик StatefulSet `prt-iori/iori-gateway` с политикой `OrderedReady`. Прежние три Job `iori-api-oauth-primary`, `iori-api-oauth-registration` и `iori-api-oauth-vault` удалены. Их имена сохранились в ConfigMap квитанций с суффиксом `-receipt`. Каждый клиент получает собственный адрес возврата и профиль аудитории. [Шаблон StatefulSet](../../deploy/iori/templates/_bao-oauth.tpl).

| Назначение | Клиент в Kaname | Origin портала для `/cli/v1/oauth/callback` | Ожидаемый `aud` |
|---|---|---|---|
| `primary` | `iori-cli-primary` | `https://iori-api.prt-iori.svc.cluster.local` | `https://iori-api.prt-iori.svc.cluster.local` |
| `registration` | `iori-cli-registration` | `https://iori-registration-login.prt-iori.svc.cluster.local` | `https://kaname.prt-kaname.svc.cluster.local:9096` |
| `vault` | `iori-cli-vault` | `https://iori-vault-portal.prt-iori.svc.cluster.local` | `https://openbao.prt-openbao.svc.cluster.local:8200` |

1. Init-контейнер `prepare-gateway` под ServiceAccount `kacho-iori-gateway` через `GET /apis/apps/v1/namespaces/prt-iori/deployments/iori-api` дожидается реплики текущего поколения API и подготавливает бинарный файл адаптера. Готовность приложения этому шагу не нужна. [Команда адаптера](../../cmd/iori-adapter/main.go), [проверка потребителя](../../internal/kindidentity/bao_initializer.go).
2. Init-контейнер `gateway-oauth` запускает краткоживущий OpenBao Agent и обрабатывает `primary`, затем `registration`, затем `vault`. В окружении Agent есть только `HOME=/etc/iori/bao-agent`, где доступны только для чтения `agent.hcl` и `ca.crt`. Agent по TLS входит в `/v1/auth/k8s-kind/login` под ролью `iori-oauth-initializer` с JWT `iori://kind/iori-oauth-initializer` и добавляет токен OpenBao к запросам через локальный Unix-сокет с режимом `0600`. Для работы с Kubernetes используется отдельный JWT. После трёх профилей адаптер завершает Agent и очищает сокет. [Код последовательного запуска](../../internal/apiconfig/gateway_bootstrap.go), [конфигурация Agent](../../deploy/iori/templates/_bao-oauth.tpl).
3. Для каждого назначения чарт отдельно выбирает `install` или `verify` по состоянию квитанции. При смешанном состоянии завершённые профили проверяются, остальные могут пройти установку либо завершить уже сохранённую попытку. Если на момент рендера все квитанции неизменяемы, учётные данные TLS для регистрации вообще не монтируются. При перезапуске Pod первоначального релиза сохранённая квитанция переводит код на проверку и в профиле `install`. Вторая реплика стартует после готовности первой и проверяет те же записи. [Выбор режима](../../deploy/iori/templates/_bao-oauth.tpl), [проверка квитанции](../../internal/kubeobserve/portal_enrollment_bao.go).
4. Контейнер `public-gateway` получает TLS-пары и публичные `primary.id` и `registration.id` из проекций. Ключи регистрации, секреты OAuth-клиентов, сокет Agent и токены Kubernetes в рабочий контейнер не монтируются. Слушатель TLS открывается после проверки сертификатов и обоих ID. [Проекции StatefulSet](../../deploy/iori/templates/_bao-oauth.tpl), [запуск gateway](../../internal/platformgateway/runtime.go).

### Какие запросы выполняет регистрация

Для назначения `<purpose>` используются `GET` и `PUT /api/v1/namespaces/prt-iori/configmaps/iori-api-oauth-<purpose>-receipt`. В OpenBao используются `GET /v1/platform-secrets/metadata/<K>`, `GET /v1/platform-secrets/data/<K>` и `POST /v1/platform-secrets/data/<K>` для двух путей `<K>` — `prt-iori/cli-oauth/<purpose>/v1/claim` и `prt-iori/cli-oauth/<purpose>/v1/credentials`. [Протокол регистрации](../../internal/kubeobserve/portal_enrollment_bao.go), [клиент KV OAuth](../../internal/platformsecrets/oauth.go).

1. При чистом старте init-контейнер сначала проверяет пустую квитанцию и подтверждённое отсутствие обеих записей KV.
2. По mTLS на `kaname-internal.prt-kaname.svc.cluster.local:9091` вызывается gRPC `/kaname.cloud.iam.v1.InternalBootstrapTokenService/MintBootstrapToken`. Затем `GET https://kaname.prt-kaname.svc.cluster.local:9098/iam/v1/me` подтверждает служебный субъект токена по отдельному TLS-каналу. [Получение и проверка токена](../../internal/kanameauthority/interactive_client_identity.go).
3. Идентификатор попытки записывается через PUT с текущей `resourceVersion` и проверяется через GET квитанции. В OpenBao создаётся `claim` с `cas=0`. Попытка связывается с UID ConfigMap, установкой, профилем клиента и адресом возврата. Перед созданием клиента init-контейнер снова проверяет обе записи.
4. [Клиент Kaname](../../internal/kanameauthority/interactive_client.go) ровно один раз для этой попытки вызывает gRPC `/kaname.cloud.iam.v1.InternalInteractiveClientService/Create`. Передаются имя, redirect URI и метки. Основной профиль использует аудиторию по умолчанию, два других выбирают её явно. Ответ проверяется вызовом `/kaname.cloud.iam.v1.InternalInteractiveClientService/Get` по ID созданного ресурса.
5. Выданные Kaname реквизиты клиента сохраняются в `credentials` с `cas=0`. Если контрольное чтение подтверждает отсутствие записи, адаптер может один раз повторить запись тех же байтов в KV. После контрольного чтения он через PUT устанавливает `immutable: true` у квитанции и подтверждает запись через GET. Квитанция содержит `attempt`, `binding`, `resource-id` и `client-id`. Секрет клиента хранится в OpenBao.
6. При повторном запуске адаптер сверяет квитанцию и KV. Если сохранены реквизиты той же попытки, режим `install` может завершить публикацию квитанции. При неизвестном результате Create без сохранённых реквизитов адаптер останавливается для сверки исходной попытки. Повторный запуск не вызывает Create для зарезервированной попытки. Диагностика сообщает назначение и безопасный код этапа, без реквизитов и ответов внешних служб. [Обработка неопределённого исхода](../../internal/apiconfig/gateway_bootstrap.go), [фазы регистрации](../../internal/kubeobserve/portal_enrollment_bao.go).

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

[openbao-authorization-controller](../../internal/kindidentity/bao_authorization.go) — установочный Job в `prt-openbao`. Вход для workload и параметры двух JWT-методов создаются раньше при инициализации OpenBao. Для пользовательской роли нужен ID зарегистрированного клиента `vault`.

До запуска Agent init-контейнер `wait-vault-enrollment` запрашивает `GET /api/v1/namespaces/prt-iori/configmaps/iori-api-oauth-vault-receipt`. Релиз OpenBao устанавливается раньше Iori. До появления доступа допустим только ожидаемый ответ Kubernetes для этого ServiceAccount, глагола и объекта. После первого 404 или успешного чтения ответ 403 прерывает запуск. С момента получения UID квитанции её исчезновение или замена также прерывают запуск. Пока квитанция не завершена, Job продолжает ждать с обновляемым токеном Kubernetes. В это время он не получает токен OpenBao.

1. Job читает через Kubernetes GET две ConfigMap в `prt-iori` — `iori-api-oauth-vault-receipt` и `iori-projection-public`. Проверяет привязку квитанции и открытые отпечатки ключей.
2. Через HTTPS проверяет OpenBao `GET /v1/sys/health` и Kaname `GET https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json`.
3. Через Agent выполняет GET путей `/v1/auth/iori-kind/config`, `/v1/auth/iori-workload/config`, `/v1/auth/iori-workload/role/kaname` и `/v1/auth/iori-kind/role/kaname`. При подтверждённом отсутствии последней роли создаёт её через POST по тому же пути и повторяет GET. Существующая роль с другими параметрами останавливает установку.
4. [Роль пользователя](../../internal/kindidentity/bao_login.go) ограничена аудиторией OpenBao, точным `client_id` клиента `vault` и `kaname_principal_type=user`. Субъект берётся из `sub`. Рабочие процессы используют отдельный путь `iori-workload`, аудиторию с суффиксом `/workload` и тип `service_account`.
5. [Проверка профиля политик](../../internal/kindidentity/bao_projection_readback.go) читает `GET /v1/sys/mounts/auth/<mount>`. Для четырёх служебных ролей сверяются `GET /v1/auth/iori-projection-cert/certs/<role>`, `GET /v1/sys/policies/acl/<role>` и `GET /v1/identity/entity/name/<role>`. После перепроверки входных ConfigMap Job впервые публикует через PATCH и контрольный GET открытый профиль `prt-iori/openbao-iori-projection-cert-profile`. Совпадающий неизменяемый профиль повторно не записывается.
6. Во время работы [защищённый маршрут](../../internal/vaultpath/openbao.go) передаёт в OpenBao JWT пользователя вместе с запросом к KV через inline authentication для `auth/iori-kind/login`, роль `kaname`. Права на конкретные объекты проверяются отдельно.

Установочный Job активации ждёт завершённую квитанцию `vault` и пины Iori. При запуске новой реплики `iori-gateway` повторяется проверка OAuth-регистрации через init-контейнер, а состояние пользовательской роли OpenBao остаётся привязано к опубликованной квитанции.
