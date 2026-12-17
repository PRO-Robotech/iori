# Кто вызывает API при установке Iori на Kind

В [инструкции установки](openbao-kind.md) приведены команды Helm. Здесь указаны обращения самих компонентов. Вручную повторять эти вызовы не требуется. Методы и пути отражают профиль OpenBao v59. В путях OpenBao префикс `/v1` относится к HTTP API, а `/v1` на конце некоторых логических имён обозначает версию формата Iori.

## Кто аутентифицирует вебхук

| Соединение | Кто проверяет отправителя | Что подтверждает личность |
|---|---|---|
| `iori-controller → kube-apiserver` | Kubernetes | Bearer-токен ServiceAccount `prt-iori/iori-controller` для Kubernetes API. После входа действуют правила RBAC. |
| `kube-apiserver → iori-controller-native-create.prt-iori.svc:443` | Вебхук в процессе `iori-controller`, порт 9444 | Клиентский сертификат API-сервера с URI `spiffe://iori-kind.local/kubernetes/kube-apiserver`. |
| То же соединение, проверка сервера | Kubernetes | Сертификат сервера `tls-iori-controller-admission-server`, DNS-имя Service и доверенный CA в `clientConfig.caBundle`. |

Kubernetes посылает новый запрос `POST` с объектом `AdmissionReview`. Поле `request.userInfo` описывает инициатора исходной операции. Например, Deployment отправляет контроллер Iori, а Pod для его ReplicaSet обычно создаёт контроллер Kubernetes. Токен исходного запроса в `userInfo` не передаётся. Сведения об инициаторе можно использовать после проверки отправителя самого AdmissionReview.

Для исходящего запроса из Pod контроллера Kubernetes проверяет [токен ServiceAccount](https://kubernetes.io/docs/concepts/security/service-accounts/). В обратном направлении у API-сервера отдельное соединение. На [слушателе вебхука](../../internal/apiconfig/owner_listener.go) сначала проверяется клиентская цепочка TLS. Затем [обработчик](../../internal/apiconfig/launch_admission.go) сверяет срок и точный URI удостоверения API-сервера. Это позволяет доверять `request.userInfo` при записи решения о допуске. Пользовательский API Iori в этом обмене не участвует.

[Проверка через локальный HTTPS](../../internal/apiconfig/native_create_transport_unix_test.go) использует штатные настройки TLS и обработчик контроллера с тестовым CA. Заголовок `Authorization: Bearer …` без клиентского сертификата не попадает в HTTP-обработчик. Сертификат того же CA с чужим URI приводит к HTTP 403. Сертификат с ожидаемым URI позволяет начать разбор `AdmissionReview` без Bearer-токена. Это ещё не разрешение операции. Например, на пустой объект `{}` парсер отвечает HTTP 400.

Обработчики и их действия определены в [регистрации маршрутов](../../internal/apiconfig/native_create_admission.go) и [чарте контроллера](../../deploy/iori/templates/assignment-controller.yaml).

| Путь | Действие |
|---|---|
| `/validate/native-create` | Сверяет подготовленное создание Namespace, ServiceAccount или Deployment с фактической операцией. Перед разрешением реального CREATE сохраняет UID запроса и предполагаемого объекта. При dry-run пропускает запись. |
| `/validate/native-update` | Проверяет изменение Deployment и его подресурса scale по действующему назначению. |
| `/validate/native-material-create` | Проверяет создание ConfigMap с материалами доставки. |
| `/mutate`, `/validate` | Подготавливает и проверяет управляемый Pod. Для реального разрешённого Pod Deployment связывает UID с проверенным планом и существующей идентичностью приложения. |

[Решение о допуске](../../internal/assignmentcontroller/native_create_witness.go) ещё не доказывает, что Kubernetes сохранил объект. Контроллер отдельно проверяет объект и его владельца. UID экземпляра нужен для этого сопоставления. Права на секреты выдаются общей учётной записи приложения.

### Где участвует cert-manager

Обе пары выпускаются через отдельные Issuer OpenBao. [Инвентарь](../../deploy/kind-mvp/prerequisites/helm/bao-certificates/files/inventory.yaml) разделяет клиентскую и серверную роли. В этом профиле Helm задаёт публичный `caBundle` при создании webhook-конфигураций. [CA Injector](https://cert-manager.io/docs/concepts/ca-injector/) умеет поддерживать это поле по аннотации `cert-manager.io/inject-ca-from`. Поле содержит доверенные CA для проверки сервера. Закрытый ключ клиента туда не помещается.

Для обеих разновидностей вебхука [AdmissionConfiguration](../../deploy/kind-mvp/prerequisites/admission/admission.yaml) указывает на [клиентский kubeconfig](../../deploy/kind-mvp/prerequisites/admission/webhook.kubeconfig) API-сервера. [Синхронизатор](../../internal/kindadmissioncert/run_linux.go) в DaemonSet `iori-kind-admission-client` раз в две секунды читает смонтированный Secret `tls-native-admission-client` и доверенный CA. Он проверяет соответствие ключа, цепочку, срок, клиентское назначение и URI. При изменении пары он пишет новое поколение файлов и атомарно переключает `current`. Подкаталог узла доступен API-серверу только для чтения. При неполной ротации предыдущая пара остаётся на месте. Контейнер работает с файлами, без вызовов API выдачи сертификатов.

[Kubernetes поддерживает отдельный Bearer-токен для вызовов вебхука](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#authenticate-api-servers). Для смены схемы потребуется настроить предъявление и ротацию токена на стороне API-сервера и изменить [проверку клиента в Iori](../../internal/apiconfig/launch_admission.go). Существующий ServiceAccount контроллера используется для исходящих запросов в Kubernetes.

## Как работают системные Job

OpenBao Agent получает короткоживущий токен ServiceAccount из projected volume. Вызов [Kubernetes Auth](https://openbao.org/docs/api/auth/kubernetes/) идёт на `/v1/auth/k8s-kind/login`. В документации API для входа указан POST. OpenBao сверяет ServiceAccount и его namespace с ролью и проверяет JWT через Kubernetes `POST /apis/authentication.k8s.io/v1/tokenreviews`. Приложение обращается к Agent по Unix-сокету. Для работы с ConfigMap и чтения Deployment у Job есть отдельный токен с аудиторией Kubernetes.

### Инициализация ключей Kaname

Задание [bao-agent-keys](../../deploy/kind-mvp/prerequisites/helm/bao-agent-keys/templates/initializer.yaml) в `prt-kaname` запускается от `kaname-initializer`. В `prt-envoy` и `prt-iori` тот же чарт имеет другие роли и наборы ключей.

1. `wait-platform-key-consumer` вызывает `GET /apis/apps/v1/namespaces/prt-kaname/deployments/kaname`. Он ждёт появления реплики ожидаемого Deployment. Её init-контейнерам ещё могут требоваться ключи.
2. `initialize-platform-keys` читает `GET /api/v1/namespaces/prt-kaname/configmaps/bao-agent-keys-state` и проверяет UID потребителя. Для каждого имени из [каталога](../../internal/platformsecrets/catalog.go) вызываются `GET /v1/platform-secrets/metadata/<имя>` и `GET /v1/platform-secrets/data/<имя>`.
3. Только при подтверждённом отсутствии обеих записей в режиме инициализации [код Job](../../internal/platformsecrets/ensure.go) создаёт 32 случайных байта через `crypto/rand`. Для Kaname используется hex. Вызов `POST /v1/platform-secrets/data/<имя>` с [параметром cas=0](https://openbao.org/docs/api/secret/kv/kv-v2/) создаёт отсутствующую запись. После записи выполняется проверочное чтение.
4. После проверки всего набора Job вызывает `PATCH` той же ConfigMap с UID и resourceVersion, выставляет `immutable=true`, `phase=ready`, `format=1` и подтверждает результат через `GET`. В ConfigMap нет значений ключей.
5. Второй Pod задания заново проходит вход и проверяет набор без записи новой версии. Если после фиксации состояния запись исчезла, помечена удалённой или имеет неожиданную версию, проверка завершается ошибкой. Неподтверждённое отсутствие также останавливает установку.

| Логическое имя | Назначение |
|---|---|
| `prt-kaname/jwks-encryption/v1` | Защита ключевого материала JWKS Kaname |
| `prt-kaname/second-factor-encryption/v1` | Шифрование данных второго фактора |
| `prt-kaname/mail-codes/v1` | Защита кодов подтверждения почты |

Проверяйте условие Complete и два успешных завершения Job. Для чтения ключей у работающего Kaname отдельная роль. Два ключа агент доставляет в файлы, доступ к ключу почтовых кодов идёт через приватный сокет.

### Регистрация трёх клиентов Kaname

Все три Job выполняют [portal-enroll](../../internal/apiconfig/portal_enrollment.go) и входят в OpenBao под ролью `iori-oauth-initializer`. Разделение клиентов обеспечивает раздельные получатели токенов и адреса возврата. Профили не создают отдельных пользователей.

| Job | Клиент в Kaname | Ожидаемый `aud` |
|---|---|---|
| `iori-api-oauth-primary` | `iori-cli-primary` | `https://iori-api.prt-iori.svc.cluster.local` |
| `iori-api-oauth-registration` | `iori-cli-registration` | `https://kaname.prt-kaname.svc.cluster.local:9096` |
| `iori-api-oauth-vault` | `iori-cli-vault` | `https://openbao.prt-openbao.svc.cluster.local:8200` |

На первой установке `registration` и `vault` ждут поле `binding` завершённой квитанции `primary`. После этого они могут выполняться параллельно. Общая служебная идентичность Kaname успевает инициализироваться в одном процессе. Все три проверяют наличие потребителя `prt-iori/iori-api`. На этом этапе конечные пользователи ещё не входят в CLI.

В [протоколе регистрации](../../internal/kubeobserve/portal_enrollment_bao.go) для назначения `<purpose>` используются ConfigMap `prt-iori/iori-api-oauth-<purpose>-receipt` и записи OpenBao `prt-iori/cli-oauth/<purpose>/v1/claim` и `.../credentials`. Обращения к KV используют те же HTTP-префиксы `metadata` и `data`, что и для ключей Kaname.

1. Через GET проверяются квитанция Kubernetes и существующие записи KV. При чистом старте обе записи должны отсутствовать.
2. По mTLS на `kaname-internal.prt-kaname.svc.cluster.local:9091` вызывается gRPC `/kaname.cloud.iam.v1.InternalBootstrapTokenService/MintBootstrapToken`. Затем [проверяется служебный субъект](../../internal/kanameauthority/interactive_client_identity.go) через `GET https://kaname.prt-kaname.svc.cluster.local:9098/iam/v1/me`.
3. Идентификатор попытки записывается через PUT и проверяется через GET ConfigMap. В OpenBao создаётся `claim` с `cas=0`. Попытка связывается с UID ConfigMap, установкой, профилем клиента и адресом возврата. Перед созданием клиента перепроверяются обе записи.
4. [Клиент Kaname](../../internal/kanameauthority/interactive_client.go) ровно один раз для этой попытки вызывает gRPC `/kaname.cloud.iam.v1.InternalInteractiveClientService/Create`. Передаются имя, redirect URI и метки. Основной профиль использует аудиторию по умолчанию, два других выбирают её явно. Ответ проверяется вызовом `/kaname.cloud.iam.v1.InternalInteractiveClientService/Get` по ID созданного ресурса.
5. Выданные Kaname реквизиты клиента сохраняются в `credentials` с `cas=0`. После контрольного чтения Job через PUT закрывает ConfigMap для изменений и подтверждает её через GET. Открытые поля — `attempt`, `binding`, `resource-id`, `client-id`. Секрет клиента хранится в OpenBao.
6. При повторном запуске сверяются квитанция и KV. Если реквизиты уже сохранены, можно завершить публикацию квитанции. Если после резервирования результат Create неизвестен, а реквизитов нет, регистрация останавливается для восстановления. Слепого повторного Create нет.

### Активация входа пользователей в OpenBao

[openbao-authorization-controller](../../internal/kindidentity/bao_authorization.go) — установочный Job в `prt-openbao`. Вход для workload и параметры двух JWT-методов создаются раньше при инициализации OpenBao. Для пользовательской роли нужен ID зарегистрированного клиента `vault`.

1. Job читает через Kubernetes GET две ConfigMap в `prt-iori` — `iori-api-oauth-vault-receipt` и `iori-projection-public`. Проверяет привязку квитанции и открытые отпечатки ключей.
2. Через HTTPS проверяет OpenBao `GET /v1/sys/health` и Kaname `GET https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json`.
3. Через Agent выполняет GET путей `/v1/auth/iori-kind/config`, `/v1/auth/iori-workload/config`, `/v1/auth/iori-workload/role/kaname` и `/v1/auth/iori-kind/role/kaname`. При подтверждённом отсутствии последней роли создаёт её через POST по тому же пути и повторяет GET. Существующая роль с другими параметрами останавливает установку.
4. [Роль пользователя](../../internal/kindidentity/bao_login.go) ограничена аудиторией OpenBao, точным `client_id` клиента `vault` и `kaname_principal_type=user`. Субъект берётся из `sub`. Рабочие процессы используют отдельный путь `iori-workload`, аудиторию с суффиксом `/workload` и тип `service_account`.
5. [Проверка профиля политик](../../internal/kindidentity/bao_projection_readback.go) читает `GET /v1/sys/mounts/auth/<mount>`. Для четырёх служебных ролей сверяются `GET /v1/auth/iori-projection-cert/certs/<role>`, `GET /v1/sys/policies/acl/<role>` и `GET /v1/identity/entity/name/<role>`. После перепроверки входных ConfigMap Job публикует через PATCH и контрольный GET открытый профиль `prt-iori/openbao-iori-projection-cert-profile`.
6. Во время работы [защищённый маршрут](../../internal/vaultpath/openbao.go) передаёт в OpenBao JWT пользователя вместе с запросом к KV через inline authentication для `auth/iori-kind/login`, роль `kaname`. Права на конкретные объекты проверяются отдельно.

Эти Job не входят в запуск каждой новой реплики. Установочный профиль отличает первичное создание от повторной проверки. Отдельного решения требуют автоматическое восстановление потерянного одноразового ответа Kaname и ротация уже используемых платформенных ключей.
