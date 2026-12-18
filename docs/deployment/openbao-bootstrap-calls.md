# Кто вызывает API при установке Iori на Kind

В [инструкции установки](openbao-kind.md) приведены команды Helm. Здесь указаны обращения самих компонентов. Вручную повторять эти вызовы не требуется. Методы и пути относятся к установке из комплекта v60 с OpenBao 2.7.3. Ссылки на исходный код и шаблоны открываются в дереве Iori на ревизии пакета. В путях OpenBao префикс `/v1` относится к HTTP API, а `/v1` на конце некоторых логических имён обозначает версию формата Iori.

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

Обе команды адаптера ограничены четырьмя минутами каждая. Внутри инициализации на ожидание Agent отведена минута. На одно обращение к локальному прокси отведено до десяти секунд, из них до трёх секунд на подключение к сокету. У Job общий предел 600 секунд и `backoffLimit: 2`. Это предельные сроки. В чистом запуске `e2ef7c2a` все три Job завершились с `2/2`, без неудачных попыток и без перезапуска `initializer`. Время Job включает оба Pod, запуск Agent и ожидания Kubernetes.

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
5. Выданные Kaname реквизиты клиента сохраняются в `credentials` с `cas=0`. Если контрольное чтение подтверждает отсутствие записи, Job может один раз повторить запись тех же байтов в KV. Вызов Create в Kaname при этом не повторяется. После контрольного чтения Job через PUT закрывает ConfigMap для изменений и подтверждает её через GET. Открытые поля — `attempt`, `binding`, `resource-id`, `client-id`. Секрет клиента хранится в OpenBao.
6. При повторном запуске сверяются квитанция и KV. Если реквизиты уже сохранены, можно завершить публикацию квитанции. Если после резервирования результат Create неизвестен, а реквизитов нет, регистрация останавливается для восстановления. Слепого повторного Create нет.

### Активация входа пользователей в OpenBao

[openbao-authorization-controller](../../internal/kindidentity/bao_authorization.go) — установочный Job в `prt-openbao`. Вход для workload и параметры двух JWT-методов создаются раньше при инициализации OpenBao. Для пользовательской роли нужен ID зарегистрированного клиента `vault`.

До запуска Agent init-контейнер `wait-vault-enrollment` запрашивает `GET /api/v1/namespaces/prt-iori/configmaps/iori-api-oauth-vault-receipt`. Релиз OpenBao устанавливается раньше Iori. До появления доступа допустим только ожидаемый ответ Kubernetes для этого ServiceAccount, глагола и объекта. После первого 404 или успешного чтения ответ 403 прерывает запуск. С момента получения UID квитанции её исчезновение или замена также прерывают запуск. Пока квитанция не завершена, Job продолжает ждать с обновляемым токеном Kubernetes. В это время он не получает токен OpenBao.

1. Job читает через Kubernetes GET две ConfigMap в `prt-iori` — `iori-api-oauth-vault-receipt` и `iori-projection-public`. Проверяет привязку квитанции и открытые отпечатки ключей.
2. Через HTTPS проверяет OpenBao `GET /v1/sys/health` и Kaname `GET https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json`.
3. Через Agent выполняет GET путей `/v1/auth/iori-kind/config`, `/v1/auth/iori-workload/config`, `/v1/auth/iori-workload/role/kaname` и `/v1/auth/iori-kind/role/kaname`. При подтверждённом отсутствии последней роли создаёт её через POST по тому же пути и повторяет GET. Существующая роль с другими параметрами останавливает установку.
4. [Роль пользователя](../../internal/kindidentity/bao_login.go) ограничена аудиторией OpenBao, точным `client_id` клиента `vault` и `kaname_principal_type=user`. Субъект берётся из `sub`. Рабочие процессы используют отдельный путь `iori-workload`, аудиторию с суффиксом `/workload` и тип `service_account`.
5. [Проверка профиля политик](../../internal/kindidentity/bao_projection_readback.go) читает `GET /v1/sys/mounts/auth/<mount>`. Для четырёх служебных ролей сверяются `GET /v1/auth/iori-projection-cert/certs/<role>`, `GET /v1/sys/policies/acl/<role>` и `GET /v1/identity/entity/name/<role>`. После перепроверки входных ConfigMap Job впервые публикует через PATCH и контрольный GET открытый профиль `prt-iori/openbao-iori-projection-cert-profile`. Совпадающий неизменяемый профиль повторно не записывается.
6. Во время работы [защищённый маршрут](../../internal/vaultpath/openbao.go) передаёт в OpenBao JWT пользователя вместе с запросом к KV через inline authentication для `auth/iori-kind/login`, роль `kaname`. Права на конкретные объекты проверяются отдельно.

Эти Job не входят в запуск каждой новой реплики. Установочный профиль отличает первичное создание от повторной проверки. Отдельного решения требуют автоматическое восстановление потерянного одноразового ответа Kaname и ротация уже используемых платформенных ключей.
