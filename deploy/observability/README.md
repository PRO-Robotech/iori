# Операторская наблюдаемость Iori

Чарт поднимает VictoriaLogs и VictoriaMetrics через VictoriaMetrics Operator. Каждый backend получает одну реплику, свой PVC и ClusterIP. Vector читает access logs Envoy и CRI-журналы подключённых контейнеров с каждого Linux-узла. Из проверенных событий Envoy он также формирует метрики запросов. При включении частного Envoy query-proxy оба API чтения доступны серверу Iori по mTLS. Пользователь обращается к Iori со своими полномочиями. [VLSingle](https://docs.victoriametrics.com/operator/resources/vlsingle/) · [VMSingle](https://docs.victoriametrics.com/operator/resources/vmsingle/) · [Vector Kubernetes logs](https://vector.dev/docs/reference/configuration/sources/kubernetes_logs/)

## Компоненты

| Компонент | Закрепление | Запрос CPU / памяти | Лимит CPU / памяти |
|---|---|---|---|
| VictoriaMetrics Operator | чарт 0.69.0, оператор v0.76.0 | значения upstream | значения upstream |
| VictoriaLogs | v1.56.0, OCI digest в чарте | 100m / 128 MiB | 1 / 512 MiB |
| VictoriaMetrics | v1.158.0, OCI digest в чарте | 100m / 128 MiB | 1 / 512 MiB |
| Vector | 0.63.0, OCI digest в чарте | 50m / 96 MiB на узел | 500m / 384 MiB на узел |
| Общий query-proxy | один Envoy distroless v1.40.2, OCI digest в чарте | 50m / 64 MiB | 250m / 256 MiB |
| Gateway для приложений | Envoy Gateway v1.10.1, Gateway API v1.6.1 | задаёт площадка | задаёт площадка |

По умолчанию записи хранятся семь дней, каждый backend запрашивает PVC 2 GiB. Площадка выбирает StorageClass и увеличивает объём под измеренный поток. Кластер должен поддерживать NetworkPolicy, а выделенные namespace наблюдаемости и `envoy-gateway-system` должны оставаться под управлением платформенных администраторов. Vector использует только чтение `/var/log/pods` и отдельный hostPath для позиции чтения. Политика Pod Security должна разрешать эти монтирования в namespace наблюдаемости. Временный буфер ограничен и при переполнении теряет новые события. Этот профиль работает без HA. [Релиз оператора](https://docs.victoriametrics.com/operator/changelog/) · [VictoriaLogs](https://docs.victoriametrics.com/victorialogs/changelog/#v1560) · [VictoriaMetrics](https://docs.victoriametrics.com/changelog/#v11580) · [Vector 0.63](https://vector.dev/releases/0.63.0/) · [Матрица Envoy Gateway](https://gateway.envoyproxy.io/news/releases/matrix/)

`VLAgent` имеет штатный режим DaemonSet для pod logs и дисковую очередь. Для этого профиля выбран Vector, поскольку одна проверенная проекция VRL питает журналы и `log_to_metric` с одинаковыми метками. Штатный вход OpenTelemetry в Vector пригоден для доверенных OTLP-производителей с TLS и подтверждённой идентичностью. Профиль Envoy использует stdout, поэтому доверие к источнику опирается на принадлежность Pod в Kubernetes и здесь отсутствует сетевой OTLP listener. [VLAgent](https://docs.victoriametrics.com/operator/resources/vlagent/) · [Vector OTLP](https://vector.dev/docs/reference/configuration/sources/opentelemetry/) · [Vector log_to_metric](https://vector.dev/docs/reference/configuration/transforms/log_to_metric/)

## Развёртывание

1. Установите оператор и CRD из официального чарта `victoria-metrics-operator` версии `0.69.0`. Envoy Gateway должен создавать независимый data plane каждого Account в защищённом `envoy-gateway-system`. Режимы размещения прокси в Account namespace и слияния Gateway в этом профиле сбора не определены. [Установка VictoriaMetrics Operator](https://docs.victoriametrics.com/operator/install/) · [Режимы Envoy Gateway](https://gateway.envoyproxy.io/v1.10/tasks/operations/deployment-mode/)
2. Сначала установите этот чарт с `clusterId` и пустыми `routeBindings`. Разрешите менять зарезервированную аннотацию только платформенному субъекту. Если он работает как ServiceAccount, передайте точный username в `edgeWriterUsernames`. Политика допускает штатную группу Kubernetes `system:masters`. Она защищает создание, обновление и удаление помеченных Gateway, EnvoyProxy и HTTPRoute. Проверьте реальный отказ обычному субъекту с правом patch HTTPRoute до подключения коллектора. [Kubernetes ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)
3. Заполните `routeBindings` из канонического реестра Account, Project, Application, Environment и точного размещения Route. Контроллер площадки увеличивает `routeRevision` при новом назначении ресурса. Числовые AccountID/ProjectID VictoriaLogs выделяются один раз на пару Account/Application и зарезервированы за ней при переустановке. Поле ProjectID в VictoriaLogs обозначает приложение внутри Account, а строка `project_id` остаётся Project Iori. Реплика Vector отбрасывает запись с отсутствующей, неоднозначной или устаревшей привязкой. [VictoriaLogs multitenancy](https://docs.victoriametrics.com/victorialogs/#multitenancy)
4. В локальной Helm-сборке/GitOps передайте YAML маршрутов через `render-envoy.py`, затем примените ровно полученный манифест этим владельцем доставки. Скрипт требует точное совпадение покрытий HTTPRoute, Gateway и приложений. Он ставит зарезервированную аннотацию `gateway.envoyproxy.io/iori-observability-binding` и подменяет только настройки access log. Envoy Gateway удаляет свой префикс при передаче аннотации в xDS. Digest привязывает запись к назначению. Запись аннотации контролирует admission, а Vector подтверждает namespace, контейнер, владельца Gateway, единственный HTTPRoute и digest. [Данные маршрута в Envoy](https://gateway.envoyproxy.io/v1.10/tasks/observability/proxy-accesslog/#gateway-api-metadata) · [Код преобразования Envoy Gateway v1.10.1](https://github.com/envoyproxy/gateway/blob/v1.10.1/internal/gatewayapi/route.go#L2378-L2433)

```sh
helm upgrade --install iori-observability deploy/observability -n iori-observability \
  --create-namespace --set clusterId=iori-local

helm template account-edge deploy/envoy-gateway -n acc-example \
  -f deploy/envoy-gateway/values.example.yaml |
  deploy/observability/render-envoy.py --values deploy/observability/values.example.yaml > account-edge.yaml

helm upgrade --install iori-observability deploy/observability -n iori-observability \
  -f deploy/observability/values.example.yaml
```

Политики разрешают запись только подам Vector из namespace наблюдаемости. Приложения и публичные Gateway не получают маршрут к backend. При включённом query-proxy backend дополнительно разрешает трафик его собственному Pod. Запись Pod, impersonation, `pods/exec` и `pods/portforward` в доверенных namespace выдаёт администратор. Kubernetes policy должна фактически применяться CNI. [Изоляция NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

## Данные и чтение

События ingress помечаются `source=envoy_access`, `cluster_id`, `account_id`, `project_id`, `application_id` и `environment_id`. VictoriaLogs получает время CRI, ограниченный HTTP-метод, код, длительность в миллисекундах, объёмы запроса и ответа, а также служебную принадлежность маршрута. Метод вне перечня стандартных значений становится `OTHER`. У Envoy нет операторов печати headers, URI, query, тела, адресов или идентификатора клиентского запроса. Vector ещё раз строит закрытый набор полей.

`iori_gateway_http_requests_total` имеет метки области, `instance` по UID Pod и `status_class` со значениями `1xx`–`5xx` либо `none`. `iori_gateway_http_request_duration_seconds` даёт histogram с теми же метками. Источник событийный, поэтому интервалы без проб могут не содержать рядов. Для 5xx используйте rate по `status_class="5xx"` и тем же четырём меткам области. [VictoriaLogs input](https://docs.victoriametrics.com/victorialogs/data-ingestion/vector/) · [Prometheus remote write](https://vector.dev/docs/reference/configuration/sinks/prometheus_remote_write/)

Для подключения сервера Iori используйте `values.query-proxy.example.yaml`. Выдайте серверу Iori краткоживущий клиентский сертификат с указанным URI SAN от выделенного CA. Установите в namespace чарта два существующих Secret: TLS leaf прокси с SAN `iori-observability-query.iori-observability.svc` и только публичный `ca.crt` издателя Iori. Ключ клиента и ключ CA остаются у своих владельцев. После обновления материалов проверьте новый handshake и перезапустите Deployment, если требуется перечитать Secret. [Envoy TLS](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/transport_sockets/tls/v3/tls.proto)

По mTLS доступны два точных POST пути на `https://iori-observability-query.iori-observability.svc`.

- `/api/v1/query_range` отправляет предопределённый server-side PromQL в VictoriaMetrics. Сервер Iori проверяет допуск к Environment и сам подставляет четыре точные метки области.
- `/select/logsql/query` выбирает числовой tenant только по паре `X-Iori-Account-Id` и `X-Iori-Application-Id` от удостоверенного Iori. Пара может быть заведена через `routeBindings` или `workloadBindings`. Envoy перезаписывает числовые заголовки назначения и удаляет переданные Iori scope headers. Iori проверяет право на источник и точную область, строит запрос с фиксированными полями и проверяет строки ответа.

### Потребление ресурсов в управляемом профиле

Установленный контейнер `observation-collector` читает cgroup v2 узла через доступ на чтение и отправляет в VictoriaMetrics накопленное время CPU и рабочий набор памяти Pod. Замер включает идентификатор cgroup, Kubernetes Pod UID, идентификатор сборщика и отметку UTC. Читаются cgroup стандартных иерархий QoS kubelet. Полномочия на kubelet API и контейнерный сокет для этого сбора отсутствуют.

Приватный query-proxy принимает ограниченный запрос Iori с точными UID и окном двух отчётов, затем собирает селектор для экспорта исходных точек. Для потребления одного компонента Iori проверяет полный неизменный набор готовых Pod в двух последовательных отчётах текущей ревизии. Замеры с неоднозначным cgroup, сброшенным счётчиком, отсутствие замера одного Pod или смена состава дают явный статус. [Экспорт исходных точек VictoriaMetrics](https://docs.victoriametrics.com/victoriametrics/url-examples/#apiv1export)

### Подключение журналов контейнера

Владелец запуска или оператор площадки сверяет возвращённый Kubernetes API Pod с записью запуска в защищённом каталоге. Он устанавливает канонические Account, Project, Application и Environment и выбирает один разрешённый контейнер из `spec.containers` для записи. После получения UID конкретного Pod оператор добавляет его namespace, имя, UID, имя контейнера и тип потока в `workloadBindings` и применяет Helm values через доверенный контур доставки. Числовой tenant берётся из того же реестра, что для `routeBindings`. Права на изменение Helm values, ConfigMap и Pod коллектора принадлежат оператору площадки.

| `source` | Что подключает оператор |
|---|---|
| `iori_build` | Контейнер `build` конкретного штатного сборочного Job в `iori-project-build` или другом namespace, подтверждённом владельцем запуска. Подключается контейнер, чей вывод предназначен для клиента. Журналы сервиса BuildKit и платформенных вспомогательных процессов остаются у оператора. |
| `iori_app` | Контейнер приложения из подтверждённого запуска в Environment. Namespace Pod совпадает с ID Account. |
| `iori_database` | Контейнер процесса СУБД из подтверждённого запуска конкретной базы. Namespace берётся из назначения базы. `databaseId` совпадает с заявкой `databaseRequests[].id`. |

Пример записи для процесса СУБД с UID из Kubernetes API и tenant из каталога площадки.

```yaml
workloadBindings:
  - accountId: acc-example
    projectId: ipr-example
    applicationId: iap-landing
    environmentId: ien-landing-staging
    podNamespace: managed-postgres
    podName: landing-db-1
    podUid: 0e8c8d3b-5a8f-456b-8844-70c11ee31aac
    containerName: postgres
    source: iori_database
    databaseId: primary
    logsTenant:
      accountId: 100
      projectId: 101
```

Vector открывает только пути kubelet для перечисленных UID и контейнеров. Он сверяет путь файла, Pod UID и сведения об обычном контейнере из Kubernetes API. Строка stdout или stderr отправляется как `_msg`, время CRI как `_time`. Метки `source`, `cluster_id`, `account_id`, `project_id`, `application_id`, `environment_id`, `pod_name`, `container` и `stream` собираются из подтверждённого назначения и метаданных источника. `database_id` заполняется только для `iori_database`. Vector оставляет содержимое строки непрозрачным и отбрасывает строки других контейнеров, включая init, инжекторы и неподключённые Pod. [Vector Kubernetes logs](https://vector.dev/docs/reference/configuration/sources/kubernetes_logs/) · [Проверка метаданных Pod и контейнера в Vector v0.63.0](https://github.com/vectordotdev/vector/blob/v0.63.0/src/sources/kubernetes_logs/pod_metadata_annotator.rs#L179-L229) · [Поля VictoriaLogs при записи](https://docs.victoriametrics.com/victorialogs/data-ingestion/#http-query-string-parameters)

Строки длиннее 4096 байт Vector сокращает до целого символа UTF-8 и заканчивает знаком `…`.

При замене Pod оператор получает новый подтверждённый UID и вносит отдельную запись. Предыдущую запись убирает по завершении сбора из старого Pod. Применение новых values обновляет конфигурацию DaemonSet. Сбор возможен, пока Vector видит метаданные Pod и kubelet сохраняет файлы. Для короткоживущих Job оператору нужно успеть включить запись при жизни Pod. Привязка по имени и автоматическое подключение новых UID в этом профиле отсутствуют.

## Проверка

Готовность Gateway и HTTPRoute сама по себе не гарантирует, что Envoy принял listener. Для управляемого HTTPS фильтр журнала проверяет длину привязки отдельно от алфавита. Повторение класса символов 64 раза превышает лимит регулярных выражений в CEL у Envoy 1.40.2. При таком отказе в журнале процесса Envoy появляется `regular expression exceeds max allowed size`, а клиент не получает HTTPS-ответ.

Для локальной регрессии укажите в `IORI_TEST_ENVOY_1_40_2` путь к бинарному файлу из закреплённого образа Envoy. Из корня репозитория выполните `go test -count=1 -v -run '^TestManagedHTTPSAccessLogWithNativeEnvoy$' ./internal/kubeobserve`. Тест поднимает Envoy на временном Unix-сокете и проверяет две допустимые записи среди девяти запросов. Если переменная не задана, Go пропустит эту проверку. В приёмке Kind дополнительно обязательны ответы приложения по HTTPS и чтение наблюдений через Iori.

Без Kubernetes можно проверить рендер и выполнить VRL на точном Vector. Аргумент `--crds` принимает YAML официальных CRD VictoriaMetrics Operator v0.76.0, Envoy Gateway v1.10.1 и Gateway API v1.6.1. Скрипт использует Python с PyYAML и jsonschema.

```sh
unshare -Urn deploy/observability/tests/verify.py --vector /path/to/vector \
  --envoy-chart deploy/envoy-gateway \
  --crds /path/to/vm-operator-crds.yaml /path/to/envoy-crds.yaml /path/to/gateway-api.yaml

unshare -Urn deploy/observability/smoke/run.py --envoy-chart deploy/envoy-gateway \
  --output /path/to/private-render
```

Физический вход создаёт новый случайно названный Kind-кластер и отдельную сеть Docker. Запускайте через слот `stand` рабочей площадки. Требуются Kind 0.32.0, локальный кеш точного официального node image Kubernetes v1.36.1, официальные архивы чартов, подготовленные заранее, и минимум 3 GiB свободного `/dev/shm` для containerd и томов этого кластера. Слот имеет лимит 8192 MiB. При первом запуске Kubernetes data plane и kubelet должны получить доступ к закреплённым upstream-образам. В smoke Envoy Gateway имеет upstream лимит 1024 MiB, два приложения по 64 MiB и два Envoy data plane по 256 MiB плюс штатные sidecars. [Официальный узел Kind и поддержка NetworkPolicy](https://github.com/kubernetes-sigs/kind/releases)

```sh
heavy-slot.sh stand -- python3 deploy/observability/smoke/run.py \
  --envoy-chart deploy/envoy-gateway --output /path/to/private-evidence --run \
  --envoy-package /path/to/gateway-helm-1.10.1.tgz \
  --operator-package /path/to/victoria-metrics-operator-0.69.0.tgz
```

Стенд проверяет HTTPS к двум приложениям, выдачу одного 200 и одного 503, отсутствие контрольных headers и query в Envoy и VictoriaLogs, числовые tenant и четыре метки, counter и histogram в VictoriaMetrics. Отдельно проверяет запрет записи зарезервированной аннотации, прямое подключение из namespace приложения, оба mTLS POST, отсутствующий или чужой сертификат, неразрешённый путь и неизвестную пару scope. Архивы чартов проверяются по SHA-256. Kubeconfig, серверные и клиентские ключи создаются во временном каталоге стенда, а вывод включает только открытые сведения тестового окружения.
