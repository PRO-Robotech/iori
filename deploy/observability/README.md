# Операторская наблюдаемость Iori

Чарт поднимает VictoriaLogs и VictoriaMetrics через VictoriaMetrics Operator. Каждый backend получает одну реплику, свой PVC и ClusterIP. Vector читает access logs Envoy с каждого Linux-узла и из одних и тех же проверенных событий отправляет JSON-строки в VictoriaLogs и метрики в VictoriaMetrics. При включении частного Envoy query-proxy оба API чтения доступны серверу Iori по mTLS. Клиентское приложение обращается к серверу Iori с собственной авторизацией. [VLSingle](https://docs.victoriametrics.com/operator/resources/vlsingle/) · [VMSingle](https://docs.victoriametrics.com/operator/resources/vmsingle/) · [Vector Kubernetes logs](https://vector.dev/docs/reference/configuration/sources/kubernetes_logs/)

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

Все события помечаются `source=envoy_access`, `cluster_id`, `account_id`, `project_id`, `application_id` и `environment_id`. VictoriaLogs получает время CRI, ограниченный HTTP-метод, код, длительность в миллисекундах, объёмы запроса и ответа, а также служебную принадлежность маршрута. Метод вне перечня стандартных значений становится `OTHER`. У Envoy нет операторов печати headers, URI, query, тела, адресов или идентификатора клиентского запроса. Vector ещё раз строит закрытый набор полей.

`iori_gateway_http_requests_total` имеет метки области, `instance` по UID Pod и `status_class` со значениями `1xx`–`5xx` либо `none`. `iori_gateway_http_request_duration_seconds` даёт histogram с теми же метками. Источник событийный, поэтому интервалы без проб могут не содержать рядов. Для 5xx используйте rate по `status_class="5xx"` и тем же четырём меткам области. [VictoriaLogs input](https://docs.victoriametrics.com/victorialogs/data-ingestion/vector/) · [Prometheus remote write](https://vector.dev/docs/reference/configuration/sinks/prometheus_remote_write/)

Для подключения сервера Iori используйте `values.query-proxy.example.yaml`. Выдайте серверу Iori краткоживущий клиентский сертификат с указанным URI SAN от выделенного CA. Установите в namespace чарта два существующих Secret: TLS leaf прокси с SAN `iori-observability-query.iori-observability.svc` и только публичный `ca.crt` издателя Iori. Ключ клиента и ключ CA остаются у своих владельцев. После обновления материалов проверьте новый handshake и перезапустите Deployment, если требуется перечитать Secret. [Envoy TLS](https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/transport_sockets/tls/v3/tls.proto)

По mTLS доступны два точных POST пути на `https://iori-observability-query.iori-observability.svc`.

- `/api/v1/query_range` отправляет предопределённый server-side PromQL в VictoriaMetrics. Сервер Iori проверяет допуск к Environment и сам подставляет четыре точные метки области.
- `/select/logsql/query` выбирает числовой tenant только по паре `X-Iori-Account-Id` и `X-Iori-Application-Id` от удостоверенного Iori. Envoy перезаписывает числовые заголовки назначения и удаляет переданные Iori scope headers. Iori проверяет право на точный Environment, всегда добавляет `source:="envoy_access"` и четыре метки, а при выдаче проверяет каждую строку и убирает служебные поля.

### Runtime и журналы сборки

Исполняемое подключение этого чарта ограничено потоком `envoy_access`. Регистрировать будущие источники runtime и build следует через отдельный внутренний writer с собственной workload identity, отдельной аудиторией и короткоживущим удостоверением. Нельзя использовать доступ Iori для чтения как допуск к записи. [Kubernetes ServiceAccount identities](https://kubernetes.io/docs/concepts/security/service-accounts/)

- Сборщик runtime подтверждает привязку Kubernetes ServiceAccount в namespace Account, Pod UID и актуальной попытки/ревизии у владельца запуска. По защищённой записи площадки он разрешает ровно `account_id`, `project_id`, `application_id` и `environment_id`. В ACL попадает разрешённый структурированный вывод, а строки workload не определяют scope.
- Внешний сборщик создаёт уникальный `attempt_id` до Git и сохраняет его с каноническими четырьмя ID, назначенным worker и разрешённой операцией. Writer проверяет его workload identity, актуальный lease и точное соответствие `attempt_id` защищённому назначению. Он выставляет `source=build`, `attempt_id` и scope сам, даёт последовательный номер строки с идемпотентностью на повторе и подбирает числовой tenant по тому же реестру. Вывод этапов Git, registry и служебных шагов проходит отдельный allowlist до записи.
- Для обоих потоков нужны утверждённые производители, строгий вход writer, read-back идентичности владельца и отрицательные проверки чужого scope, оконченной попытки, утечки токена и подмены номера строки. В chart нет ingest endpoint для workload и учётных данных такой записи. [Контракт сборки Iori](../../docs/deployment/project-file.md#клиентские-логи-сборки-образа)

## Проверка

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
