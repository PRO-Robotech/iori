# Envoy Gateway для приложений Iori

Чарт создаёт HTTPS-вход одного Account и маршруты к существующим Kubernetes Service. У каждого маршрута свой hostname и Secret с публичным сертификатом. В пользовательском iori.yaml маршрут по-прежнему выбирается через `route.id` и `route.version`. Площадка рендерит этот чарт после согласования привязок к Account, приложению и Environment.

## Подготовить кластер

Установите CRD Gateway API v1.6.1 (канал Standard), CRD Envoy Gateway v1.10.1 и контроллер Envoy Gateway v1.10.1. Ветка v1.10 поддерживает Kubernetes v1.34–v1.37. Для TLS и mTLS включите Backend API через `config.envoyGateway.extensionApis.enableBackend: true` в значениях чарта контроллера. [Релиз Envoy Gateway](https://gateway.envoyproxy.io/news/releases/notes/v1.10.1/) · [Матрица совместимости](https://gateway.envoyproxy.io/news/releases/matrix/) · [Установка CRD](https://gateway.envoyproxy.io/v1.10/install/install-helm/#installing-crds-separately) · [Включение Backend API](https://gateway.envoyproxy.io/v1.10/install/install-helm/#enable-backend-api)

Подготовьте принятый контроллером GatewayClass с `spec.controllerName: gateway.envoyproxy.io/gatewayclass-controller`. Укажите его имя в `gatewayClassName` (в примере `eg`). Оставьте отдельный Envoy для каждого Gateway и выдавайте клиентский сертификат для конкретного upstream только через Secret его маршрута. Чарт создаёт Gateway, EnvoyProxy, HTTPRoute и Backend для защищённых upstream. Контроллер, CRD, GatewayClass, namespace и материалы сертификатов готовит площадка. [Настройка EnvoyProxy](https://gateway.envoyproxy.io/v1.10/tasks/operations/customize-envoyproxy/) · [Режимы развёртывания](https://gateway.envoyproxy.io/v1.10/tasks/operations/deployment-mode/)

## Настроить маршрут

Скопируйте пример в `account-values.yaml`. Укажите в `accountId` существующий namespace аккаунта, затем перечислите Service, номера их портов, Secret типа `kubernetes.io/tls` для HTTPS и при необходимости материалы внутреннего TLS. Ссылки маршрута на эти ресурсы локальны для namespace аккаунта. Площадка подтверждает, что Service выбирает только нужное приложение и слушает требуемый порт, а CA закреплён за этим Account. Gateway принимает HTTPRoute из того же namespace. Права на запись маршрутов и политик, передачу Secret и изменение EndpointSlice принадлежат контроллерам площадки. В режиме mTLS отдельно ограничьте доступ к клиентскому ключу Envoy, включая возможность смонтировать Secret при создании Pod. [Пример значений](values.example.yaml)

| `backend.mode` | Что должно слушать приложение |
|---|---|
| `http` | HTTP на указанном порту. Вход пользователя сохраняет HTTPS. |
| `tls` | TLS с точным DNS SAN из `serverName`. CA аккаунта берётся из `caConfigMap`, ключ `ca.crt`. |
| `mtls` | TLS с теми же проверками сервера. Pod или sidecar также проверяет цепочку клиента и разрешённую идентичность Envoy. У Envoy свой клиентский Secret указанного маршрута. |

Защищённые режимы используют `Backend` типа `KubernetesService`. Envoy получает адреса Pod из EndpointSlice. TLS-параметры входят в тот же ресурс, на который ссылается маршрут. Если этот ресурс отсутствует, маршрут не может выбрать обычный Service как запасной вариант. Режим задаётся явно при публикации, смена режима требует повторной проверки маршрута. [Service backend и EndpointSlice](https://gateway.envoyproxy.io/v1.10/tasks/traffic/backend/#kubernetes-service-backends) · [Backend mTLS](https://gateway.envoyproxy.io/v1.10/tasks/security/backend-mtls/)

```sh
helm template account-edge deploy/envoy-gateway -n acc-example \
  -f deploy/envoy-gateway/values.example.yaml
```

Установите чарт из корня репозитория со своим файлом значений. Namespace в `-n` должен совпадать с `accountId`.

```sh
helm upgrade --install account-edge deploy/envoy-gateway -n acc-example \
  -f account-values.yaml
```

Для публичного входа направьте DNS имена маршрутов на адрес шлюза.

Перед открытием маршрута сверяйте актуальные `Accepted`, `ResolvedRefs` и `Programmed` у применимых ресурсов и проводите HTTPS-пробу до нужного Pod. Для TLS проверьте отказ с чужим CA и неверным DNS SAN. Для mTLS также проверьте отсутствие клиентского сертификата, чужой CA и недопущенную клиентскую идентичность. Для всех режимов проверьте отказ Route из другого namespace и прямого обхода edge. Проверка конфигурации дополнительно должна связать фактический upstream, Pod UID, ревизию Iori и завершение запросов прежнего пула при переключении. [Контракт доказательства маршрута Iori](../../docs/product/production/platform-adapters.md#маршрут-и-доказательство-пробы)

## Логи приложения в VictoriaLogs

EnvoyProxy пишет JSON access log совпавшего маршрута в stdout. Идентификатор берётся из xDS-метаданных маршрута и представлен парой `route_namespace` и `route_name`. Запись содержит метод, статус, задержку, объём ответа, признаки ошибки и ID запроса. Query string, тела, Cookie и Authorization в формат не входят. `upstream_address` оставляйте в операторской копии для сверки маршрута. [Метаданные в access log Envoy Gateway](https://gateway.envoyproxy.io/v1.10/tasks/observability/proxy-accesslog/#gateway-api-metadata)

Доставка в VictoriaLogs и клиентский доступ описаны ниже как отложенная схема.

Сборщик принимает записи только от доверенных процессов Envoy. Для записи с ровно одним `HTTPRoute` он по собственному реестру привязывает `clusterId`, namespace и имя маршрута к каноническим `accountId` и `applicationId`. Запись с неизвестной, устаревшей или неоднозначной привязкой остаётся в операторских логах. Реестр хранит устойчивое соответствие каждой пары Account и Application отдельному числовому tenant VictoriaLogs. Сборщик группирует записи по tenant и задаёт `AccountID` и `ProjectID` при отправке на `/insert/jsonline`. В этом отображении `ProjectID` VictoriaLogs служит числовым ID приложения внутри Account.

При чтении отдельный доверенный шлюз проверяет право пользователя на целевое приложение в Kaname, выбирает свой tenant и выставляет оба заголовка сам. Прямой доступ клиентов к VictoriaLogs закрыт. Один и тот же допуск применяется к поиску, сводкам, перечислению полей и live tail. Чарт настраивает выпуск JSON-логов. Доставка и изоляция чтения требуют установленного сборщика и шлюза логов. [Приём JSON-логов](https://docs.victoriametrics.com/victorialogs/data-ingestion/#json-stream-api) · [Tenants VictoriaLogs](https://docs.victoriametrics.com/victorialogs/#multitenancy)

### Отложенная реализация клиентского доступа

Сохранить схему для вкладки «Входящий трафик» приложения и чтения из CLI. Сборщик и шлюз чтения разворачиваются отдельно. Kaname выдаёт решения по существующим ресурсам Iori, а Iori остаётся пассивным API. Если права на окружения различаются, область поиска, сводок и live tail должна учитывать допуск к конкретному Environment.

При приёмке провести запросы к двум приложениям с разными правами, включая ошибку upstream. Проверить поиск, сводки и live tail с пользовательским токеном, подставленными tenant-заголовками и отзывом доступа во время открытого потока. Отдельно проверить повторное использование имени маршрута после удаления и задержанные записи от прежнего владельца. При отсутствии однозначной принадлежности запись остаётся в операторской диагностике.
