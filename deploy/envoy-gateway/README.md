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

Для клиентских логов используйте [операторный чарт наблюдаемости](../observability/README.md) и его пострендерер. Пострендерер назначает каноническую область маршрута под правами владельца доставки. Vector принимает структурированные записи только из выделенного контура Envoy и публикует их в tenant приложения. Поля запроса с пользовательскими данными отбрасываются перед отправкой в VictoriaLogs.

Журнал конкретного Environment читает Iori через `GET /iori/v1/environments/{environment_id}/ingressLogs`. Для выдачи нужны штатный mTLS-прокси, опубликованный каталог Iori ревизии 4 и право `readIngressLogs` в Kaname. [Контракт чтения](../../docs/product/production/ingress-logs.md)
