# Владелец размещения Iori

## Фиксированная карта в API

Для установки, в которой только Iori API планирует назначения и разрешает цели наблюдения, включите `platform.placement.fixed` и опустите `platform.placement.owner`. Этот режим использует закреплённый `policy.json` из того же контракта размещения. `readerUri` задаёт установленную роль самого API и проверяется по `readers` точного адреса Environment. Клиентские запросы продолжают проходить штатный HTTP или приватный gRPC допуск Iori. API передаёт проверенную цель действующему владельцу наблюдения без дополнительного входящего метода.

```json
{
  "timeout": "2s",
  "fixed": {
    "policyFile": "/var/run/iori/placement/policy.json",
    "policySha256": "<sha256 точных байтов policy.json>",
    "readerUri": "spiffe://site.example/iori/placement",
    "databaseName": "iori_placement",
    "database": {
      "dsnFile": "/var/run/iori/placement/postgres-dsn",
      "caFile": "/var/run/iori/placement/postgres-ca.crt"
    },
    "wal": {
      "timeout": "2s",
      "owner": {
        "origin": "https://placement-wal.example",
        "peerUri": "spiffe://site.example/placement/wal",
        "tls": {
          "certificateFile": "/var/run/iori/placement/wal-client.crt",
          "keyFile": "/var/run/iori/placement/wal-client.key",
          "caFile": "/var/run/iori/placement/wal-ca.crt"
        }
      }
    }
  }
}
```

Смонтируйте материалы размещения в отдельный read-only том API. Подключите выделенный PostgreSQL login с `iori_placement_runtime` и отдельным WAL-допуском. Укажите утверждённое имя базы в `databaseName`. При переносе ранее установленной карты загрузите тот же закреплённый файл и ту же базу привязок. Каждая реплика API сверяет `databaseName` с DSN и с фактической базой каждого нового PostgreSQL-сеанса. До обслуживания реплика закрепляет неизменяемые факты и получает подтверждение удалённого WAL. Исторические селекторы сохраняют прежние области и идентификаторы снимков. Переназначение существующей цели требует отдельного перехода с покрытием прежних и новых владельцев.

Если `iori-route-effect-owner` использует `pool.placement`, оставьте для него отдельный слушатель `iori-placement-owner` с прежним mTLS и той же базой привязок. Такой владелец использует собственный клиентский сертификат для точечного read-back. Вывести отдельный процесс можно после перевода этого потребителя на другой проверенный источник точной цели.

## Отдельный mTLS-владелец

`iori-placement-owner` обслуживает два внутренних метода Iori по mTLS. `/v1/plan-assignment` возвращает полный набор защищаемых целей окружения. `/v1/resolve-read-targets` выбирает владельца для каждого наблюдения по точному селектору. Процесс читает закреплённый профиль площадки. Контроллер использует приватное API Iori и применяет изменения через владельцев эффектов. [Контракт размещения](../product/production/platform-adapters.md#d6-пакетный-read-back)

## Границы фиксированного контура

Для каждого Environment оператор площадки закрепляет полный набор целей **до первого физического эффекта**. При подключении существующего окружения этот набор подтверждается по журналам владельцев, включая выданные команды с неизвестным исходом и замещённые `pending` назначения. Все физические записи должны проходить через закреплённые владельцев и их ограждения. Список Kubernetes-объектов показывает видимые эффекты и сам по себе не подтверждает полноту ранее выданных разрешений.

В этом профиле обычные workload и Job получают по одному точному владельцу на Environment, если соответствующий класс включён. Маршруты закрепляются по паре `routeId, routeVersion`. `targets` включает текущих и прежних владельцев, чтобы при смене контроллера барьер охватил весь набор, даже если ни один компонент сейчас не использует прежнюю цель. Перед открытием слушателя процесс закрепляет весь инвентарь и выбор владельцев в журнале PostgreSQL с подтверждением удалённого WAL. Перезапуск с несовместимой картой блокируется. Перенос активного эффекта требует отдельной процедуры с независимым подтверждением завершения старых команд и новым планом.

## Материалы установки

Оператор готовит `policy.json`. Ниже профиль одного окружения. `readers` содержит точные SPIFFE URI клиентских сертификатов Iori, а `controllers` содержит канонические ID допущенных сервисных аккаунтов Kaname. Профиль привязан к полному адресу Environment.

```json
{
  "version": 1,
  "installationId": "site-a",
  "profiles": [
    {
      "address": {
        "accountId": "account-a",
        "projectId": "project-a",
        "applicationId": "iap-00000000000000001",
        "environmentId": "ien-00000000000000001"
      },
      "readers": ["spiffe://site.example/iori/placement"],
      "controllers": ["controller-a", "controller-b"],
      "targets": [
        {"kind": "workloads", "targetId": "workload-a"},
        {"kind": "workloads", "targetId": "workload-history"},
        {"kind": "jobs", "targetId": "jobs-a"},
        {"kind": "routes", "targetId": "routes-a"}
      ],
      "workloadTargetId": "workload-a",
      "jobTargetId": "jobs-a",
      "routes": [{"routeId": "catalog", "routeVersion": "v1", "targetId": "routes-a"}],
      "retiredRoutes": [
        {"routeId": "catalog", "routeVersion": "v1", "removedAtRevision": "18", "generation": "2", "specRevision": "19"}
      ]
    }
  ]
}
```

`retiredRoutes` — необязательный список областей чтения снятых маршрутов. Каждая строка связывает точный эпизод `routeId`, `routeVersion`, `removedAtRevision` с одним поколением `generation` и одной ревизией отчёта `specRevision`. Счётчики записываются каноническими десятичными строками в пределах int64. Поколение начинается с `1`, снятие возможно с ревизии `2`, а `removedAtRevision` может совпадать с `specRevision` или предшествовать ей. Записи уникальны по всем пяти полям. Цель берётся из неизменяемого `routes` по точным ID и версии и закрепляется для этой области отдельной записью того же журнала с подтверждением удалённого WAL. Для действующего маршрута владелец размещения выбирает цель по `routes`.

Для снятого workload владелец размещения публикует `retiredWorkloads` по подтверждённой независимой истории слотов. Запись связывает `componentId`, `componentKind`, `removedAtRevision`, `placementSnapshotId`, `generation`, `specRevision`, выбранный `targetId` и полный `slots` с `targetId`, `clusterId`, `namespaceUid`, `deploymentUid`. Счётчики записываются десятичными строками. Приложите пустой `slots` только при подтверждённом отсутствии допущенных слотов. Журнал закрепляет одно покрытие и одного владельца на эпизод и один ID снимка на точную пару поколения и ревизии. Владелец read-back отдельно подтверждает исход каждого слота. Сохраняйте ранее выпущенные снимки, пока их отчёты используются.

Примените `contracts/placement-bindings.sql` из пакета в отдельной базе PostgreSQL. Оператор заранее создаёт группу `iori_placement_runtime` с `NOLOGIN` и выдаёт ей `EXECUTE` на `pg_catalog.pg_control_system()`. Сервисный login получает эту роль и защищённый DSN с `sslmode=verify-full`. Только владелец схемы применяет SQL. Прямое обновление и удаление закреплённых фактов runtime-ролью закрыто. При переключении или восстановлении откройте допуск после проверки той же логической базы, сохранённых записей журнала и подтверждённой линии WAL. Пустая база на том же primary допустима только для первоначальной установки до допуска эффектов. [Ограждение PostgreSQL](../product/production/postgresql-authority.md)

Положите десять файлов в защищённый каталог `IORI_PLACEMENT_MATERIAL`. В `config.json` задайте `version=1`, тот же `installationId`, `timeout` до `3s` и поля из таблицы. Все файловые пути абсолютны под `/var/run/iori/placement-owner`. Сертификат сервера содержит DNS-имя Service и SPIFFE URI, закреплённый в Iori.

| Раздел | Материалы и настройки |
|---|---|
| `listen` | `address=0.0.0.0:8443`, `certificateFile` → `tls.crt`, `keyFile` → `tls.key`, `clientCAFile` → `ca.crt`. |
| `policyFile`, `policySha256` | `policy.json` и SHA-256 его точных байтов в 64 строчных hex-символах. |
| `database` | `dsnFile` → `postgres-dsn`, `caFile` → `postgres-ca.crt`. |
| `wal` | `timeout` до `3s`, `owner.origin` и `owner.peerUri` независимого владельца WAL. Для `owner.tls` используйте `caFile` → `wal-ca.crt`, `certificateFile` → `wal-client.crt`, `keyFile` → `wal-client.key`. Выдайте отдельную клиентскую идентичность. |

## Запуск и сверка

Возьмите `iori-placement-owner` из пакета v14 с поддержкой `retiredRoutes`, опубликуйте образ в целевом реестре и сверьте digest. Создайте неизменяемый Secret с отдельным именем для каждой редакции политики. Разрешите вход из namespace и Pod с точной меткой Iori API. В `IORI_PLACEMENT_EGRESS_POLICY` передайте отдельную NetworkPolicy с тем же `podSelector` и разрешением только к адресам и портам закреплённых PostgreSQL, владельца WAL и DNS, если имена надо разрешать через кластер. Базовый манифест закрывает исходящие соединения.

```bash
kubectl -n "$IORI_PLACEMENT_NAMESPACE" create secret generic "$IORI_PLACEMENT_SECRET" \
  --from-file="$IORI_PLACEMENT_MATERIAL" --dry-run=client -o json \
  | jq '.immutable = true' | kubectl create -f -
python3 scripts/render-release-components.py placement-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_PLACEMENT_NAMESPACE" --image-repository "$IORI_PLACEMENT_IMAGE_REPOSITORY" \
  --secret "$IORI_PLACEMENT_SECRET" --peer 'control-plane:app.kubernetes.io/name=iori-api' \
  > "$IORI_PLACEMENT_MANIFEST"
kubectl apply -f "$IORI_PLACEMENT_EGRESS_POLICY"
kubectl apply -f "$IORI_PLACEMENT_MANIFEST"
kubectl -n "$IORI_PLACEMENT_NAMESPACE" rollout status deployment/iori-placement-owner
```

В `platform.placement.owner` API укажите `origin` HTTPS Service, `peerUri` сервера и `tls` с клиентской парой и CA. `platform.placement.timeout` ограничивает общий бюджет вызова. Для каждой цели в профиле закрепите читателя эффекта и ключ проверки барьера в конфигурации Iori. При первой установке проверьте доступ NetworkPolicy в целевом CNI и отказ соседнего Environment. При смене контроллера сверьте точное поколение, всю совокупность целей до и после смены и подписи владельцев. Разрешение селектора подтверждает адрес владельца. Состояние workload, реальный трафик и результаты Job проверяются отдельными read-back. [Операции контроллера](../product/production/api-contract.md#операции-контроллера-и-оператора) · [Живая приёмка](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

До физического переключения снимите прежние процессы размещения с маршрута и остановите их. Они проверяют журнал при запуске и обслуживают закреплённые ответы из памяти. Сверьте точные пары ключ–digest восстановленного журнала на новом primary и standby с последним подтверждённым снимком до запуска владельца. Затем запустите его с исходной политикой и подключением к проверенному журналу. При свежем отставании удалённого flush дождитесь подтверждения на новой линии и повторите запуск с тем же профилем в пределах окна восстановления. Откройте трафик после успешного запуска и сверки планирования, владельца и покрытия исторического снимка по обоим mTLS-методам. [Сверка WAL после переключения](../product/production/postgresql-authority.md#сверка-новой-линии-wal-перед-открытием)

### Публикация размещения снятого маршрута

До публикации записи `GetTarget` предоставляет полный план с прежним владельцем, а `/v1/resolve-read-targets` для этой области снятия возвращает HTTP 503.

1. Для текущей области возьмите данные из ответа Iori `GetTarget` назначенному контроллеру. `routeRetirements` содержит точные ref и ревизию снятия. `target.generation` и `target.revision` задают поколение и ревизию отчёта. Для исторической области используйте подтверждённые записи деклараций и назначений. Прежнего владельца сверяйте с закреплённой картой и историей допуска. Используйте только эти источники для политики размещения.
2. Добавьте строку `retiredRoutes` для этой области. Если эпизод остаётся открытым при смене поколения или ревизии отчёта, добавьте строку для новой пары. Сохраните строки, нужные для исторических чтений. Пересчитайте `policySha256`, создайте Secret новой редакции и дождитесь завершения обновления владельца размещения.
3. Сверьте у работающего владельца размещения план и выбранного владельца по точному селектору. После публикации записи Iori может обработать очередной применимый `ReportStatus`. Фактический трафик, `destinationSnapshotId` и, при наличии, ограждение на момент снимка подтверждает владелец эффекта маршрута через `/v1/readback`.

Новая редакция владельца читает прежнюю политику без `retiredRoutes`. При такой политике работают планирование и разрешение `route`, а точечное чтение `retired_route` требует опубликованной записи. Прежние бинарники отвергают незнакомое поле. При переходе на точное чтение направляйте запросы через Service только к экземплярам новой редакции с опубликованной политикой. Уже запущенный процесс продолжает обслуживать загруженную редакцию профиля после появления новой записи в журнале.
