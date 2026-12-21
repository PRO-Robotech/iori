# Допуск PostgreSQL в локальном Kind

`WALAdmission` хранит запись чистой установки `prt-iori/iori-mvp` в Kubernetes API группы `iori.pro-robotech.io/v1alpha1`. Helm chart `deploy/iori` включает CRD, права и начальный закрытый допуск. Имя записи задаёт `walAdmission.name`, идентификатор установки задаёт `installationId`, namespace задаёт релиз. Владелец WAL закрепляет namespace, имя и UID записи. `metadata.generation` отслеживает изменения сохранённой спецификации.

Первая установка через Helm создаёт закрытый допуск, если точная запись отсутствует. Существующая запись используется с прежним UID. Helm сохраняет созданный допуск благодаря аннотации `helm.sh/resource-policy: keep`, обновление chart пропускает шаблон начального допуска. Для проверки на работающем кластере используйте `helm template --dry-run=server`. [CRD](../iori/crds/wal-admission.yaml) · [Шаблон начального допуска](../iori/templates/wal/admission.yaml)

Учётная запись `iori-wal-owner` читает через `GET` только `iori-mvp`. Манифест оставляет роль `iori-wal-admission-publisher` без привязки. Оператор привязывает её к своему отдельному удостоверению, читает указанную запись и выполняет `PUT` с полученным `metadata.resourceVersion`, сохраняя метаданные и аннотации. При конфликте оператор снова читает запись и проверяет состояние допуска перед следующим решением. `metadata.resourceVersion` передаётся серверу без преобразования, а `spec.generation` задаёт номер допуска.

Чтобы заменить открытый допуск, сначала закройте его с тем же поколением. После ограждения прежнего primary, проверки физического удалённого потока и подтверждения WAL откройте следующее поколение. Имя установки неизменно. Владелец WAL проверяет живые SQL-наблюдения primary и standby при выдаче результата. [Контракт допуска PostgreSQL](../../docs/product/production/postgresql-authority.md)

## Физическая реплика внутри CloudNativePG

Для одного CNPG Cluster с двумя инстансами включите штатные HA replication slots и настройте `spec.postgresql.synchronous` с `method: first`, `number: 1`, `dataDurability: required` и `maxStandbyNamesFromCluster: 1`. На primary `SHOW synchronous_standby_names` должен показать одного участника с именем standby Pod. Возьмите имя слота из фактического WAL receiver. Для стандартного префикса слот выглядит как `_cnpg_iori_postgres_2`.

Создайте отдельный read-only LOGIN `iori_wal_observer` и загрузите [SQL наблюдения](wal-observation-functions.sql) в базу наблюдения на primary от имени доверенного владельца, обычно `postgres`. Для `bootstrap.initdb.postInitApplicationSQLRefs` укажите этот SQL после создания роли. Скрипт отдаёт ей `USAGE` схемы и `EXECUTE` четырёх функций наблюдения. DDL поступает на standby через физический WAL. Для API поставки v78 создайте `iori_wal_observer` до старта мигратора. Используйте базу `iori`. Миграция `20261221140000` даёт этой роли чтение представления `iori_api_readiness.schema_migrations`. Логин API — `iori_api`, логин отдельного профиля отчётов — `iori_api_report`. [Допуск API к PostgreSQL](../../docs/deployment/kubernetes-readback.md#доступ-api-к-postgresql).

В конфигурации `wal-owner` укажите Kubernetes-источник допуска и `.postgres.cnpg`.

```json
{
  "namespace": "prt-iori",
  "clusterName": "iori-postgres",
  "clusterUid": "66215ba7-6e1b-4e8f-82b6-a032bd00935c",
  "primary": {
    "peerIdentity": "cnpg-66215ba7-6e1b-4e8f-82b6-a032bd00935d",
    "podName": "iori-postgres-1",
    "podUid": "66215ba7-6e1b-4e8f-82b6-a032bd00935d",
    "podIp": "10.244.0.10"
  },
  "standby": {
    "peerIdentity": "cnpg-66215ba7-6e1b-4e8f-82b6-a032bd00935e",
    "podName": "iori-postgres-2",
    "podUid": "66215ba7-6e1b-4e8f-82b6-a032bd00935e",
    "podIp": "10.244.0.11"
  }
}
```

Замените UID и IP из примера данными читаемых Kubernetes-объектов. Используйте те же `peerIdentity` как ключи `.postgres.peers` и значения `primaryPeerIdentity` и `standby.peerIdentity` в открытом допуске. Два SQL профиля используют `sslmode=verify-full`, назначенную CA и один закреплённый SHA-256 SQL-сертификата CNPG. Имя TLS берётся из DSN штатного `-rw` или `-ro` сервиса соответствующей стороны. Допустим и точный Pod IP с сертификатом с таким IP SAN. Владелец открывает TCP/5432 прямо на закреплённый Pod IP. В профиле standby укажите роль `streaming_replica`, фактические subject DN, issuer DN и серийный номер сертификата WAL-клиента.

Предоставьте `iori-wal-owner` дополнительно `get` для `postgresql.cnpg.io` `clusters` на имя выбранного Cluster и для `pods` на два имени в его namespace. До и после SQL проверок владелец читает именно эти три объекта. Ему нужны стабильный primary в `currentPrimary` и `targetPrimary`, два Ready Pod под управлением закреплённого Cluster UID и неизменные `resourceVersion` в пределах одного наблюдения. PostgreSQL должен видеть адрес standby Pod в `pg_stat_replication.client_addr`. После замены Pod его прежний `peerIdentity` больше недействителен. Обновите закреплённую топологию и выдайте новый допуск после проверки сохранённого префикса WAL.

Два Pod на одном узле Kind подтверждают физическую синхронную репликацию и привязку TLS к топологии. Требования к независимости отказов для эксплуатационного допуска остаются в [контракте PostgreSQL](../../docs/product/production/postgresql-authority.md).

Прежний стендовый `iori-wal-etcd` обладает собственными PVC и сертификатами. Его эксплуатация требует отдельного владельца и прежнего ключа допуска. Профиль Kind использует запись `WALAdmission` из Kubernetes API.
