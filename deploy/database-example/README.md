# Внешний PostgreSQL для прикладной привязки Iori

Пример создаёт один PostgreSQL-кластер, одну прикладную базу и две отдельные SQL-роли через CloudNativePG 1.31.0. Независимый Job проверяет рабочий TLS-вход и публикует строку подключения `dsn` и публичный PEM PostgreSQL `ca` в одной неизменяемой версии записи OpenBao KV v2. Пара `mount/path` и физическая версия KV (1) относятся к оператору базы. Iori использует существующий D5/D6-контракт владельца базы для допуска и связывания логической версии с этой физической записью. [Контракт привязки Iori](../../docs/product/production/platform-adapters.md#d5-проверка-версии-маршрута-и-привязки-бд)

## Подготовка

1. Выделите namespace инфраструктуры БД, например `database-infra`. Настройте для него доступ администратора базы и доверенного провижионера. Размещайте приложение и сервисы Iori в их собственных namespace. Защитите Secret этого namespace шифрованием at rest и ограничьте доступ на чтение секретов и создание Pod только инфраструктурными субъектами.
2. Установите подписанный релиз CloudNativePG `v1.31.0` по официальной процедуре платформы с областью наблюдения нужных инфраструктурных namespace. Закрепите образ контроллера по digest из проверенного пакета. Для `postgres.image` укажите совместимый образ с версией и digest в формате `registry/repository:18.5@sha256:<digest>`. CNPG определяет версию PostgreSQL по тегу. Укажите хранилище. Значение `postgres.instances: 1` подходит для демонстрации. HA, резервное копирование и восстановление требуют установленной политики платформы. [Релиз CloudNativePG](https://github.com/cloudnative-pg/cloudnative-pg/releases/tag/v1.31.0) · [Конфигурация оператора](https://cloudnative-pg.io/docs/1.31/operator_conf/) · [Формат образа](https://cloudnative-pg.io/docs/1.31/quickstart/)
3. Подготовьте OpenBao KV v2, Kubernetes auth и сертификат его HTTPS endpoint. Создайте ConfigMap с публичной цепочкой в ключе `ca.crt` в namespace инфраструктуры и укажите его в `openBao.caConfigMap`. Настройте точный доступ издателя к активному HTTPS endpoint, DNS и сервису PostgreSQL. [Kubernetes auth OpenBao](https://openbao.org/docs/auth/kubernetes/)
4. Соберите и опубликуйте образ издателя из исходников этой ветки. Передайте его неизменяемый digest как `publisher.image`. Например, локальный вход образа создаётся из корня репозитория командами:

   ```sh
   publisher_context=$(mktemp -d)
   trap 'rm -r -- "$publisher_context"' EXIT
   CGO_ENABLED=0 go build -trimpath -o "$publisher_context/database-binding-publisher" ./deploy/database-example/publisher
   docker build -f deploy/database-example/publisher/Dockerfile -t iori-database-publisher:local "$publisher_context"
   ```

   Применяйте chart после того, как оба digest и OpenBao-профиль указаны в локальном values. Установите Helm release `example` в уже подготовленный namespace:

   ```sh
   helm upgrade --install example deploy/database-example --namespace database-infra -f example-values.yaml
   ```

## TLS с корневым CA аккаунта

По умолчанию CNPG выпускает серверный сертификат и создаёт CA для демонстрации. Для установки с CA аккаунта площадка заранее готовит два Secret в namespace инфраструктуры БД и указывает оба имени в values.

```yaml
postgres:
  certificates:
    serverTLSSecret: example-postgres-server-tls
    serverCASecret: example-account-ca
```

`serverTLSSecret` содержит серверный ключ в `tls.key`, а в `tls.crt` хранит сертификат с промежуточной цепочкой. DNS SAN должен включать точное имя, которое издатель записывает в DSN, например `example-postgres-rw.database-infra.svc`. В `serverCASecret` ключ `ca.crt` содержит публичный PEM корня аккаунта или набор доверенных корней при ротации. Издатель монтирует этот файл для чтения, проверяет TLS через `verify-full` и публикует тот же PEM в поле `ca` OpenBao. Выпуск и обновление сертификатов выполняет площадка. [Сертификаты CloudNativePG](https://cloudnative-pg.io/docs/1.31/certificates/)

## Ограниченный доступ издателя к OpenBao

Для примера задайте KV mount `iori-database`, key `demo/application/r1`, auth mount `kubernetes`, роль `iori-db-example-publisher` и аудиторию `urn:iori:database-publisher`. Политика доступа для этой единственной записи:

```hcl
path "iori-database/data/demo/application/r1" {
  capabilities = ["create", "read"]
}
```

Администратор OpenBao привязывает эту политику к конкретным namespace и ServiceAccount. Helm release `example` создаёт `example-postgres-publisher`.

```sh
bao write auth/kubernetes/role/iori-db-example-publisher \
  bound_service_account_names=example-postgres-publisher \
  bound_service_account_namespaces=database-infra \
  audience=urn:iori:database-publisher \
  token_policies=iori-db-example-publisher \
  token_no_default_policy=true \
  token_ttl=5m
```

ServiceAccount использует только проектированный JWT с этой аудиторией. Издателю не требуется Kubernetes Role или RoleBinding. Kubelet монтирует ровно два ключа `username` и `password` из Secret `example-postgres-runtime-password` и только публичный `ca.crt` из Secret доверия PostgreSQL. По умолчанию это `example-postgres-ca`, а при использовании CA аккаунта имя задаётся в `postgres.certificates.serverCASecret`. CNPG генерирует пароль в инфраструктурном Secret для настройки PostgreSQL. Это явная граница данного демонстрационного профиля. Kubernetes Secret остаётся под управлением оператора в закрытом namespace, а OpenBao служит источником значения для приложения. [Генерация паролей DatabaseRole](https://cloudnative-pg.io/docs/1.31/declarative_role_management/)

## Разделение миграции и runtime

`app_migration` владеет БД `application` и схемой `iori_example`. Отдельная система миграций получает его Secret `example-postgres-migration-password` через свой инфраструктурный профиль. Изначально `iori_example_app` получает `CONNECT` к БД и `USAGE` схемы. Примените [прикладную миграцию](../../examples/config-secret-postgres/migrations/001_notes.sql) от `app_migration`. Миграция создаёт таблицу `iori_example.notes` и выдаёт право чтения и добавления строк логину `iori_example_app`.

Публикация проверяет TLS с `sslmode=verify-full`, primary, SQL-роль и права схемы. Проверка требует, чтобы у runtime-логина отсутствовали права создания базы, объектов в `iori_example` и `public`, временных таблиц и полномочия администратора. Предметные права DML проверяет владелец миграций для своих таблиц. [Перечень привилегий CNPG](https://cloudnative-pg.io/docs/1.31/declarative_database_management/)

## Подтверждение и потребитель

Текущее состояние базы принадлежит CNPG. Сверьте готовность `Cluster`, `Database.status.applied` и наблюдение `DatabaseRole.status.password`. Job `example-postgres-publisher` завершается успешно после точного чтения двух полей сохранённой KV-версии. Его stdout выдаёт только mount, path, версию и имена ключей. Повтор с теми же значениями идемпотентен. CAS 0 сохраняет ранее опубликованную запись, а конфликт останавливает публикацию. [OpenBao KV v2](https://openbao.org/docs/secrets/kv/kv-v2/)

Штатный владелец базы публикует логическую версию после подтверждения PostgreSQL, применения миграции, точного чтения KV-версии и проверки актуальных прав. Установите эту версию через API владельца базы, затем передайте её штатному D5/D6-проверяющему Iori. Создайте две привязки `database` с общей логической версией и одной закреплённой физической версией KV. Ключ `dsn` передайте в `DATABASE_URL`, а ключ `ca` в `DATABASE_CA`. Приложение использует `verify-full` и загружает CA из `DATABASE_CA`. Потребитель читает оба значения через штатный OAuth-допуск OpenBao, используя права своего выпуска. Права издателя используются только для публикации.

Этот Job показывает разовую выдачу. Автоматическая смена пароля и обработка отзыва требуют штатного владельца, который публикует новую логическую версию и KV-координату, проверяет смену в PostgreSQL и учитывает активные выпуски. Периодическая ротация CNPG в демонстрации выключена, пока нет согласованного процесса. Для окончания демонстрации отзовите runtime-допуск и отработайте судьбу оставшихся объектов по инфраструктурной политике. `Database` и `DatabaseRole` используют `retain` для SQL-объектов; удаление самого `Cluster` или его PVC требует собственной политики хранения.
