# Установка Iori

На чистом Kind сначала установите инфраструктуру и дождитесь готовности операторов. Затем установите Iori в `prt-iori`. Чарт управляет ресурсами Iori и создаёт PostgreSQL через CloudNativePG. [Порядок Helm-релизов](../kind-mvp/prerequisites/)

## База и материалы установки

В чистом Kind сначала установите базу отдельным Helm-релизом после CNPG Operator.

```bash
helm install iori-postgres deploy/iori -n prt-iori --create-namespace --wait --skip-crds \
  -f deploy/kind-mvp/prerequisites/iori-postgres.yaml \
  --set-file postgresql.walObservationSQL=deploy/postgresql/wal-observation-functions.sql
```

Этот профиль создаёт один `Cluster/iori-postgres` с двумя экземплярами и обязательной синхронной репликацией. Он выпускает раздельные учётные данные `iori_migrate`, `iori_api` и `iori_wal_observer`. Последняя роль читает только проекции WAL, которые CNPG устанавливает при инициализации базы. Helm хранит установочные Secret в namespace базы. После установки базы значения релиза Iori задают `postgresql.enabled=false`, `api.migrationSecret=iori-db-migration-connection`, `api.database.connectionSecret=iori-db-runtime-connection` и общий публичный CA в `api.migrationCASecret` и `api.database.caSecret` со значением `iori-postgres-ca`. Мигратор и API получают свои подключения через отдельные тома.

### Установка в существующем namespace

Пример ниже относится к существующему `iory-system`. При первом выпуске CNPG создаёт Secret `iori-postgres-app` для владельца `iori_migrate` и `iori-postgres-ca` с публичным CA. Передайте Secret `iori-db-api-login` типа `kubernetes.io/basic-auth` с `username=iori_api` и отдельным паролем. CNPG назначит этому логину `iori_runtime`.

```bash
helm upgrade --install iori deploy/iori --namespace iory-system --create-namespace
kubectl -n iory-system wait --for=condition=Ready --timeout=5m cluster/iori-postgres
```

Имя ресурса CNPG входит в имена его Services и PVC. Для действующего экземпляра с прежним именем сохраняйте текущий `postgresql.name` до переключения на проверенную копию базы. Обновляйте DSN и CA вместе с переключением.

Соберите материалы под профили площадки. Для базы используйте TLS с `sslmode=verify-full` и DNS-имя её сервиса `-rw`. В `iori-migrate-material` поместите `dsn` для `iori_migrate` и `ca.crt`. В `iori-api-material` поместите конфигурацию из [инструкции API](../../docs/deployment/api.md), его DSN под `iori_api` и публичный CA. Привязки и JWT, ключи, сертификаты и конфигурации владельцев хранятся вне Helm values. Значения чартов содержат имена подготовленных Secrets.

Для конфигурации `wal-owner` в режиме Kubernetes прочитайте UID `waladmission/iori-mvp` после первой установки. Передайте точный UID и имя записи, origin Kubernetes, `/var/run/iori/kubernetes-identity/token` и `/var/run/iori/kubernetes-identity/ca.crt`. Передайте `--kubernetes-token-audience` со штатной аудиторией API кластера. Запись создаётся с `active: false`. [Контракт WALAdmission](../postgresql/wal-admission-mvp.md)

## API через values

Для профиля Kind подайте готовые values поставки прямо в `helm install iori deploy/iori -n prt-iori --create-namespace --wait -f "$IORI_VALUES"`. Укажите `api.enabled: true`, полный OCI reference по digest в `api.image`, исходный Git SHA в `api.sourceRevision` и имена двух Secrets из материалов установки. `api.materialSecret` содержит runtime-конфигурацию. `api.migrationSecret` содержит `dsn` и `ca.crt` для мигратора и монтируется только в init-контейнер. В `api.peers.public`, `api.peers.private` и `api.peers.projection` укажите нужные пары `namespace` и `podLabels`. Пустой список закрывает доступ к этому порту. При заданных peers проекции чарт открывает отдельный Service на 11443.

На чистом Kind передайте содержимое `config.json`, дескриптора и файлов удостоверений через `api.materialFiles`. Чарт создаёт неизменяемый `Secret` с именем `api.materialSecret` и монтирует его в `/var/run/iori/api`. Точки в именах экранируются при передаче через `--set-file`.

```bash
helm install iori deploy/iori -n prt-iori --create-namespace --wait \
  -f "$IORI_VALUES" \
  --set-file "api.materialFiles.config\.json=$IORI_API_MATERIAL/config.json" \
  --set-file "api.materialFiles.kaname-api\.pb=$IORI_API_MATERIAL/kaname-api.pb"
```

Передайте таким же способом остальные файлы, указанные в конфигурации API. Для TLS PostgreSQL CNPG отдельно проецирует `pg-ca.crt` и `runtime.dsn`; их имена зарезервированы при включении `api.database`. Держите приватные values и файлы с ключами в закрытом каталоге и ограничьте доступ к Secret релиза Helm.

## Один релиз для компонентов Iori

Опишите выбранные роли в JSON в виде объекта «роль рендерера → список аргументов». Образы берутся из проверенного паспорта выпуска, параметры площадки задаются отдельно. Ниже пример для API и портала в Kind. Добавьте `controller` и адаптеры с конфигурациями вашей установки по [порядку установки платформы](../../docs/deployment/platform.md). Имя и namespace используемых Secret, PVC, RBAC и сетевых пиров должны совпадать с подготовленными ресурсами.

```json
{
  "api": ["--image-repository", "localhost/iori/iori-api", "--secret", "iori-api-material", "--replicas", "1"],
  "portal": ["--image-repository", "localhost/iori/iori-portal", "--secret", "iori-portal-material"]
}
```

```bash
python3 deploy/iori/render-values.py --release "$IORI_BUNDLE/release.json" \
  --namespace iory-system profiles.json > iori-components.json
helm upgrade --install iori deploy/iori --namespace iory-system --create-namespace \
  -f iori-components.json --wait --timeout 5m
kubectl -n iory-system logs deployment/iori-api -c iori-migrate
kubectl -n iory-system rollout status deployment/iori-api
```

`iori-migrate` запускается первым в Pod API с тем же образом по digest. Он монтирует отдельный Secret, применяет миграции и завершается. При ошибке миграции Kubernetes повторяет запуск init-контейнера. Основной контейнер подключается к базе только после его успешного завершения.
