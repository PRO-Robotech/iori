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

### Начальный допуск WAL

Установите CRD, начальную запись и проверку закрытого допуска отдельным релизом `iori-wal-record`. PostgreSQL устанавливается релизом `iori-postgres` по инструкции выше. Укажите образ `iori-wal-owner` по digest из проверенной поставки и IP Kubernetes API, включённый в сертификат сервера.

```bash
helm install iori-wal-record deploy/iori -n prt-iori --create-namespace \
  --wait --wait-for-jobs \
  --set postgresql.enabled=false,api.enabled=false,walAdmission.enabled=true,walAdmission.bootstrap.enabled=true \
  --set-string "walAdmission.bootstrap.image=$IORI_WAL_OWNER_IMAGE" \
  --set-string "walAdmission.bootstrap.apiServerIP=$IORI_KUBE_API_IP"
kubectl logs -n prt-iori -l app.kubernetes.io/name=iori-wal-bootstrap,app.kubernetes.io/instance=iori-wal-record
```

Helm создаёт `WALAdmission`. Job проверяет одним именованным `GET`, что запись относится к этой установке, имеет `active: false`, `spec.generation: "0"` и `metadata.generation: 1`. Квитанция содержит UID и `resourceVersion`. Если CNI применяет политику после трансляции адреса Service, задайте точные дополнительные пары IP и порта API через `walAdmission.bootstrap.apiServerEndpoints`. [NetworkPolicy и трансляция адресов](https://kubernetes.io/docs/concepts/services-networking/network-policies/#behavior-of-to-and-from-selectors)

Открытие первого поколения остаётся отдельным этапом для доверенного издателя. Ему нужны подтверждённая история инициализации базы и отсутствие прежнего писателя. Для восстановленной базы требуются ограждение прежнего primary и подтверждение сохранённого префикса WAL. Издатель связывает решение с UID записи и CNPG Cluster, удостоверениями и адресами двух Ready Pod, идентификатором системы PostgreSQL и timeline. Он проверяет TLS-удостоверение WAL-клиента, живой sender и receiver на одном физическом слоте, а также достижение требуемой границы flush на standby. Для эксплуатационного допуска размещение копии должно обеспечивать независимость отказов. [Проверка линии WAL](../../docs/product/production/postgresql-authority.md#сверка-новой-линии-wal-перед-открытием) · [Привязка CNPG](../postgresql/wal-admission-mvp.md#физическая-реплика-внутри-cloudnativepg)

Публикация поколения `"1"` требует отдельного удостоверения с правом `update` на эту запись и CAS по `metadata.resourceVersion` свежего чтения закрытого поколения `"0"`. Конфликт требует нового чтения и повторной сверки доказательств. Владелец WAL закрепляет UID записи из квитанции в `kubernetes.uid` и выдаёт подтверждения по mTLS после проверки действующего допуска и живого потока. До завершения этого этапа API остаётся закрыт по WAL. [Схема WALAdmission](crds/wal-admission.yaml) · [Владелец WAL](../../internal/walauthority/owner.go) · [Наблюдение PostgreSQL](../../internal/walauthority/postgres_observer.go)

## API через values

Для профиля Kind установите основной релиз `iori` с готовыми values поставки. Укажите `api.enabled: true`, полный OCI reference по digest в `api.image`, исходный Git SHA в `api.sourceRevision` и имена двух Secrets из материалов установки. `api.materialSecret` содержит runtime-конфигурацию. `api.migrationSecret` содержит `dsn` и `ca.crt` для мигратора и монтируется только в init-контейнер. В `api.peers.public`, `api.peers.private` и `api.peers.projection` укажите нужные пары `namespace` и `podLabels`. Пустой список закрывает доступ к этому порту. При заданных peers проекции чарт открывает отдельный Service на 11443.

На чистом Kind передайте `config.json` и текстовые файлы удостоверений через `api.materialFiles`. Бинарный дескриптор передайте в base64 через `api.materialBinaryFiles`, чтобы его байты сохранялись при сериализации настроек релиза Helm. Чарт монтирует неизменяемый `Secret` с именем `api.materialSecret` в `/var/run/iori/api`. Точки в именах экранируются при передаче через `--set-file`.

```bash
base64 -w0 "$IORI_API_MATERIAL/kaname-api.pb" > "$IORI_API_MATERIAL/kaname-api.pb.b64"
helm install iori deploy/iori -n prt-iori --create-namespace --wait --skip-crds \
  -f "$IORI_VALUES" \
  --set postgresql.enabled=false,walAdmission.enabled=false,walAdmission.bootstrap.enabled=false \
  --set-file "api.materialFiles.config\.json=$IORI_API_MATERIAL/config.json" \
  --set-file "api.materialBinaryFiles.kaname-api\.pb=$IORI_API_MATERIAL/kaname-api.pb.b64"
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
