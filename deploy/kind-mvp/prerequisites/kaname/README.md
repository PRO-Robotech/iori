# Kaname в `prt-kaname`

Профиль предназначен для новой установки Kaname в `prt-kaname`. Установка использует standalone-чарт Kaname из `f564026b1a9776b19a08a781a6ddbbd8fe239764` и официальный оператор CloudNativePG. Оператор наблюдает `prt-kaname`. Helm-релиз `kaname` создаёт PostgreSQL `kaname-postgres`, отдельные логины, Deployment и Services Kaname. Начальная публикация завершается в Pod Deployment до запуска API. PostgreSQL работает на закреплённом образе 16.16 с хранилищем 2 GiB. [Управление ролями CloudNativePG](https://cloudnative-pg.io/docs/1.31/declarative_role_management/) · [Сертификаты CloudNativePG](https://cloudnative-pg.io/docs/1.31/certificates/)

## Артефакт чарта

Сборка пакета читает точный Git-объект из локального репозитория Kaname. В `PROVENANCE` сохраняются ревизия, дерево `deploy` и SHA-256 каждого патча. Пакет использует фиксированное время в `Chart.lock`, упорядоченные записи tar и фиксированное время gzip. Патч PostgreSQL CA добавляет поля `db.caSecretName`, `db.caSecretKey` и монтирует выбранный публичный CA в штатные клиенты PostgreSQL. Профиль использует `verify-full` с `kaname-postgres-rw.prt-kaname.svc`. [Патч PostgreSQL mTLS](patches/postgres-mtls.patch) подключает клиентские сертификаты к конфигурации API, миграциям и фоновому обработчику публикаций в Kind. Патчи Deployment запускают `migrate` как нативный sidecar Kubernetes и добавляют стадии публикации. [Патч PostgreSQL CA](patches/postgres-ca.patch) · [Патч sidecar](patches/migration-sidecar.patch) · [Стадии публикации](patches/publication-lifecycle.patch)

```bash
python3 deploy/kind-mvp/prerequisites/kaname/assemble-chart.py \
  "$kaname_repository" "$artifact_directory"
```

## Входы установки

### Kind

Подготовьте OpenBao, выполните `bao-agent-keys` в `prt-kaname` и дождитесь выпуска сертификатов и публичного отпечатка релизом `bao-certificates` в том же namespace. Установите `iori-kind-identity` и передайте публичный профиль `deploy/kind-mvp/prerequisites/kind-kaname.yaml`, закреплённый образ Kaname и каталоги установки. Профиль включает `publication.kindIdentity`, раздельное доверие TLS, SMTP-релей `kaname-mailbox.prt-kaname.svc.cluster.local:2465` и аудитории приложения.

```bash
helm install kaname "$artifact_directory/kaname-installation-0.1.10.tgz" \
  --namespace prt-kaname --create-namespace --wait --timeout=12m \
  -f "$iori_source/deploy/kind-mvp/prerequisites/kind-kaname.yaml" \
  -f "$kaname_delivery_values" \
  --set-string "publication.adapterImage=$iori_adapter_image"
```

Kaname монтирует листы `tls-kaname-server` и `tls-kaname-client` из cert-manager. Файлы `server/ca.crt`, `client/ca.crt` и `login-edge/ca.crt` поступают из неизменяемого `bao-certificates-trust`. Они закрепляют соответствующие промежуточные CA `kaname-server`, `kaname-internal` и `kaname-login-edge`. Серверный CA проверяет собственный REST-вызов Kaname и SMTP-релей. Слушатель регистрации и входа на `kaname-internal.prt-kaname.svc.cluster.local:9100` доверяет `kaname-login-edge`.

Bootstrap signer поступает в контейнер Kaname из `tls-kaname-bootstrap-signer/tls.key`. Начальная публикация получает открытый SHA-256 точных байтов bootstrap public PEM из неизменяемого ConfigMap `bao-certificates-public`. Оставьте PEM-поля `tls` и `authnMaterial` пустыми.

Init-контейнер OpenBao Agent использует публичный `prt-openbao/openbao-ca` и токен ServiceAccount `kaname` с аудиторией `iori://kind/kaname-reader`. После аутентификации Agent записывает ключи обёртки JWKS и второго фактора в tmpfs и завершает работу. Основной контейнер читает их из `/var/run/kaname/bao-keys` через бинарную обёртку из закреплённого образа `publication.adapterImage`.

#### PostgreSQL в Kind

До установки Kaname платформа выдаёт через OpenBao и cert-manager пять сертификатов `tls-kaname-postgres-{server,replication,migrator,runtime,role-writer}` в `prt-kaname`. CNPG и `psql` читают открытый `ca.crt` из `kaname-postgres-ca`. Клиенты на pgx используют соответствующий открытый CA из ConfigMap `bao-certificates-trust`. Платформа также предоставляет CNPG объект `kaname-cnpg-owner` с именем `kaname_migrator`, пустым полем `password` и аннотацией `cnpg.io/passwordPassthrough: "enabled"`. При инициализации это оставляет пароль роли пустым в PostgreSQL. В параметрах релиза `database.passwords` остаётся пустым.

На сетевых подключениях PostgreSQL проверяет клиентский сертификат, а каждый клиент проверяет имя сервера в режиме `verify-full`. Миграции и запросы владельца используют сертификат `kaname_migrator`. Стадии публикации также получают отдельный сертификат для роли `kaname_role_writer`. API использует только сертификат `kaname_runtime`. Закреплённая версия Kaname наследует TLS основного пула при создании пула роли записи. Правило `pg_ident` разрешает сертификату API входить под этой ролью и сохраняет отдельные полномочия каждого логина.

Kaname читает сертификат PostgreSQL и ключ при создании пула. После обновления клиентского сертификата требуется пересоздание Pod, чтобы процесс начал использовать обновлённые файлы.

### Другие площадки

Передайте приватный файл значений с проверенным `kaname.image` по digest, тремя разными паролями `database.passwords.{owner,runtime,roleWriter}`, `tls.server` и `tls.client`, а также `authnMaterial`. В каждом TLS-профиле передайте `certificate`, `privateKey`, `caCertificate` в PEM. Серверный лист включает `kaname.prt-kaname.svc.cluster.local`, `kaname-internal.prt-kaname.svc.cluster.local`, их короткие DNS и URI `spiffe://kaname.local/ns/prt-kaname/sa/kaname`. Лист внутреннего REST-клиента имеет отдельный ключ, назначение client authentication и URI `spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname`.

`authnMaterial` содержит `bootstrapSigner` в PEM, `jwksEncryptionKey` и `secondFactorEncryptionKey` в каноническом hex, а также `bootstrapPublicKeySHA256`. Последний вычисляется как SHA-256 точных байтов публичного PEM, например `openssl pkey -in "$signer" -pubout | sha256sum`. Укажите `kaname.inviteMail.relay` и `kaname.inviteMail.from` для TLS-релея регистрации. Объявите адресатов токенов и точные SPIFFE-профили подключаемых служб в их установочных значениях.

Для `kaname.authn.moduleIdentities` используйте идентификатор клиента с префиксом `kacho-` в последнем сегменте SPIFFE URI и в имени той же записи. Например, сертификату `spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-api-public-edge` соответствует `prt-iori/kacho-iori-api-public-edge=edge@internal`. Выделенный CA входа используется для issuer `login-edge`, а внутренний CA Kaname закрепляется за issuer `internal`.

Передайте файлы каталога и seed как `publication.manifests` с ключами `.iam.yaml`. Перечислите те же ключи в `kaname.moduleManifests.configMaps` для `kaname-authority-delivery`. Публикация и API читают один и тот же том манифестов. Для Iori значения можно передать так.

```yaml
kaname:
  moduleManifests:
    configMaps:
      - name: kaname-authority-delivery
        keys: [iori.iam.yaml, iori-installation.iam.yaml]
```

```bash
helm install kaname "$artifact_directory/kaname-installation-0.1.10.tgz" \
  --namespace prt-kaname --create-namespace \
  --wait=watcher --timeout=12m \
  -f "$private_kaname_values" \
  --set-file "publication.manifests.iori\.iam\.yaml=$iori_source/deploy/kaname/iori.iam.yaml" \
  --set-file "publication.manifests.iori-installation\.iam\.yaml=$iori_source/deploy/kaname/iori-installation.iam.yaml"

```

Храните приватные значения и полный Helm-рендер в каталоге с ограниченным доступом. Helm передаёт материал приложению через Secrets. Kaname получает пароль `kaname_runtime`. Мигратор и стадии публикации получают DSN владельца схемы. Стадии установки writer seats получают также `executor`, выделенный DSN логина `kaname_role_writer`.

## Первое федеративное удостоверение

При установке на чистый Kind установите релиз `iori-kind-identity`
в `prt-kaname` с закреплённым образом `iori-adapter`. Используйте
`kind-kaname.yaml` при установке Kaname. Чарт прочитает
открытый ключ издателя ServiceAccount и описание клиента из неизменяемого
ConfigMap этого релиза. SHA-256 точных байтов проверяют и чарт, и процесс
первой публикации в Pod Kaname. Установщик сверяет имя контроллера, аккаунт,
субъект, аудиторию и срок. Укажите также манифест контроллера в поставке IAM.
Файловые параметры федерации при таком выборе должны оставаться пустыми.

### Явное описание клиента для другой площадки

Для этого профиля соберите чарт и образ из одной ревизии Kaname с командой
`stage-module-seed --initial-federation-file`. Передайте утверждённый JSON и
согласованный владельцем SHA-256 его точных байтов двумя параметрами Helm.

```bash
--set-file "publication.initialFederation=$federation_intent_file" \
--set-string "publication.initialFederationSHA256=$approved_federation_sha256"
```

Добавьте в
`publication.manifests` и список монтируемых ключей отдельный манифест с одной
новой служебной учётной записью. Значение `module` в JSON связывает решение
владельца с этой доставкой.

```yaml
apiVersion: iam/v1
module: iori-controller-installation
revision: 1
seed:
  serviceAccounts:
    - account: system
      name: kacho-iori-controller
      description: Iori installation controller identity
```

В решении используйте `module: iori-controller-installation`,
`accountId: acc1a18042d81fb438d6` и
`serviceAccountName: kacho-iori-controller`. Канонический ServiceAccount ID
этого манифеста — `svaf64f2e840c05dbaf8`. Значение `clientId` выбирается
при подготовке решения и затем передаётся в оба продукта. Поле `issuer`
содержит точный issuer Kubernetes, `keyAlgorithm` — алгоритм его ключа,
а `publicKeyPem` — соответствующий публичный SPKI PEM.

Для прямого обмена контроллера Iori используйте точный внешний субъект
`system:serviceaccount:prt-iori:iori-controller`, открытый SPKI ключ его issuer
и приватную аудиторию токена Kaname из
`kaname.authn.clientToken.allowedAudiences`. Проверьте срок токена до 15 минут.
Поле `expiresAt` задаёт абсолютное время окончания доверия в секундах Unix
в пределах 48 часов от установки.

Чарт сверяет SHA-256 и помещает исходные байты JSON в неизменяемый ConfigMap
установщика. Байты входят в отпечаток публикации. Init-контейнер
`complete-publication` повторяет проверку файла до обращения к владельцу
миграций. Kaname атомарно создаёт удостоверение при подписанном посеве и выводит
квитанцию перед готовностью Deployment.

## Профиль читателя регистрации

Профиль `registration-reader` включает установщик. Используйте digest образа
Kaname `f564026b1a9776b19a08a781a6ddbbd8fe239764` в `kaname.image` и
`api.kanamePublicationImage`. Тот же SHA и хеш дескриптора
`contracts/kaname-registration.pb` из описи поставки укажите в
`runtime.kanameAuthorities.{sourceRevision,descriptorSha256}`.

В приватных Helm values добавьте в
`kaname.authn.moduleIdentities` эту запись, сохранив остальные записи списка.

```yaml
- "prt-iori/kacho-iori=registration-reader@internal#svadb6b252c4ed0dc58f"
```

Выпустите отдельный клиентский лист с `clientAuth` и URI
`spiffe://kaname.local/ns/prt-iori/sa/kacho-iori` от CA, заданного как
`internal` в `kaname.authn.clientIssuers` и доверенного gRPC-слушателем.
Для внешнего писателя `iori` оставьте отдельный лист и запись
`module-writer` с именем `kacho-iori` в другом namespace.

В `runtime.kanameAuthorities.registration` Iori укажите адрес
`kaname-internal.prt-kaname.svc.cluster.local:9091` и `peerUri`
`spiffe://kaname.local/ns/prt-kaname/sa/kaname`. Передайте через
`api.materialFiles` CA сервера, отдельный лист читателя и его ключ. Укажите их
пути в `registration.tls.{caFile,certificateFile,keyFile}`. После регистрации
владелец аккаунта выдаёт доступ читателю на свой Project через штатный API
Kaname. [Точная выдача на Project](../../../kaname/README.md#точная-выдача-читателю-на-project)

## Готовность

Sidecar `migrate` запускает `kaname-migrator up` при каждом старте контейнера. После успешной миграции он удаляет переменные подключения из окружения процесса и переводит PID 1 в режим ожидания. `startupProbe` проверяет точный аргумент этого процесса и только после успеха открывает запуск Kaname. При перезапуске sidecar проходит тот же цикл, а `readinessProbe` учитывает его готовность в статусе Pod. Нативные sidecar стабильны с Kubernetes 1.33. [Жизненный цикл sidecar Kubernetes](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/)

После миграции конечные init-контейнеры проверяют оба логина, закрепляют в ConfigMap `kaname-publication-receipt` идентичность PostgreSQL и отпечаток поставки, подготавливают исходный каталог и применяют объявленные системные роли командой `apply-module-roles --gen1` владельца миграций. Транзакция Gen1 выбирает схему `kaname` локально, поэтому DSN владельца миграций подходит для этого шага. Затем штатная команда `kaname-migrator authority-bundle bootstrap-publication` публикует первую редакцию. Следующие стадии устанавливают writer seats и подготавливают module seed. Контейнер `publish-receipt` сверяет `revision`, `digest` и `CatalogID` из `bootstrap-publication` и `verify-full --publication` с первой строкой журнала PostgreSQL. В запечатанной квитанции сохраняются эти три поля, `deliveryFingerprint`, `systemIdentifier` и `databaseOID`.

Deployment, шаблон Pod и квитанция несут профиль `initial-full-pod-v1` и отпечаток `kaname.cloud/publication-delivery-fingerprint`. Запись привязки и запечатывание используют прочитанные `resourceVersion` и UID. После потери ответа повторное чтение подтверждает только тот же объект с ожидаемыми данными. При перезапуске незавершённая установка продолжает работу с той же базой и тем же отпечатком. Уже запечатанная квитанция переводит init-контейнеры в режим чтения. Они проверяют первую строку журнала и текущую активную редакцию. Токен Kubernetes API смонтирован в `claim-receipt` и `publish-receipt`. Его роль даёт `get` и `update` только для этой квитанции.

`helm install --wait=watcher` ждёт готовности Deployment с одной репликой. Для внешней проверки сопоставьте запечатанную квитанцию с `kaname-migrator authority-bundle verify-full --publication` из закреплённого образа и проверьте init-статусы готового Pod текущего ReplicaSet. Iori читает квитанцию и готовность Deployment перед включением admission.

Публичный Service называется `kaname` и обслуживает native issuer `https://kaname.prt-kaname.svc.cluster.local:9096`. Служебный Service называется `kaname-internal`. gRPC авторитета слушает 9091, HTTPS JWKS и интроспекции 9097. Страница `/login` обслуживается штатным фронтом входа. Подключайте его тем же HTTPS origin через профиль маршрутизации установки.
