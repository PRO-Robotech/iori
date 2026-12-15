# Kaname в `prt-kaname`

Установка использует standalone-чарт Kaname из `30c03a2dbbf7a20f4aaa56f4d0b0b974c726b439` и официальный оператор CloudNativePG 1.31. Оператор должен наблюдать `prt-kaname`. Helm-релиз `kaname` создаёт PostgreSQL `kaname-postgres`, отдельные логины, TLS и IAM Secrets, стандартные Deployment и Services Kaname, а также одноразовый Job публикации. PostgreSQL работает на закреплённом образе 16.16 с хранилищем 2 GiB. [Управление ролями CloudNativePG](https://cloudnative-pg.io/docs/1.31/declarative_role_management/) · [Сертификаты CloudNativePG](https://cloudnative-pg.io/docs/1.31/certificates/)

## Артефакт чарта

Сборка пакета читает точный Git-объект из локального репозитория Kaname. В `PROVENANCE` сохраняются ревизия, дерево `deploy` и SHA-256 каждого патча. Пакет использует фиксированное время в `Chart.lock`, упорядоченные записи tar и фиксированное время gzip. Патч PostgreSQL CA добавляет поля `db.caSecretName`, `db.caSecretKey` и монтирует выбранный публичный CA в штатные клиенты PostgreSQL. Профиль использует `verify-full` с `kaname-postgres-rw.prt-kaname.svc`. Второй патч переносит `migrate` на нативный sidecar Kubernetes. [Патч PostgreSQL CA](patches/postgres-ca.patch) · [Патч sidecar](patches/migration-sidecar.patch)

```bash
python3 deploy/kind-mvp/prerequisites/kaname/assemble-chart.py \
  "$kaname_repository" "$artifact_directory"
```

## Входы установки

Передайте приватный файл значений с проверенным `kaname.image` по digest, тремя разными паролями `database.passwords.{owner,runtime,roleWriter}`, `tls.server` и `tls.client`, а также `authnMaterial`. В каждом TLS-профиле передайте `certificate`, `privateKey`, `caCertificate` в PEM. Серверный лист включает `kaname.prt-kaname.svc.cluster.local`, `kaname-internal.prt-kaname.svc.cluster.local`, их короткие DNS и URI `spiffe://kaname.local/ns/prt-kaname/sa/kaname`. Лист внутреннего REST-клиента имеет отдельный ключ, назначение client authentication и URI `spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname`.

`authnMaterial.bootstrapSigner` принимает приватный ключ ECDSA P‑256 в PEM PKCS#8. Kaname использует его для подписи bootstrap-допуска с алгоритмом ES256. В `bootstrapPublicKeySHA256` укажите SHA-256 точных байтов публичного PEM, например `openssl pkey -in "$signer" -pubout | sha256sum`. Передайте `jwksEncryptionKey` и `secondFactorEncryptionKey` в каноническом hex. Укажите `kaname.inviteMail.relay` и `kaname.inviteMail.from` для TLS-релея регистрации. Объявите адресатов токенов и точные SPIFFE-профили подключаемых служб в их установочных значениях.

Передайте файлы каталога и seed как `publication.manifests` с ключами `.iam.yaml`. Перечислите те же ключи в `kaname.moduleManifests.configMaps` для `kaname-authority-delivery`. Субчарт монтирует их в Kaname, а Job публикации читает те же байты. Для Iori значения можно передать так.

```yaml
kaname:
  moduleManifests:
    configMaps:
      - name: kaname-authority-delivery
        keys: [iori.iam.yaml, iori-installation.iam.yaml]
```

```bash
helm install kaname "$artifact_directory/kaname-installation-0.1.4.tgz" \
  --namespace prt-kaname --create-namespace \
  --wait=watcher --wait-for-jobs --timeout=12m \
  -f "$private_kaname_values" \
  --set-file "publication.manifests.iori\.iam\.yaml=$iori_source/deploy/kaname/iori.iam.yaml" \
  --set-file "publication.manifests.iori-installation\.iam\.yaml=$iori_source/deploy/kaname/iori-installation.iam.yaml"

helm test kaname --namespace prt-kaname
```

Храните приватные значения и полный Helm-рендер в каталоге с ограниченным доступом. Helm передаёт материал приложению через Secrets. Канаме получает пароль `kaname_runtime`, а мигратор принимает `kaname-postgres-migration-dsn:dsn`. Job владельца дополнительно получает `executor`, выделенный DSN логина `kaname_role_writer`.

## Готовность

Sidecar `migrate` запускает `kaname-migrator up` при каждом старте контейнера. После успешной миграции он удаляет переменные подключения из окружения процесса и переводит PID 1 в режим ожидания. `startupProbe` проверяет точный аргумент этого процесса и только после успеха открывает запуск Kaname. При перезапуске sidecar проходит тот же цикл, а `readinessProbe` учитывает его готовность в статусе Pod. Нативные sidecar стабильны с Kubernetes 1.33. [Жизненный цикл sidecar Kubernetes](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/)

`kaname-initial-publication` ждёт закреплённую миграцию и оба логина, подготавливает и активирует исходный каталог штатными командами `authority-bundle bootstrap` и `activate`, публикует первую редакцию и оформляет writer seats и module seed. Последний init-контейнер проверяет активную публикацию через `verify-full --publication`. Затем контейнер `publish-receipt` сравнивает `revision`, `digest` и `CatalogID` с результатом `bootstrap-publication` и записывает в созданный Helm ConfigMap `kaname-publication-receipt` поля `revision`, `digest`, `catalogId` и `deliveryFingerprint`.

Job и квитанция несут аннотации `kaname.cloud/publication-profile: initial-full-v1` и `kaname.cloud/publication-delivery-fingerprint`. Отпечаток связывает выпуск с точными образами, байтами манифестов, скриптами публикации и отпечатком публичного ключа bootstrap. Издатель проверяет принадлежность ConfigMap релизу, фиксирует `immutable: true` в обновлении с прочитанными Kubernetes `resourceVersion` и `uid` и подтверждает содержимое повторным чтением. Квитанция с тем же UID и теми же данными подтверждает потерянный ответ. Заново созданный Job повторяет верификацию и принимает существующую запечатанную квитанцию при полном совпадении. Kubernetes-токен доступен только `publish-receipt`, с правами `get` и `update` на одну квитанцию. Доступ к PostgreSQL остаётся у init-контейнеров.

`helm install --wait=watcher --wait-for-jobs` ждёт Deployment и этот Job. `helm test` повторно читает активную публикацию. Iori использует проверенную квитанцию для привязки к публикации Kaname перед включением admission.

Публичный Service называется `kaname` и обслуживает native issuer `https://kaname.prt-kaname.svc.cluster.local:9096`. Служебный Service называется `kaname-internal`. gRPC авторитета слушает 9091, HTTPS JWKS и интроспекции 9097. Страница `/login` обслуживается штатным фронтом входа. Подключайте его тем же HTTPS origin через профиль маршрутизации установки.
