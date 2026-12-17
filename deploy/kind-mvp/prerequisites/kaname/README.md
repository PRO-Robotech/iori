# Kaname в `prt-kaname`

Профиль предназначен для новой установки Kaname в `prt-kaname`. Установка использует standalone-чарт Kaname из `f564026b1a9776b19a08a781a6ddbbd8fe239764` и официальный оператор CloudNativePG. Оператор наблюдает `prt-kaname`. Helm-релиз `kaname` создаёт PostgreSQL `kaname-postgres`, отдельные логины, Deployment и Services Kaname. Начальная публикация завершается в Pod Deployment до запуска API. PostgreSQL работает на закреплённом образе 16.16 с хранилищем 2 GiB. [Управление ролями CloudNativePG](https://cloudnative-pg.io/docs/1.31/declarative_role_management/) · [Сертификаты CloudNativePG](https://cloudnative-pg.io/docs/1.31/certificates/)

## Артефакт чарта

Сборка пакета читает точный Git-объект из локального репозитория Kaname. В `PROVENANCE` сохраняются ревизия, дерево `deploy` и SHA-256 каждого патча. Пакет использует фиксированное время в `Chart.lock`, упорядоченные записи tar и фиксированное время gzip. Патч PostgreSQL CA добавляет поля `db.caSecretName`, `db.caSecretKey` и монтирует выбранный публичный CA в штатные клиенты PostgreSQL. Профиль использует `verify-full` с `kaname-postgres-rw.prt-kaname.svc`. [Патч PostgreSQL mTLS](patches/postgres-mtls.patch) подключает клиентские сертификаты к конфигурации API, миграциям и фоновому обработчику публикаций в Kind. Патчи Deployment запускают `migrate` как нативный sidecar Kubernetes и добавляют стадии публикации. [Патч PostgreSQL CA](patches/postgres-ca.patch) · [Патч sidecar](patches/migration-sidecar.patch) · [Стадии публикации](patches/publication-lifecycle.patch)

```bash
python3 deploy/kind-mvp/prerequisites/kaname/assemble-chart.py \
  "$kaname_repository" "$artifact_directory"
```

## Входы установки

### Поставка в Kind

К моменту установки должны быть готовы CNPG, OpenBao, cert-manager, почтовый ретранслятор и релизы `bao-certificates`, `bao-cnpg-profile`, `iori-kind-identity` и `bao-agent-keys` в `prt-kaname`. Последний ждёт создания Deployment перед первой записью ключей. Выполните команду из каталога `deploy/kind-mvp/prerequisites` проверенного пакета. Оба образа передаются по digest.

```bash
helm install --create-namespace --wait --timeout 12m kaname helm/kaname-installation-0.1.20.tgz -n prt-kaname \
  -f kind-kaname.yaml -f helm/kind-identity/kaname-publication.yaml \
  --set-string "kaname.image=$KANAME_IMAGE" \
  --set-string "publication.adapterImage=$IORI_ADAPTER_IMAGE" \
  --set-file "publication.manifests.iori\.iam\.yaml=../../../contracts/kaname-catalog.iam.yaml" \
  --set-file "publication.manifests.iori-installation\.iam\.yaml=../../../contracts/kaname-installation.iam.yaml"
```

Helm принимает публичные параметры и ссылки на сертификаты. Материал ключей отсутствует в values. Образ обоих OpenBao Agent закреплён по digest в сборочном реестре `172.18.0.1:30555`.

Kaname монтирует листы `tls-kaname-server` и `tls-kaname-client` из cert-manager. Файлы `server/ca.crt`, `client/ca.crt` и `login-edge/ca.crt` поступают из неизменяемого `bao-certificates-trust`. Они закрепляют соответствующие промежуточные CA `kaname-server`, `kaname-internal` и `kaname-login-edge`. Серверный CA проверяет собственный REST-вызов Kaname и SMTP-релей. Слушатель регистрации и входа на `kaname-internal.prt-kaname.svc.cluster.local:9100` доверяет `kaname-login-edge`.

Bootstrap signer поступает в контейнер Kaname из `tls-kaname-bootstrap-signer/tls.key`. Начальная публикация получает открытый SHA-256 точных байтов bootstrap public PEM из неизменяемого ConfigMap `bao-certificates-public`.

Init-контейнер OpenBao Agent использует публичный `prt-openbao/openbao-ca` и токен ServiceAccount `kaname` с аудиторией `iori://kind/kaname-reader`. После аутентификации Agent записывает ключи обёртки JWKS и второго фактора в tmpfs и завершает работу. Основной контейнер читает их из `/var/run/kaname/bao-keys` через бинарную обёртку из закреплённого образа `publication.adapterImage`.

Нативный sidecar `openbao-private-agent` обслуживает закрытые части ключей подписи JWT и секреты TOTP через `/var/run/kaname/bao-private/agent.sock`. Сокет с правами `0600` лежит в отдельном tmpfs и доступен Agent и основному контейнеру Kaname с UID/GID `65532`. Kaname монтирует том только для чтения. Agent проверяет TLS OpenBao тем же публичным CA и обновляет токен роли `kaname-signing`, используя отдельную проекцию токена с аудиторией `iori://kind/kaname-signing`. Токен OpenBao хранится в памяти Agent. Роль разрешает создание и чтение одной записи в `platform-secrets/data/prt-kaname/signing/+` или `platform-secrets/data/prt-kaname/totp/+`. Для TOTP разрешены также чтение метаданных и уничтожение версии после отзыва. Перезапись, перечисление ключей и удаление метаданных запрещены. [OpenBao Agent API Proxy](https://openbao.org/docs/agent-and-proxy/agent/apiproxy/)

Kaname отправляет `X-Vault-Request: true` и проверяет доступ к подписному материалу через сокет при старте. Agent принимает соединения ещё до завершения аутентификации, поэтому открытый сокет сам по себе не служит проверкой готовности. Установка использует штатную HTTP-проверку `/readyz` основного процесса Kaname. После перезапуска Agent очищает прежний путь сокета и аутентифицируется заново. [Нативные sidecar-контейнеры Kubernetes](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/)

#### PostgreSQL в Kind

До установки Kaname в `prt-kaname` cert-manager через OpenBao выпускает серверный сертификат `tls-kaname-postgres-server` и четыре клиентских сертификата `tls-kaname-to-postgres-{replication,migrator,runtime,role-writer}-client`. Серверный Secret носит имя Certificate. Имена клиентских Secret заданы в `spec.secretName` и имеют вид `tls-kaname-postgres-{replication,migrator,runtime,role-writer}`. CNPG читает открытый `ca.crt` из `kaname-postgres-ca`. Клиенты на pgx используют соответствующий открытый CA из ConfigMap `bao-certificates-trust`. Платформа также предоставляет CNPG объект `kaname-cnpg-owner` с именем `kaname_migrator`, пустым полем `password` и аннотацией `cnpg.io/passwordPassthrough: "enabled"`. Эта совместимая с CNPG запись содержит ноль байтов пароля.

В `Database/kaname-postgres-database` CNPG отзывает `CONNECT` и `TEMPORARY` у `PUBLIC` и выдаёт их только прикладным ролям `kaname_runtime` и `kaname_role_writer`. Первая готовит изменения для применения привязок доступа, вторая готовит изменения ролей. Обе операции используют временные таблицы в своей транзакции. Право `CREATE` на базу им не выдаётся. При приёмке дождитесь у новой привязки состояния `ACTIVE` и заполненного `materializedAt`.

На сетевых подключениях PostgreSQL проверяет клиентский сертификат, а каждый клиент проверяет имя сервера в режиме `verify-full`. Миграции и запросы владельца используют сертификат `kaname_migrator`. Стадии публикации также получают отдельный сертификат для роли `kaname_role_writer`. API использует только сертификат `kaname_runtime`. Закреплённая версия Kaname наследует TLS основного пула при создании пула роли записи. Правило `pg_ident` разрешает сертификату API входить под этой ролью и сохраняет отдельные полномочия каждого логина.

Kaname читает сертификат PostgreSQL и ключ при создании пула. После обновления клиентского сертификата требуется пересоздание Pod, чтобы процесс начал использовать обновлённые файлы.

## Готовность и повторный запуск

В Pod выполняются типизированные команды закреплённого `iori-adapter`. Для вызова штатного `kaname-migrator` адаптер монтируется только для чтения в образ Kaname. Нативный sidecar `migrate` проводит миграцию при каждом запуске. До её завершения `/readyz` на порту 18081 недоступен. [Патч условий готовности](patches/native-migration.patch)

Версия `20261216120000` поставляется с закреплённым патчем Kaname. При подключении TOTP Kaname резервирует поколение, записывает секрет под обёрткой через Agent с CAS 0 и подтверждает чтением. В базе остаются ссылка и состояние фактора. Новая схема рассчитана на чистую установку и отказывает при наличии старых данных TOTP.

После миграции конечные init-контейнеры проверяют логины и миграцию, закрепляют в ConfigMap `kaname-publication-receipt` идентичность PostgreSQL и отпечаток поставки, подготавливают исходный каталог и применяют объявленные системные роли командой `apply-module-roles --gen1` владельца миграций. Транзакция Gen1 выбирает схему `kaname` локально, поэтому DSN владельца миграций подходит для этого шага. Затем штатная команда `kaname-migrator authority-bundle bootstrap-publication` публикует первую редакцию. Следующие стадии устанавливают writer seats и подготавливают module seed. Контейнер `publish-receipt` сверяет `revision`, `digest` и `CatalogID` из `bootstrap-publication` и `verify-full --publication` с первой строкой журнала PostgreSQL. В запечатанной квитанции сохраняются эти три поля, `deliveryFingerprint`, `systemIdentifier` и `databaseOID`.

Deployment, шаблон Pod и квитанция несут профиль `initial-full-pod-v1` и отпечаток `kaname.cloud/publication-delivery-fingerprint`. Запись привязки и запечатывание используют прочитанные `resourceVersion` и UID. После потери ответа повторное чтение подтверждает только тот же объект с ожидаемыми данными. При перезапуске незавершённая установка продолжает работу с той же базой и тем же отпечатком. Уже запечатанная квитанция переводит init-контейнеры в режим чтения. Они проверяют первую строку журнала и текущую активную редакцию. Токен Kubernetes API смонтирован в `claim-receipt` и `publish-receipt`. Его роль даёт `get` и `update` только для этой квитанции.

До готовности Deployment Iori проверяет публикацию, рабочую ревизию образов и фактические стадии инициализации. Во время приёмки сопоставьте UID и версию квитанции до и после перезапуска, готовность Deployment и публичный набор ключей.

Публичный Service называется `kaname` и обслуживает native issuer `https://kaname.prt-kaname.svc.cluster.local:9096`. Служебный Service называется `kaname-internal`. gRPC авторитета слушает 9091, HTTPS JWKS и интроспекции 9097. Страница `/login` обслуживается штатным фронтом входа. Подключайте его тем же HTTPS origin через профиль маршрутизации установки.

При первом запуске Kaname инициализатор создаёт в OpenBao один 256-битный ключ HMAC для почтовых кодов с условием CAS 0. При повторном запуске он проверяет существующую версию. Закрытый Agent Kaname читает эту версию через локальный сокет. При регистрации, смене адреса и восстановлении доступа в очереди PostgreSQL остаются ссылка на событие, версия ключа, срок и данные получателя. Отправитель вычисляет тот же код по ссылке. База тестового почтового ящика и временные файлы размещены в памяти Pod. Миграция `20261217120000` удаляет старые события с кодами и очищает историю ошибок отправки. Этот профиль предназначен для чистой базы Kind.

## Первичная выдача и повторное получение

Чарт `0.1.20` закрепляет схему `20261217140000`. Включённое исправление Kaname при регистрации дочернего ресурса сверяет также соседние привязки, попавшие в полный список участников родительского объекта. Они входят в проверяемый снимок базы. Само присутствие в этом списке не предоставляет полномочий. Перед запуском API мигратор заменяет хранение закрытых полей операций ссылками и переводит два типа одноразовых билетов на проверку PostgreSQL-сеанса исполнителя. Соединение исполнителя уже входит в лимит подключения реплики.

Ключи для операций выдачи пар хранятся в OpenBao в отдельных версиях по ID операции. Kaname получает их через закрытый Unix-сокет Agent. В пределах срока выдачи повторный запрос по прежнему ID заново проверяет владельца и полномочия. Для новой пары требуется отдельная операция. Если квитанция существует, а версия в хранилище потеряна, сервер останавливает выдачу.

Профиль рассчитан на чистую базу. До обновления действующей установки нужно отдельно перенести факторы, обработать ожидающие письма и закрыть временные билеты.
