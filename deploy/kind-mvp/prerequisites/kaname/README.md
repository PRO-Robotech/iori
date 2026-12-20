# Kaname в `prt-kaname`

В поставке Iori Kaname устанавливается как релиз `kaname` в `prt-kaname` из родительского чарта `iori-kaname` версии 0.2.0. Он создаёт CNPG Cluster `kaname-postgres`, Deployment и Services Kaname, тестовый почтовый ящик, Auth Edge и ресурсы первичной федерации. Начальная публикация модели проходит в Pod Deployment до запуска API. PostgreSQL работает на закреплённом образе 16.16 с хранилищем 2 GiB. [Управление ролями CloudNativePG](https://cloudnative-pg.io/docs/1.31/declarative_role_management/) · [Сертификаты CloudNativePG](https://cloudnative-pg.io/docs/1.31/certificates/)

## Артефакт чарта

Упаковщик `iori-kaname` извлекает из `kaname-installation-0.1.23.tgz` дочерний чарт `kaname` версии 0.1.0 и `PROVENANCE`. В родительском чарте они находятся в `charts/kaname/` и `files/kaname/PROVENANCE`. Источник дочернего чарта закреплён на `f564026b1a9776b19a08a781a6ddbbd8fe239764`. В `PROVENANCE` записаны ревизия, дерево `deploy` и SHA-256 патчей. [Упаковщик родительских чартов](../../../../scripts/release_namespace_charts.py)

В дочерний чарт входят шесть патчей. Два добавляют [CA PostgreSQL](patches/postgres-ca.patch) и [mTLS PostgreSQL](patches/postgres-mtls.patch). Три задают [sidecar миграций](patches/migration-sidecar.patch), [проверку готовности миграций](patches/native-migration.patch) и [стадии публикации](patches/publication-lifecycle.patch). Шестой подключает закрытый Agent и сертификатный профиль отзыва регистрации окружений. Патч образа Kaname задаёт хранение закрытых материалов через OpenBao и нативную транзакцию отзыва. [Патч дочернего чарта](patches/private-agent-socket.patch) · [Патч образа Kaname](../kaname-runtime/patches/openbao-private-material.patch)

Сборщик включает `README.md.in` в архив `kaname-installation-0.1.23.tgz`. Для подготовки архива из локального Git-репозитория выполните команду ниже. Сборщик фиксирует время в `Chart.lock`, порядок записей tar и время gzip.

```bash
python3 deploy/kind-mvp/prerequisites/kaname/assemble-chart.py \
  "$kaname_repository" "$artifact_directory"
```

## Входы установки

### Поставка в Kind

Выполните [каноническую последовательность установки](../../../../docs/deployment/openbao-kind.md#последовательность-установки). Команда для `prt-kaname` использует архив `iori-kaname-0.2.0.tgz`, закреплённые по digest образы Kaname и адаптера и флаг `--wait-for-jobs`. Чарт включает публичные IAM-манифесты. Сертификаты, Job `bao-certificates-verify`, `bao-agent-keys` и `iori-kind-identity` создаются релизом `kaname`. Job `bao-agent-keys` проверяет появившийся Deployment перед первой записью ключей. [Федерация и входы публикации](../helm/kind-identity/README.md)

Helm принимает публичные параметры и ссылки на сертификаты. Cert-manager выпускает пары `tls-kaname-server` и `tls-kaname-client`. Отдельные Bundle trust-manager доставляют следующие публичные CA в `prt-kaname`.

| ConfigMap | Путь в Pod | Назначение |
| --- | --- | --- |
| `trust-kaname-server` | `/etc/kaname/tls/server/ca.crt` | REST Kaname и SMTP-релей |
| `trust-kaname-internal` | `/etc/kaname/tls/client/ca.crt` | Внутренние клиентские удостоверения Kaname |
| `trust-kaname-login-edge` | `/etc/kaname/tls/login-edge/ca.crt` | Вход и регистрация на `kaname-internal.prt-kaname.svc.cluster.local:9100` |

Все три ConfigMap используют ключ `ca.crt`. Bootstrap signer поступает в контейнер Kaname из `tls-kaname-bootstrap-signer/tls.key`. Начальная публикация получает SHA-256 открытого bootstrap PEM из `ConfigMap/bao-certificates-public` под ключом `bootstrap-public.sha256`.

Init-контейнер OpenBao Agent получает CA рабочего сервера из `prt-kaname/trust-openbao-server` под ключом `ca.crt`. Для аутентификации он использует проецируемый токен ServiceAccount `kaname` с аудиторией `iori://kind/kaname-reader`. После аутентификации Agent записывает ключи обёртки JWKS и второго фактора в tmpfs и завершает работу. Основной контейнер читает их из `/var/run/kaname/bao-keys` через бинарную обёртку из закреплённого образа `adapterImage`.

Нативный sidecar `openbao-private-agent` обслуживает закрытые части ключей подписи JWT и секреты TOTP через `/var/run/kaname/bao-private/agent.sock`. Сокет с правами `0600` лежит в отдельном tmpfs и доступен Agent и основному контейнеру Kaname с UID/GID `65532`. Kaname монтирует том только для чтения. Agent проверяет TLS OpenBao тем же публичным CA и обновляет токен роли `kaname-signing`, используя отдельную проекцию токена с аудиторией `iori://kind/kaname-signing`. Токен OpenBao хранится в памяти Agent. Роль разрешает создание и чтение одной записи в `platform-secrets/data/prt-kaname/signing/+` или `platform-secrets/data/prt-kaname/totp/+`. Для TOTP разрешены также чтение метаданных и уничтожение версии после отзыва. Перезапись, перечисление ключей и удаление метаданных запрещены. [OpenBao Agent API Proxy](https://openbao.org/docs/agent-and-proxy/agent/apiproxy/)

Kaname отправляет `X-Vault-Request: true` и проверяет доступ к подписному материалу через сокет при старте. Agent принимает соединения ещё до завершения аутентификации, поэтому открытый сокет сам по себе не служит проверкой готовности. Установка использует штатную HTTP-проверку `/readyz` основного процесса Kaname. После перезапуска Agent очищает прежний путь сокета и аутентифицируется заново. [Нативные sidecar-контейнеры Kubernetes](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/)

#### PostgreSQL в Kind

В родительском релизе `kaname` cert-manager через OpenBao выпускает серверный сертификат `tls-kaname-postgres-server` и четыре клиентских сертификата `tls-kaname-to-postgres-{replication,migrator,runtime,role-writer}-client`. Серверный Secret носит имя Certificate. Имена клиентских Secret заданы в `spec.secretName` и имеют вид `tls-kaname-postgres-{replication,migrator,runtime,role-writer}`. CNPG читает открытый `ca.crt` из `Secret/kaname-postgres-ca`, который публикует контроллер OpenBao. Клиенты pgx проверяют PostgreSQL по CA из `ConfigMap/bao-certificates-trust`. В профиле v60 этот Bundle доставляет в ConfigMap только ключ `kaname-postgres.ca.crt`. Платформа также предоставляет CNPG объект `kaname-cnpg-owner` с именем `kaname_migrator`, пустым полем `password` и аннотацией `cnpg.io/passwordPassthrough: "enabled"`. Эта совместимая с CNPG запись содержит ноль байтов пароля.

В `Database/kaname-postgres-database` CNPG отзывает `CONNECT` и `TEMPORARY` у `PUBLIC` и выдаёт их только прикладным ролям `kaname_runtime` и `kaname_role_writer`. Первая готовит изменения для применения привязок доступа, вторая готовит изменения ролей. Обе операции используют временные таблицы в своей транзакции. Право `CREATE` на базу им не выдаётся. При приёмке дождитесь у новой привязки состояния `ACTIVE` и заполненного `materializedAt`.

На сетевых подключениях PostgreSQL проверяет клиентский сертификат, а каждый клиент проверяет имя сервера в режиме `verify-full`. Миграции и запросы владельца используют сертификат `kaname_migrator`. Стадии публикации также получают отдельный сертификат для роли `kaname_role_writer`. API использует только сертификат `kaname_runtime`. Закреплённая версия Kaname наследует TLS основного пула при создании пула роли записи. Правило `pg_ident` разрешает сертификату API входить под этой ролью и сохраняет отдельные полномочия каждого логина.

Kaname читает сертификат PostgreSQL и ключ при создании пула. После обновления клиентского сертификата требуется пересоздание Pod, чтобы процесс начал использовать обновлённые файлы.

### Первое федеративное удостоверение

Job `iori-kind-identity` в релизе `kaname` проверяет issuer и JWKS Kubernetes, затем публикует неизменяемую квитанцию федерации. Init-контейнеры Kaname сверяют её отпечаток при начальной публикации модели. [Закреплённые параметры федерации и проверка Job](../helm/kind-identity/README.md)

### Профиль читателя регистрации

Основной чарт Kaname связывает клиентскую идентичность `prt-iori/kacho-iori` с профилем `registration-reader@internal` и ServiceAccount `svadb6b252c4ed0dc58f`. Iori использует отдельную пару из `Certificate/tls-iori-registration-to-kaname-client` и вызывает `CheckRegistration` по mTLS. Право читать регистрацию в каждом Project выдаёт владелец через нативный IAM Kaname. Раздел «Точная выдача читателю на Project» в файле репозитория `deploy/kaname/README.md` · [Настройки читателя Iori](../../../iori/files/kind/api.yaml)

## Готовность и повторный запуск

В Pod выполняются типизированные команды закреплённого `iori-adapter`. Для вызова штатного `kaname-migrator` адаптер монтируется только для чтения в образ Kaname. Нативный sidecar `migrate` проводит миграцию при каждом запуске. До её завершения `/readyz` на порту 18081 недоступен. [Патч условий готовности](patches/native-migration.patch)

Версия `20261216120000` поставляется с закреплённым патчем Kaname. При подключении TOTP Kaname резервирует поколение, записывает секрет под обёрткой через Agent с CAS 0 и подтверждает чтением. В базе остаются ссылка и состояние фактора. Новая схема рассчитана на чистую установку и отказывает при наличии старых данных TOTP.

После миграции конечные init-контейнеры проверяют логины и миграцию, закрепляют в ConfigMap `kaname-publication-receipt` идентичность PostgreSQL и отпечаток поставки, подготавливают исходный каталог и применяют объявленные системные роли командой `apply-module-roles --gen1` владельца миграций. Транзакция Gen1 выбирает схему `kaname` локально, поэтому DSN владельца миграций подходит для этого шага. Затем штатная команда `kaname-migrator authority-bundle bootstrap-publication` публикует первую редакцию. Следующие стадии устанавливают writer seats и подготавливают module seed. Контейнер `publish-receipt` сверяет `revision`, `digest` и `CatalogID` из `bootstrap-publication` и `verify-full --publication` с первой строкой журнала PostgreSQL. В запечатанной квитанции сохраняются эти три поля, `deliveryFingerprint`, `systemIdentifier` и `databaseOID`.

Deployment, шаблон Pod и квитанция несут профиль `initial-full-pod-v1` и отпечаток `kaname.cloud/publication-delivery-fingerprint`. Запись привязки и запечатывание используют прочитанные `resourceVersion` и UID. После потери ответа повторное чтение подтверждает только тот же объект с ожидаемыми данными. При перезапуске незавершённая установка продолжает работу с той же базой и тем же отпечатком. Уже запечатанная квитанция переводит init-контейнеры в режим чтения. Они проверяют первую строку журнала и текущую активную редакцию. Токен Kubernetes API смонтирован в `claim-receipt` и `publish-receipt`. Его роль даёт `get` и `update` только для этой квитанции.

При установке следующего релиза Iori Helm сверяет готовый Deployment Kaname, рабочую ревизию образов, фактические стадии инициализации и квитанцию публикации. Во время приёмки сопоставьте UID и версию квитанции до и после перезапуска, готовность Deployment и публичный набор ключей.

Публичный Service называется `kaname` и обслуживает native issuer `https://kaname.prt-kaname.svc.cluster.local:9096`. Служебный Service называется `kaname-internal`. gRPC авторитета слушает 9091, HTTPS JWKS и интроспекции 9097. Публичный HTTPS для браузера завершается на секции `kaname-auth` шлюза `prt-envoy/public-gw`. Маршрут обслуживает формы и передаёт запросы к Kaname через `prt-iori/iori-gateway`. Один и тот же HTTPS origin используется для входа и OAuth. [Схема Auth Edge](../helm/kaname-auth-edge/README.md)

При первом запуске Kaname инициализатор создаёт в OpenBao один 256-битный ключ HMAC для почтовых кодов с условием CAS 0. При повторном запуске он проверяет существующую версию. Закрытый Agent Kaname читает эту версию через локальный сокет. При регистрации, смене адреса и восстановлении доступа в очереди PostgreSQL остаются ссылка на событие, версия ключа, срок и данные получателя. Отправитель вычисляет тот же код по ссылке. База тестового почтового ящика и временные файлы размещены в памяти Pod. Миграция `20261217120000` удаляет старые события с кодами и очищает историю ошибок отправки. Этот профиль предназначен для чистой базы Kind.

## Первичная выдача и повторное получение

Миграции закреплённой версии Kaname с патчем Iori доводят схему до `20261220050000`. Последняя миграция добавляет отзыв регистрации остановленного окружения с проверкой выданного Iori допуска и сохранением квитанции в той же транзакции. Чтение исходной версии регистрации PostgreSQL остаётся доступно выдавшему доступ пользователю, пока действуют его права. При регистрации дочернего ресурса Kaname сверяет соседние привязки в полном списке участников родительского объекта. Перед запуском API мигратор заменяет хранение закрытых полей операций ссылками и переводит два типа одноразовых билетов на проверку PostgreSQL-сеанса исполнителя. Соединение исполнителя входит в лимит подключения реплики. [Контракт отзыва окружения](../../../../docs/product/production/integration-contracts.md)

Ключи для операций выдачи пар хранятся в OpenBao в отдельных версиях по ID операции. Kaname получает их через закрытый Unix-сокет Agent. В пределах срока выдачи повторный запрос по прежнему ID заново проверяет владельца и полномочия. Для новой пары требуется отдельная операция. Если квитанция существует, а версия в хранилище потеряна, сервер останавливает выдачу.

Профиль рассчитан на чистую базу. До обновления действующей установки нужно отдельно перенести факторы, обработать ожидающие письма и закрыть временные билеты.

## Нативная публикация в iori-kaname

Для нового родительского чарта собирайте дочерний архив с флагом
`--native-publication`. Он даёт `kaname-installation-0.1.24.tgz`. Родитель
берёт из него чарт `kaname` и `PROVENANCE`. Образ собирается тем же флагом
в `scripts/build-kind-kaname-oci.py`. [Пины исходных патчей](../kaname-runtime/native-runtime.json) · [Digest образа](../kaname-runtime/native-oci.digest)

Pod запускает один OpenBao Agent, конечный `kaname-migrator up`,
`kaname-migrator model startup` и `kaname serve`. Контроллер подтверждает
идентичность CNPG до запуска миграций. Init публикации ждёт запечатанную
квитанцию и сверяет начальную и действующую редакции в PostgreSQL до старта
сервиса. Канаме читает манифесты, идентичность БД и квитанцию из томов
только для чтения.
