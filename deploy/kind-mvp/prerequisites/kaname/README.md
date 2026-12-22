# Kaname в `prt-kaname`

В поставке Iori Kaname устанавливается как релиз `kaname` в `prt-kaname` из родительского чарта `iori-kaname` версии 0.2.0. Он создаёт CNPG Cluster `kaname-postgres`, Deployment и Services Kaname, тестовый почтовый ящик, Auth Edge и ресурсы первичной федерации. Начальная публикация модели проходит в Pod Deployment до запуска API. PostgreSQL работает на закреплённом образе 16.16 с хранилищем 2 GiB. [Управление ролями CloudNativePG](https://cloudnative-pg.io/docs/1.31/declarative_role_management/) · [Сертификаты CloudNativePG](https://cloudnative-pg.io/docs/1.31/certificates/)

## Артефакт чарта

Упаковщик `iori-kaname` извлекает из `kaname-installation-0.1.29.tgz` дочерний чарт `kaname` версии 0.1.0 и `PROVENANCE`. В родительском чарте они находятся в `charts/kaname/` и `files/kaname/PROVENANCE`. Источник дочернего чарта закреплён на `f564026b1a9776b19a08a781a6ddbbd8fe239764`. В `PROVENANCE` записаны ревизия, дерево `deploy` и SHA-256 патчей. [Упаковщик родительских чартов](../../../../scripts/release_namespace_charts.py)

Сборщик применяет шесть патчей подключения и заключительный [патч нативной публикации](patches/native-publication.patch). Он заменяет временные стадии подготовки модели на конечные команды Kaname. [Список и порядок патчей](assemble-chart.py) закреплены вместе с [профилем сборки](../kaname-runtime/native-runtime.json).

Для подготовки архива из локального Git-репозитория Kaname используйте тот же профиль, что и в CI.

```bash
python3 deploy/kind-mvp/prerequisites/kaname/assemble-chart.py \
  --native-publication "$kaname_repository" "$artifact_directory"
```

## Входы установки

### Поставка в Kind

Выполните [последовательность установки Kind](../../../../docs/deployment/openbao-kind.md#последовательность-установки). Родительский чарт `iori-kaname-0.2.0.tgz` включает закреплённую версию Kaname, публичные IAM-манифесты и ресурсы cert-manager. В `prt-openbao` работающий `openbao-platform-controller` сверяет [ключи приложения](../helm/bao-agent-keys/README.md), открытые данные выпущенных сертификатов и параметры федерации. Отдельные установочные Job для этого не нужны.

Helm принимает публичные параметры и ссылки на сертификаты. Cert-manager выпускает пары `tls-kaname-server` и `tls-kaname-client`. Отдельные Bundle trust-manager доставляют следующие публичные CA в `prt-kaname`.

| ConfigMap | Путь в Pod | Назначение |
| --- | --- | --- |
| `trust-kaname-server` | `/etc/kaname/tls/server/ca.crt` | REST Kaname и SMTP-релей |
| `trust-kaname-internal` | `/etc/kaname/tls/client/ca.crt` | Внутренние клиентские удостоверения Kaname |
| `trust-kaname-login-edge` | `/etc/kaname/tls/login-edge/ca.crt` | Вход и регистрация на `kaname-internal.prt-kaname.svc.cluster.local:9100` |

Все три ConfigMap используют ключ `ca.crt`. Bootstrap signer поступает в контейнер Kaname из `tls-kaname-bootstrap-signer/tls.key`. Начальная публикация получает SHA-256 открытого bootstrap PEM из `ConfigMap/bao-certificates-public` под ключом `bootstrap-public.sha256`.

В Pod Kaname работает один OpenBao Agent. Kubernetes запускает его как init-контейнер `openbao-private-agent` с `restartPolicy: Always`. Он читает публичный CA из `prt-kaname/trust-openbao-server`, входит через `auth/k8s-kind` под ролью `kaname-signing` и получает ключи обёртки JWKS и второго фактора в tmpfs `/var/run/kaname/bao-keys`. Токен ServiceAccount `kaname` с аудиторией `iori://kind/kaname-signing` действует 600 секунд. Стартовая проба Agent ждёт оба файла и локальный сокет. Kaname читает подготовленные ключи из своего тома.

Тот же Agent обслуживает закрытые части ключей подписи JWT и секреты TOTP через `/var/run/kaname/bao-private/agent.sock`. Сокет с правами `0600` лежит в отдельном tmpfs и доступен Agent и основному контейнеру Kaname с UID/GID `65532`. Kaname монтирует том только для чтения. Agent проверяет TLS OpenBao тем же публичным CA и обновляет токен роли `kaname-signing`, используя отдельную проекцию токена с аудиторией `iori://kind/kaname-signing`. Токен OpenBao хранится в памяти Agent. Роль разрешает создание и чтение одной записи в `platform-secrets/data/prt-kaname/signing/+` или `platform-secrets/data/prt-kaname/totp/+`. Для TOTP разрешены также чтение метаданных и уничтожение версии после отзыва. Перезапись, перечисление ключей и удаление метаданных запрещены. [OpenBao Agent API Proxy](https://openbao.org/docs/agent-and-proxy/agent/apiproxy/)

При работе с ключами Kaname передаёт Agent заголовок `X-Vault-Request: true`. Запуск подписывающего компонента требует доступного ключа подписи. Kaname не опрашивает готовность Agent. Установка использует штатную HTTP-проверку `/readyz` основного процесса Kaname. После перезапуска Agent очищает прежний путь сокета и аутентифицируется заново. [Нативные sidecar-контейнеры Kubernetes](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/)

#### PostgreSQL в Kind

В родительском релизе `kaname` cert-manager через OpenBao выпускает серверный сертификат `tls-kaname-postgres-server` и четыре клиентских сертификата `tls-kaname-to-postgres-{replication,migrator,runtime,role-writer}-client`. Серверный Secret носит имя Certificate. Имена клиентских Secret заданы в `spec.secretName` и имеют вид `tls-kaname-postgres-{replication,migrator,runtime,role-writer}`. CNPG читает открытый `ca.crt` из `Secret/kaname-postgres-ca`, который публикует контроллер OpenBao. Клиенты pgx проверяют PostgreSQL по CA из `ConfigMap/bao-certificates-trust`. В профиле v60 этот Bundle доставляет в ConfigMap только ключ `kaname-postgres.ca.crt`. Платформа также предоставляет CNPG объект `kaname-cnpg-owner` с именем `kaname_migrator`, пустым полем `password` и аннотацией `cnpg.io/passwordPassthrough: "enabled"`. Эта совместимая с CNPG запись содержит ноль байтов пароля.

При создании базы CNPG сразу отзывает у `PUBLIC` права `CONNECT` и `TEMPORARY`. Затем через `Database/kaname-postgres-database` он поддерживает этот запрет и выдаёт `CONNECT` трём прикладным ролям. Роль `kaname_publication_reader` может подключаться для чтения опубликованной модели без прав `TEMPORARY` и `CREATE`. Право `TEMPORARY` получают только `kaname_runtime` для применения привязок доступа и `kaname_role_writer` для изменения ролей. Обе операции используют временные таблицы в своей транзакции. Право `CREATE` на базу им не выдаётся. При приёмке дождитесь у новой привязки состояния `ACTIVE` и заполненного `materializedAt`.

На сетевых подключениях PostgreSQL проверяет клиентский сертификат, а каждый клиент проверяет имя сервера в режиме `verify-full`. Миграции и запросы владельца используют сертификат `kaname_migrator`. Стадии публикации также получают отдельный сертификат для роли `kaname_role_writer`. API использует только сертификат `kaname_runtime`. Закреплённая версия Kaname наследует TLS основного пула при создании пула роли записи. Правило `pg_ident` разрешает сертификату API входить под этой ролью и сохраняет отдельные полномочия каждого логина.

Kaname читает сертификат PostgreSQL и ключ при создании пула. После обновления клиентского сертификата требуется пересоздание Pod, чтобы процесс начал использовать обновлённые файлы.

### Первое федеративное удостоверение

[Контроллер OpenBao](../../../../internal/kindidentity/publish.go) проверяет issuer и JWKS Kubernetes через закреплённый адрес API-сервера и публикует неизменяемый открытый профиль `iori-kind-identity`. Kaname читает его из тома при начальной публикации модели.

### Профиль читателя регистрации

Основной чарт Kaname связывает клиентскую идентичность `prt-iori/kacho-iori` с профилем `registration-reader@internal` и ServiceAccount `svadb6b252c4ed0dc58f`. Iori использует отдельную пару из `Certificate/tls-iori-registration-to-kaname-client` и вызывает `CheckRegistration` по mTLS. Право читать регистрацию в каждом Project выдаёт владелец через нативный IAM Kaname. Раздел «Точная выдача читателю на Project» в файле репозитория `deploy/kaname/README.md` · [Настройки читателя Iori](../../../iori/files/kind/api.yaml)

## Готовность и повторный запуск

Один OpenBao Agent доставляет разрешённые секреты Kaname. Команда `kaname-migrator up` применяет SQL-миграции и завершается. Команда `kaname-migrator model startup` получает ролевые модели из ConfigMap, публикует их и проверяет состояние модели в PostgreSQL перед запуском `kaname serve`.

Ресурсы Kubernetes принадлежат [родительскому чарту](../../../platform/kaname/templates/authority-publication.yaml) и [постоянному контроллеру](../../../../internal/kindidentity/kaname_model.go). Чарт резервирует `kaname-model-database` и `kaname-publication-receipt`. Контроллер сверяет привязку к CNPG, UID и `resourceVersion`, затем публикует открытые подтверждения. Мигратор Kaname читает эти объекты из томов. При перезапуске сохраняются идентичность базы и отпечаток поставки. Профиль публикации называется `kaname-model-installation/v1`.

При установке следующего релиза Iori Helm сверяет готовый Deployment Kaname, рабочую ревизию образов, фактические стадии инициализации и квитанцию публикации. Во время приёмки сопоставьте UID и версию квитанции до и после перезапуска, готовность Deployment и публичный набор ключей.

### Браузерный вход через Envoy

Публичный Service `kaname` обслуживает issuer `https://kaname.prt-kaname.svc.cluster.local:9096`. Service `kaname-internal` обслуживает gRPC авторитета на 9091 и HTTPS для JWKS и интроспекции на 9097. Браузер использует тот же HTTPS origin для входа и OAuth через секцию `kaname-auth` шлюза `prt-envoy/public-gw`.

Родительский профиль `authEdge` включает формы регистрации, подтверждения адреса и входа, OAuth discovery, повышение до ACR 2 с TOTP, каталог, членство, проектные выдачи и нативную регистрацию App, Env и ServiceAccount. Маршрут `HTTPRoute/kaname-auth-edge` отдаёт формы и скрипт через Envoy. Запросы к API он передаёт по проверенному TLS в `prt-iori/iori-gateway`. Шлюз обращается к полосе входа `kaname-internal:9100` по mTLS, к OAuth на `kaname:9096` и публичному REST на `kaname:9098` по серверному TLS. [Политика TLS маршрута](../../../iori/templates/portal-edge.yaml)

Для выдачи читателю регистрации войдите с ACR 2 и получите ID нужного Account через `GET /iam/v1/me`, затем ID Project через `GET /iam/v1/projects?accountId=<ID>`. Профиль `authEdge.projectGrants` открывает `POST /iam/v1/accessBindings` для запроса с исходным пользовательским Bearer для аудитории Kaname, точным `Origin` и `Content-Type: application/json`. [Поля точной выдачи и порядок отзыва](../../../kaname/README.md#точная-выдача-читателю-на-project)

Проверьте состояние `Accepted` и `ResolvedRefs` у маршрута, OAuth discovery по публичному HTTPS, регистрацию с уникальным адресом `@kaname-helm.test`, доставку кода, подтверждение адреса и вход с TOTP. [Приёмка из Pod admin](../../../../docs/deployment/openbao-kind.md#приёмка-из-pod-admin)

### Тестовый почтовый ящик

Профиль `mailbox.enabled` создаёт StatefulSet и Service `kaname-mailbox` с Mailpit v1.35.1. Kaname обращается к `kaname-mailbox.prt-kaname.svc.cluster.local:2465` по SMTP с TLS с первого байта и проверяет выданный cert-manager сертификат по CA из `trust-kaname-server`. Pod `iori-admin-0` читает письма по HTTPS с тем же CA. NetworkPolicy допускает SMTP от Kaname и HTTPS от admin и закрывает исходящие соединения Mailpit. Для применения политики требуется CNI с поддержкой NetworkPolicy.

Mailpit хранит письма синтетических пользователей в памяти Pod. При замене Pod письма исчезают. Режим `MP_DEMO_MODE` запрещает отправку через `POST /api/v1/send`. При приёмке проверьте доставку письма от Kaname, чтение через `GET /api/v1/messages` из `iori-admin-0` и отказ отправки по HTTP. [Приёмка из Pod admin](../../../../docs/deployment/openbao-kind.md#приёмка-из-pod-admin)

При первом запуске Kaname контроллер платформы создаёт в OpenBao один 256-битный ключ HMAC для почтовых кодов с условием CAS 0. Контроллер сверяет версию ключа до публикации `bao-agent-keys-state`. Kubelet передаёт обязательные поля `phase` и `format` в OpenBao Agent. При запуске Kaname подключает клиент локального сокета без пробного чтения HMAC-ключа. Ключ запрашивают только при обработке почтовых кодов. При недоступности ключа операция завершается ошибкой. При регистрации, смене адреса и восстановлении доступа в очереди PostgreSQL остаются ссылка на событие, версия ключа, срок и данные получателя. Отправитель вычисляет тот же код по ссылке. Миграция `20261217120000` удаляет старые события с кодами и очищает историю ошибок отправки. Этот профиль предназначен для чистой базы Kind.

## Первичная выдача и повторное получение

В профиле `--native-publication` конечная версия схемы Kaname равна `20261220130000`. Миграция `20261220050000` добавляет отзыв регистрации остановленного окружения с проверкой выданного Iori допуска и сохранением квитанции в той же транзакции. Следующая миграция `20261220130000_model_installation_receipt.sql` добавляет хранение квитанции публикации модели в PostgreSQL. Сборщик сверяет её версию с полем `migrationHead` в [профиле Kaname](../kaname-runtime/native-runtime.json). Чтение исходной версии регистрации PostgreSQL остаётся доступно выдавшему доступ пользователю, пока действуют его права. При регистрации дочернего ресурса Kaname сверяет соседние привязки в полном списке участников родительского объекта. Перед запуском API мигратор заменяет хранение закрытых полей операций ссылками и переводит два типа одноразовых билетов на проверку PostgreSQL-сеанса исполнителя. Соединение исполнителя входит в лимит подключения реплики. [Контракт отзыва окружения](../../../../docs/product/production/integration-contracts.md)

Ключи для операций выдачи пар хранятся в OpenBao в отдельных версиях по ID операции. Kaname получает их через закрытый Unix-сокет Agent. В пределах срока выдачи повторный запрос по прежнему ID заново проверяет владельца и полномочия. Для новой пары требуется отдельная операция. Если квитанция существует, а версия в хранилище потеряна, сервер останавливает выдачу.

Профиль рассчитан на чистую базу. До обновления действующей установки нужно отдельно перенести факторы, обработать ожидающие письма и закрыть временные билеты.

## Нативная публикация в iori-kaname

Для нового родительского чарта собирайте дочерний архив с флагом
`--native-publication`. Он даёт `kaname-installation-0.1.29.tgz`. Родитель
берёт из него чарт `kaname` и `PROVENANCE`. Образ собирается тем же флагом
в `scripts/build-kind-kaname-oci.py`. [Пины исходных патчей](../kaname-runtime/native-runtime.json) · [Digest образа](../kaname-runtime/native-oci.digest)

В `initdb` оператор создаёт базу с владельцем `kaname_migrator` и сразу отзывает у `PUBLIC` права `CONNECT` и `TEMPORARY`. Затем [DatabaseRole и Database](../../../platform/kaname/templates/postgresql.yaml) управляют тремя ролями и правами на базу. Для `kaname_publication_reader` достаточно входа по сертификату и `CONNECT`. В одной транзакции только для чтения контроллер сверяет идентификатор системы из `pg_control_system()`, OID из `pg_database`, владельца и права на основном узле. Миграция Goose даёт читателю право вызвать функцию квитанции, не открывая доступ к таблицам Kaname. Если роль ещё не создана, транзакция миграции откатывается. При перезапуске init-контейнера Goose повторяет неприменённую миграцию.

Pod запускает один OpenBao Agent, конечный `kaname-migrator up`,
`kaname-migrator model startup` и `kaname serve`. Контроллер подтверждает
идентичность CNPG и публикует привязку базы и начальное состояние.
Для подключения тома `publication-state` kubelet требует ключ `state.json`.
В том же каталоге он проецирует `receipt.json`, когда квитанция уже есть.
Это позволяет начинать работу с заполненным файлом состояния. Том
смонтирован только в `publish-model`. Мигратор читает входные файлы из томов
только для чтения, применяет модель в PostgreSQL, подтверждает результат
своей транзакции и завершается. Контроллер самостоятельно читает модель
из PostgreSQL и запечатывает `kaname-publication-receipt`.

Ключ `receipt.json` обязателен для запуска `kaname serve`. До его появления
kubelet может показывать `CreateContainerConfigError` для основного
контейнера. Если состояние сохраняется, проверьте события Pod и сообщения
`openbao-platform-controller` о сверке модели. При повторном запуске
в состоянии `sealed` он один раз читает квитанцию и сверяет редакции с БД.
Контейнеры Kaname не опрашивают контроллер и Kubernetes API.

## Проверка мигратора и контроллера на локальном PostgreSQL

[Интеграционный тест](../../../../scripts/test-kind-kaname-model.py) работает отдельно от установки стенда. Для него нужны Linux amd64, непривилегированный пользователь, PostgreSQL 16 с утилитами, `localedef` с исходниками `en_US`, Python с `cryptography` и Go из `go.mod` с заполненным кешем зависимостей Iori и Kaname. В `KANAME_REPOSITORY` укажите локальный репозиторий Git с закреплённым коммитом Kaname. Передайте каталог OCI, собранный с `--native-publication`, и каталог бинарных файлов PostgreSQL. Из корня Iori выполните

```sh
python3 -B scripts/test-kind-kaname-model.py --kaname-repository "$KANAME_REPOSITORY" --layout "$KANAME_OCI_LAYOUT" --pg-bindir "$PG16_BINDIR"
```

Тест сверяет манифест и слои с закреплённым образом, извлекает мигратор и запускает временный PostgreSQL на loopback. Он сравнивает результат штатного читателя контроллера до Goose, после миграций, после публикации модели и после отзыва. До выдачи `CONNECT` вход должен быть закрыт. При лишнем праве `TEMPORARY` контроллер отказывает. Тест проверяет откат миграции при отсутствии роли и успешный повтор после её создания. После публикации тест вызывает код запуска сервера из закреплённого дерева. Он проверяет подключение основного пула и пула записи с одним сертификатом, активные операции `User.Update` и `Group.Create` и неизменность записей публикации. Ожидается код выхода 0. Неполная схема или отсутствие квитанции в состоянии `sealed` должны приводить к отказу без записи. При первом запуске файла квитанции ещё нет. Повторный запуск с исходной квитанцией должен сохранить исходную и активную редакции модели. Проверка работы kubelet с обязательными ключами ConfigMap входит в отдельную приёмку Kind.
