# Установка Iori

На чистом Kind сначала установите инфраструктуру и дождитесь готовности операторов. Затем установите Iori в `prt-iori`. Чарт управляет ресурсами Iori и создаёт PostgreSQL через CloudNativePG. [Закреплённые Helm-релизы и приёмка](../../docs/deployment/openbao-kind.md)

## Допуск образов приложений

До допуска записей workload установите Kyverno и включите `imageAdmission.base.enabled` для базового профиля с доверенными материалами площадки. Для `trusted-build` настройте проверку происхождения сборки по закреплённому namespace. [Установка и проверка допуска образов](../kyverno-admission/README.md#базовый-профиль-для-namespace-аккаунтов)

## База и материалы установки

На чистом Kind установите CloudNativePG Operator, `iori-wal-record`, `bao-certificates` и `bao-cnpg-profile` в порядке из инструкции стенда. Затем создайте базу отдельным Helm-релизом.

```bash
helm install iori-postgres deploy/iori -n prt-iori --create-namespace --wait --skip-crds \
  -f deploy/kind-mvp/prerequisites/iori-postgres.yaml \
  --set-file postgresql.walObservationSQL=deploy/postgresql/wal-observation-functions.sql \
  --set-file postgresql.walGenesisSQL=deploy/postgresql/wal-genesis.sql \
  --set-file "postgresql.vaultRouteAttemptSQL=$IORI_BUNDLE/contracts/vault-route-attempts.sql"
```

Профиль `postgresql.certificateAuthentication=true` создаёт один `Cluster/iori-postgres` с двумя экземплярами и обязательной синхронной репликацией. Подключения используют PostgreSQL mTLS. OpenBao и cert-manager выпускают отдельные сертификаты для `iori_migrate`, `iori_api`, `iori_wal_observer` и `iori_wal_genesis_consumer`. Последний сертификат монтируется только в init, который расходует привязанный к исходной базе nonce. После допуска задайте в релизе Iori `postgresql.enabled=false` и `api.database.kindGenesis=true`. Чарт проецирует публичные DSN, CA и отдельные клиентские сертификаты в тома мигратора и API. [Порядок Helm-релизов](../kind-mvp/prerequisites/README.md)

При первом запуске CNPG устанавливает схему журнала попыток `iori_vault_route` из пакета Iori. Отдельный логин защищённого маршрута получает только `consume_attempt` и право подтвердить идентичность primary. Маршрут использует клиентское удостоверение `tls-iori-proxy-to-postgres-client` Pod `iori-proxy`. Установка на ранее созданном хранилище требует отдельной миграции площадки. [Контракт журнала](../../docs/deployment/platform.md#журнал-попыток-защищённого-маршрута-vault)

CNPG сопоставляет клиентское удостоверение `iori-proxy` с логинами маршрута, guard, проверки доказательства проекции, чтения барьера и чтения состояния workload. Удостоверение `tls-iori-controller-to-postgres-client` обслуживает логины журналов барьера и планов `iori-controller`. Для каждой пары CNPG проверяет источник соединения по селектору Pod и сопоставляет CN с точным списком включённых SQL-логинов. Раздельный профиль проекции использует для своего Pod доказательства отдельное клиентское удостоверение.

### Начальный допуск WAL

На чистом Kind установите CRD и закрытый допуск отдельным Helm-релизом `iori-wal-record`. PostgreSQL устанавливается релизом `iori-postgres` по инструкции выше.

```bash
helm install iori-wal-record deploy/iori -n prt-iori --create-namespace \
  --wait --set postgresql.enabled=false \
  --set-string walAdmission.profile=kind-single-node
```

При необходимости проверьте закрытый допуск с машины оператора до открытия WAL. Команда читает запись `WALAdmission` и выводит UID и `resourceVersion` при совпадении с исходным состоянием.

```bash
kubectl -n prt-iori get waladmission iori-mvp -o json |
  jq -e 'select(.metadata.generation == 1 and .metadata.deletionTimestamp == null and
    .spec.version == 1 and .spec.installationId == "iori-mvp" and .spec.profile == "kind-single-node" and
    .spec.generation == "0" and .spec.active == false) | .metadata | {uid, resourceVersion}'
```

Релиз `iori-postgres` проверяет исходный закрытый допуск и закрепляет его UID и `resourceVersion` в неизменяемом `ConfigMap/iori-wal-genesis-intake`. Затем установите `iori-wal-owner`. В его Pod init-контейнер `genesis` проверяет исходные CNPG Cluster, тома, Pod, сетевое ограждение и синхронную физическую репликацию. Он расходует nonce транзакцией `remote_apply`, проверяет flush и наличие записи на обеих копиях, затем одним CAS публикует активное поколение 1 и идентификатор исходных материалов. Kubernetes разрешает этому ServiceAccount только исходный переход 0 → 1. SQL-учётные данные для расходования nonce монтируются только в init. При повторном старте init проверяет сохранённую квитанцию в `WALAdmission`. Основной контейнер обслуживает проверки WAL по mTLS. Следующий Helm-релиз открывает SQL-доступ для API только после проверки неизменяемой квитанции и готовности `iori-wal-owner`.

Для объединённого релиза `iori` укажите `walAdmission.ownerWorkload=iori-proxy` в материалах обоих подготовительных релизов. Установите `iori-wal-record`, затем `iori-postgres`. После их готовности передайте в `helm install iori` профиль с `api.enabled=true`, `api.database.kindGenesis=true`, `proxy.enabled=true`, `walOwner.enabled=true`, `postgresql.enabled=false` и `walAdmission.enabled=false`. Сохраните `walAdmission.profile=kind-single-node` и `walAdmission.ownerWorkload=iori-proxy`. WAL init входит в Pod прокси.

Чарт создаёт закрытую политику `iori-postgres-clients`. После публикации WAL init прокси открывает её одним обновлением по `resourceVersion`. Admission policy допускает точный переход с привязкой к исходному WAL и фиксированному набору клиентских Pod. До запуска мигратора отдельный init API читает квитанцию и политику. Подключения к PostgreSQL доступны мигратору и обслуживающему контейнеру по их отдельным учётным данным. Повтор init после потери ответа на открытие сверяет ту же запись. Этот порядок пока требует проверки на чистом Kind с полным набором интеграций.

Эксплуатационный профиль `production` требует копию в отдельном домене отказа. Для восстановленной базы требуются ограждение прежнего primary и подтверждение сохранённого префикса WAL. Издатель связывает решение с UID записи и CNPG Cluster, удостоверениями и адресами двух Ready Pod, идентификатором системы PostgreSQL и timeline. Он проверяет TLS-удостоверение WAL-клиента, живой sender и receiver на одном физическом слоте и достижение границы flush на standby. [Проверка линии WAL](../../docs/product/production/postgresql-authority.md#сверка-новой-линии-wal-перед-открытием) · [Привязка CNPG](../postgresql/wal-admission-mvp.md#физическая-реплика-внутри-cloudnativepg)

Публикация поколения `"1"` требует отдельного удостоверения с правом `update` на эту запись и CAS по `metadata.resourceVersion` свежего чтения закрытого поколения `"0"`. Конфликт требует нового чтения и повторной сверки доказательств. Владелец WAL закрепляет UID записи из квитанции в `kubernetes.uid` и выдаёт подтверждения по mTLS после проверки действующего допуска и живого потока. До завершения этого этапа API остаётся закрыт по WAL. [Схема WALAdmission](crds/wal-admission.yaml) · [Владелец WAL](../../internal/walauthority/owner.go) · [Наблюдение PostgreSQL](../../internal/walauthority/postgres_observer.go)

## API через values

Для профиля Kind установите релиз `iori` в `prt-iori` с готовыми values поставки на Kubernetes 1.33 или новее. Профиль включает `api.enabled`, `api.baoCertificates.enabled`, `api.generateRuntimeKeys` и `api.database.kindGenesis`. Укажите образ API по digest и полный Git SHA в `api.sourceRevision`. В `api.peers.public`, `api.peers.private` и `api.peers.projection` укажите нужные пары `namespace` и `podLabels`. Пустой список закрывает доступ к этому порту. При заданных peers проекции чарт открывает отдельный Service на 11443.

OpenBao Agent получает независимые ключи предпосылок, курсоров и дайджестов Vault и записывает их в память Pod. Cert-manager получает TLS-пары через Issuer OpenBao. API и мигратор используют отдельные пары и DSN без пароля. Доверенные CA и параметры PostgreSQL проецируются при запуске.

В каждом Pod API запускается `iori-migrate` с тем же образом по digest. Он применяет миграции и закрывает PostgreSQL-подключение. Затем он отвечает на внутреннюю проверку готовности kubelet и остаётся в Pod до его остановки. Если миграция завершится ошибкой, kubelet перезапустит sidecar. API запустится после успешной стартовой проверки.

Профиль монтирует публичный дескриптор CheckRegistration из пакета чарта. В `runtime.kanameAuthorities` укажите путь `/var/run/iori/api/kaname-api.pb`, SHA-256 из `contracts.kanameRegistration.sha256` в `release.json` и полный Git SHA установленного Kaname из `PROVENANCE` его Helm-архива.

В `api.materialFiles` допустимы публичные `config.json` и `controller-profiles.json`. Helm размещает их в неизменяемом `ConfigMap/iori-api-config`. Для передачи конфигурации из файла используйте `--set-file "api.materialFiles.config\.json=$IORI_API_CONFIG"` и экранируйте точку в имени файла.

Укажите в `api.kanamePublicationImage` образ по digest из Deployment `kaname` в `prt-kaname`. Helm сверяет готовый Deployment, цепочку init-контейнеров публикации и неизменяемый `ConfigMap/kaname-publication-receipt` этого релиза. Из квитанции чарт добавляет `modelRevision`, `modelDigest` и `catalogRevision` в `runtime.registration`. Для чистого Kind задайте в исходном API JSON `runtime.registration` со значением `{"nativeOnly":true}` и передайте `runtime.kanameAuthorities` с дескриптором и TLS-профилем читателя регистрации. Iori сверяет подтверждаемую версию и исходного пользователя через штатный `CheckRegistration` Kaname. Владелец Project после регистрации выдаёт читателю доступ только к своему Project. [Выдача доступа](../kind-mvp/prerequisites/helm/kaname-auth-edge/README.md#выдача-доступа-в-первый-project)

В [профиле Kind](files/kind/helm-values.yaml) слушатель WAL работает внутри `iori-proxy`. Сервис `https://iori-wal-owner.prt-iori.svc.cluster.local:443` предъявляет `tls-iori-proxy-server` с этим DNS-именем и URI `spiffe://iori-kind.local/owners/iori-proxy`. API предъявляет `tls-iori-api-to-proxy-client`. Значение `walOwner.callerUri` совпадает с URI этого клиента. Доверие к клиентам задаёт `proxy-client.ca.crt` в ConfigMap `bao-certificates-trust`. Сначала установите `bao-certificates` в `prt-iori`. Cert-manager получает подписи через Issuer OpenBao. Слушатель читает открытые сертификаты CNPG для сверки и подключается к PostgreSQL со своим удостоверением наблюдателя. Ключи в values не передаются.

При первой установке с пустым каталогом контроллеров задайте `runtime.emptyControllerCatalog: true` и подготовьте только публичное удостоверение Kaname, отделённую приватную аудиторию, регистрацию ресурсов, WAL, OCI и Vault. Приватному слушателю по-прежнему нужны TLS и доверенные корни. Профили размещения, барьера и чтения фактического состояния входят в установку с действующими контроллерами. [Конфигурация API](../../docs/deployment/api.md#удостоверения-контроллеров)

### Защищённый маршрут OpenBao

Релиз `prt-iori/iori` с `vaultRoute.enabled=true` использует [профиль маршрута](files/kind/vault-route.yaml). API подключается с `tls-iori-api-to-proxy-client`, маршрут предъявляет `tls-iori-proxy-server`. В этом профиле поля `vaultRoute.materialFiles` и `vaultRoute.materialBinaryFiles` остаются пустыми. Чарт подключает публичный CA из неизменяемого `ConfigMap prt-openbao/openbao-ca`, принадлежащего релизу `openbao-materials`, и монтирует публичный DSN журнала, CA PostgreSQL и сертификат прокси `tls-iori-proxy-to-postgres-client`. Перед установкой Iori установите релиз `bao-agent-keys` в `prt-iori`. Он инициализирует общий ключ HMAC тела в OpenBao по пути `platform-secrets/data/prt-iori/vault-route-body/v1`. Init-контейнер OpenBao Agent читает этот ключ с ролью `iori-proxy-reader` и записывает 32 байта в `/var/run/iori/openbao-keys/body.key` в памяти pod. Приложение монтирует каталог только для чтения. Чарт устанавливает `proof.bodyKeyId` в `v1` и подставляет путь к файлу.

В конфигурации задайте `vault.origin` и `kaname.audience` равными `https://openbao.prt-openbao.svc.cluster.local:8200`. Укажите `kaname.iamAddress` с портом 9091 и `kaname.introspectionUrl` на порту 9097 сервиса `kaname-internal.prt-kaname.svc.cluster.local`. `projection.owner.origin` указывает на `https://iori-vault-projection-proof.prt-iori.svc.cluster.local:443`. `wal.owner.origin` указывает на `https://iori-wal-owner.prt-iori.svc.cluster.local:443`, `wal.profile` — `kind-single-node`. Для обращений к сверке проекции и WAL внутри proxy используется `tls-iori-proxy-internal-client`. Профиль `walOwner.allowedCallers.proxy` проверяет его URI и SHA-256 SPKI.

Для запросов к Kaname прокси использует `tls-iori-proxy-to-kaname-client`. Сертификат сервера Kaname называется `tls-kaname-server`. Профиль сохраняет отдельные адреса проверки полномочий и проверки токена.

Для API укажите `https://iori-vault-route.prt-iori.svc.cluster.local:443` в `platform.vault.protected.route.owner.origin`. Приёмка требует действующий профиль OpenBao, доверие к владельцу проекции и успешный нативный запрос с актуальными правами Kaname. [Профиль `openbao-user`](../../docs/deployment/platform.md#защищённый-маршрут-vault)

### Нативная доставка значений в Pod

В начальном релизе `iori-postgres` включите `postgresql.vaultWorkloadGuardCredentials=true` вместе с SQL журнала попыток, барьера и планов workload. CNPG создаёт логин `iori_vault_workload_guard` с правами погашения попытки. Для чтения подписанных свидетельств Pod прокси использует логин `iori_workload_fence_reader`. Оба подключения используют клиентское удостоверение Pod `iori-proxy`.

В релизе `iori` включите `proxy.workloadGuard.enabled` и `proxy.workloadDelivery.enabled`. Сервисы `iori-workload-delivery-owner` и `iori-vault-workload-route` обслуживает один контейнер `iori-proxy`. Для сверки барьера, правил выдачи и WAL этот процесс предъявляет `tls-iori-proxy-internal-client`. Его URI закреплён в `proxy.fence.readers.proxy`, `proxy.workloadGuard.planPolicyCallerUri` и `walOwner.allowedCallers.proxy.uri`. Для чтения назначения из API используется `tls-iori-proxy-to-api-client`. Его URI задан в `proxy.workloadGuard.targetCallerUri`.

Для нативных Deployment передайте `nativeWorkloadRuntimeClass.name` и `nativeWorkloadRuntimeClass.handler` основному релизу `prt-iori/iori`. Выберите имя, свободное в кластере, и CRI handler, доступный на каждом узле размещения. Этот релиз создаёт `RuntimeClass` и передаёт его имя контроллеру, обоим профилям Vault Projection и профилям Guard и Delivery. В каждом `render` установите `readOnlyRootFilesystem: true`. Опустите `runtimeClassName` в этих блоках или укажите то же имя. Для закреплённого одноузлового Kind подходит штатный `runc`. [Конфигурация containerd в Kind v0.32.0](https://github.com/kubernetes-sigs/kind/blob/v0.32.0/images/base/files/etc/containerd/config.toml#L13-L22)

В `proxy.workloadGuard.configurationJSON` передайте профиль `openbao-workload` с `nativeObservation`. Используйте профиль подготовки плана в `proof.profileId` и `proof.profileDigest`, а в `vault.openBao` — JWT mount `iori-workload`, роль `kaname` и её ревизию. `callerUri` закрепляет SPIFFE URI клиента доставки с суффиксом `/ns/prt-iori/sa/iori-proxy-internal`. Аудитория доказательства — `https://iori-vault-workload-route.prt-iori.svc.cluster.local:443`. Закрепите публичный ключ подписи свидетельств Pod в `nativeObservation.witnessPublicKey`, конфигурацию рендера, аудиторию исходного токена и CA слушателя доставки. Для стандартного Kind опустите `registry` в `nativeObservation` и в `nativeWorkloads` профилей проекции. Helm подключит CA и удостоверение чтения из установленного релиза материалов Zot. Для `nativeObservation.fence`, `target` и `projection` передайте точные TLS-идентичности читателей. Чарт подставит адреса сервисов, digest профиля проекции, API Kubernetes и подключения PostgreSQL.

Встроенный [профиль доставки](files/kind/workload-delivery.yaml) задаёт параметры Kaname и TokenReview. В утверждённом плане используется адрес `https://iori-workload-delivery-owner.prt-iori.svc.cluster.local:443`. Оба сервиса предъявляют `tls-iori-proxy-server`. Чарт подключает ключ подписи подтверждения из `tls-iori-proxy-delivery-signer`. Передавать ключи через `materialFiles` или `materialBinaryFiles` запрещено. Точечные чтения и создание TokenReview используют bound-токен ServiceAccount `iori-proxy`. [Контракт нативной доставки](../../docs/product/production/vault-contract.md#прямая-доставка-значений-в-pod)

### Нативная проекция Vault

В динамическом профиле один процесс обновляет политики пользователей и приложений двумя независимыми последовательными проходами. Сигнал PostgreSQL о новой операции будит только проход пользователей. Он перечитывает весь каталог пользователей без ожидания обхода рабочих нагрузок. Второй проход проверяет активные и выведенные из эксплуатации ключи приложений. Перед записью каждый проход проверяет область своего каталога. Готовность контроллера требует успеха обоих проходов и ограничена возрастом более раннего результата. При ошибке любого из них готовность снимается.

Для конкретного приложения proxy повторно проверяет состав назначенных окружений после получения требуемой политики и затем сверяет историю ключей. Если за это время появилось ещё одно окружение, подтверждение не выдаётся.

При утверждении плана и при запуске по утверждённому плану `proof` запрашивает у API точное приложение по `accountId`, `projectId` и `applicationId`. API проверяет все назначенные окружения приложения и все страницы истории его ключей, включая сменённые ключи. Обе выборки назначений ограничены этим приложением до сортировки и ограничения числа строк. Изменение состава окружений или истории между чтениями, чужая строка и отсутствие подтверждения WAL останавливают выдачу. Контроллер синхронизации ACL по-прежнему обходит всю установку.

На чистом Kind API и proxy берутся из одного пакета. При поэтапном обновлении сначала обновите все реплики API и подтвердите их готовность, затем обновите `proof` в proxy. Для отката порядок обратный. Предыдущий API отклоняет новое поле `application` закрытого внутреннего запроса. Автоматического повтора с более широкой областью нет.

После установки журнала `postgresql.vaultProjectionJournalSQL` включите `vaultProjection.enabled` в релизе `prt-iori/iori` с нативным API и `walAdmission.ownerWorkload=iori-proxy`. Закрепите образ `iori-vault-projection-owner` по digest и укажите полный `sourceRevision`. Service `iori-vault-projection-proof` принимает mTLS на порту 443 и направляет запросы в слушатель `iori-proxy` на порт 12443. Сверка работает в Deployment `iori-acl-controller` под ServiceAccount `iori-vault-projection-reconcile`.

В `walOwner.allowedCallers.proxy` укажите `spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal`, а в `walOwner.allowedCallers.projectionReconciler` — `spiffe://iori-kind.local/ns/prt-iori/sa/iori-acl-controller-to-proxy`. Для каждого клиента укажите соответствующий SHA-256 SPKI из `iori-certificates-public`. API на порту 11443 принимает клиентов с URI `spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-api` и `spiffe://iori-kind.local/ns/prt-iori/sa/iori-acl-controller-to-api`. Для чтения доказательств задайте `proof.callers` с точными клиентскими URI. Для API используется `spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy`, для защищённого маршрута внутри proxy — `spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal`.

Профили сертификатов `iori-base` и `full` используют эту топологию нативного релиза. Для отдельного Deployment с выделенным слушателем и собственными удостоверениями существует [генератор ресурсов проекции](../../docs/deployment/platform.md#владелец-проекции-acl-vault).

Для `proof` и `reconcile` задайте `configurationJSON` версии 1. Включите `api.baoCertificates.enabled`. Открытые CA и параметры подключения поступают из публичного профиля. Рабочие пары выдаёт cert-manager через отдельные Issuer. Закрытые ключи, PEM и двоичные материалы в values не допускаются. Единственный допустимый файл режима `reconcile` — `catalog.json` с публичными данными. Если он не задан, при запуске используется пустой список субъектов.

[Контроллер OpenBao](../kind-mvp/prerequisites/helm/bao-platform-controller) сверяет профиль доступа и публикует публичную квитанцию v2 в `prt-iori/openbao-iori-projection-cert-profile`. Проверка прав и их применение выполняются под отдельными удостоверениями. Оба процесса требуют `profile.json` при запуске. В `iori` нет копии закрытого ключа установщика OpenBao и нет локального издателя квитанции.

В обеих конфигурациях задайте одинаковый `vault.profileDigest`, JWT mount `iori-kind`, роль `kaname` и закреплённую `vault.openBao.revisionDigest`. Начальный список субъектов в профиле v2 пуст. Контроллер применяет права по записям подтверждённого журнала и перечитывает действующий профиль OpenBao. Для входа пользователя используется публичная квитанция OAuth. [Проверки профиля](tests/bao_projection.py) охватывают выпуск отдельных сертификатов, чтение квитанции и отказ при передаче закрытых данных в Helm.

Для автоматического обнаружения App и Env добавьте в `api.materialFiles.config.json` область `vaultProjectionAuthority.projectEnrollments[].scope` и SPIFFE URI провижионера `callerUri`. Ту же область укажите в `catalog.json` под `subjects[].projectEnrollments` с `candidates: []`. После установки известного Project и субъекта новые App и Env обнаруживаются без переустановки релиза. [Подключение Project и ограничения снимка](../../docs/deployment/platform.md#защищённый-маршрут-vault)

Для конфигурации D6 добавляйте в `proof.additionalEgressPeers` либо `reconcile.additionalEgressPeers` по одной записи с `origin`, namespace и точными `podLabels` для каждого дополнительного владельца. Origin должен совпадать с настроенным владельцем D6 и DNS-именем его Kubernetes Service в указанном namespace. Политика разрешает только TCP-порт этого origin. Сетевой вход proof доступен Pod Iori API и защищённого маршрута, а у reconcile вход закрыт.

### Портал входа

Для встроенного входа включите `api.cliLogin.enabled`, `vaultRoute.enabled` и `portalEdge.enabled` в релизе API. В `api.cliLogin.primary` и `api.cliLogin.vault` задайте только публичные параметры `enrollment` каждого клиента. OpenBao хранит материал клиента, а Agent передаёт его в Pod. В `api.materialFiles.config.json` передайте `cliLogin.primary` и `cliLogin.vault` с разными HTTPS origins и аудиториями API и OpenBao. Оба профиля используют один issuer Kaname. Init-контейнеры API регистрируют клиентов и сверяют их `client-id` с запечатанными квитанциями. Пути к материалам обоих клиентов подставляет Helm. Защищённый маршрут OpenBao получает только идентификаторы клиентов.

Iori подключается к `prt-envoy/public-gw` через секции `iori-api`, `iori-vault-login` и `iori-registration-login`. Публичные сертификаты задаются в чарте общего Gateway. `portalEdge.backendCAConfigMap` и `portalEdge.backendHostname` закрепляют TLS от Envoy до Service `iori-api`. [Чарт общего Gateway](../kind-mvp/prerequisites/helm/public-gateway/README.md)

Для регистрации App и Env под исходным пользователем задайте `api.cliLogin.registration` с отдельным `enrollment`. В JSON-конфигурации API добавьте `cliLogin.registration` с отдельным HTTPS origin, `allowedAcrs: ["2", "3"]` и аудиторией, равной issuer публичного Kaname REST. На этом origin Envoy пропускает `/cli/v1` в тот же Pod API. Операторский профиль CLI использует `registration.portalUrl` и `registration.portalClientId`. Пользователь получает это удостоверение командой `iori auth login --registration`.

Через основной origin доступны API и CLI-вход, а через Vault origin доступен только `/cli/v1`. Для нескольких реплик включите `api.cliLogin.postgres.enabled` и задайте `api.replicas`. При первом запуске ключ сессий создаётся в OpenBao по пути `prt-iori/cli-session/v1`. Реплики получают одну и ту же версию через Agent. Реплики используют общий журнал PostgreSQL, а подтверждённая выдача требует допуска WAL. Сессии основного и Vault-входа разделены по OAuth-профилю. Для профиля RAM оставьте одну реплику со стратегией `Recreate`.

### Приватные адаптеры установки

Для проверки OCI включите `registryOwner.enabled`, укажите `registryOwner.image` с digest `iori-adapter`, `sourceRevision`, `registryId`, `callerUri` и `profiles` штатного [владельца реестра](../../docs/deployment/platform.md#владелец-метаданных-oci). Передайте `tls.crt`, `tls.key` и `client-ca.crt` в `materialFiles`. Helm берёт `ca.crt` из неизменяемого ConfigMap `prt-zot/zot-ca`. Kubernetes проецирует отдельный токен ServiceAccount на 600 секунд с аудиторией `https://zot.prt-zot.svc.cluster.local:5000/registry-read`, а Iori перечитывает его перед каждым запросом к Zot. В общем Pod registry owner, workload guard и Vault projection proof используют `prt-iori/iori-proxy`, у Vault projection reconcile и standalone registry owner собственные ServiceAccount. Процесс принимает mTLS на `iori-registry-owner.prt-iori.svc.cluster.local:443` и читает манифесты у Zot. Политика пропускает Pod API, DNS и назначенный Zot. Проверка доверенного происхождения сборки дополнительно требует профиль с источником аттестаций.

В профиле Kind `registryOwner.applicationProfileId: amd64` разрешает точный
путь `iori/apps/<accountId>--<applicationId>` для приложений,
созданных после установки. Все окружения приложения используют его
репозиторий. Iori проверяет `useImageRepository` через Kaname и сверяет
родительскую цепочку, включая Project. Proxy отдельно сверяет путь и
канонический адрес из mTLS-запроса API. Клиент получает доступ к конкретному Application штатной
[привязкой Kaname](../kaname/README.md#выдачи).

`registryOwner.projectScopes` задаёт дополнительные точные `accountId`,
`projectId`, `profileId` и `repositories`. Для отдельных Environment
используйте `registryOwner.scopes`. Эти статические списки действуют за
пределами `iori/apps/`. Для установки, где доступ к образам закрыт,
укажите `registryOwner.emptyScopes: true` с пустыми списками и без
`applicationProfileId`.

Для загрузки образов через Kubernetes exec credential provider укажите
исполняемый файл `iori` и аргументы `kubelet-credential-provider --registry HOST[:PORT]`.
Для служебного carrier в том же реестре добавьте `--carrier-image REPOSITORY@sha256:DIGEST`
с полным именем реестра, путём репозитория и digest. Настройте выделенную audience
токена ServiceAccount в kubelet и Zot. Процесс передаёт kubelet токен только для
канонического репозитория приложения или указанного репозитория carrier, без
кеширования. Zot проверяет подлинность токена и право чтения репозитория. Kubelet
передаёт имя репозитория без тега и digest, поэтому точный digest образа
проверяется при допуске Pod. [Протокол Kubernetes v1.36](https://v1-36.docs.kubernetes.io/docs/reference/config-api/kubelet-credentialprovider.v1/)

Для `platform.references.routes.owner` укажите `https://iori-route-reference.prt-iori.svc.cluster.local:443` с отдельным mTLS-профилем. Включите `routeReference.enabled` и задайте `image`, `sourceRevision`, `accountId`, `caller.{uri,spkiSha256}`, параметры Kubernetes API по образцу WAL и `kaname.{address,peerUri}`. `materialFiles` содержит `tls.crt`, `tls.key`, `client-ca.crt`, `kaname.crt`, `kaname.key` и `kaname-ca.crt`. Входящий сертификат API, сервер адаптера и исходящий клиент Kaname используют разные URI и ключи. Клиенту Kaname требуется право проверки исходного субъекта на `v_writespec` в указанных Environment.

Передайте `routeReference.bindings` из разрешённых оператором маршрутов. Каждый элемент содержит `address.{accountId,projectId,applicationId,environmentId}`, `componentId`, `routeId`, `routeVersion`, `httpRoute`, `gateway`, `gatewayClass`, `service`, `controllerName`, `listenerName`, `hostname`, `tlsSecretName`, `backendProtocol` и `servicePort`. Ссылки на объекты содержат `name`, `namespace` и `uid`. У GatewayClass namespace пуст. Если UID опущен, Helm считывает точный объект во время установки и закрепляет UID в неизменяемой конфигурации. Профиль проверяет HTTPS listener и локальный HTTP Service. Он разрешает только именованные чтения и проверяет текущие статусы, UID и неизменившуюся версию Kubernetes до положительного ответа. Логическая `routeVersion` задаётся оператором. Мутации маршрутов и проверка реального трафика принадлежат отдельным этапам.

### Реестр заказов БД и подтверждение OpenBao

Профиль чистого Kind с `databaseOrder.bootstrap=true` создаёт схемы `iori_db_order` и `iori_openbao_lease` в базе `iori` при инициализации `iori-postgres`. Установочный логин владеет этими схемами и может делегировать чтение `pg_control_system()`. PostgreSQL проверяет клиентские сертификаты D5 и записывает события аутентификации и авторизации. OpenBao и cert-manager выдают отдельные сертификаты для установщика, читателя, подписанта и менеджера привязок. CNPG отключает пароли этих логинов. После открытия первого поколения `WALAdmission` установите отдельный Helm-релиз реестра и передайте рабочие идентификаторы аккаунта, проекта, приложения и окружения в `databaseOrder.scope`. Helm сохраняет SQL и параметры установки в неизменяемом ConfigMap. Init-контейнер `iori-openbao-binding-lease` подключается с сертификатом установщика, проверяет физическую базу и допуск WAL и создаёт объекты в выделенных схемах. Затем он подключается с сертификатом читателя и сверяет доступ к закреплённой области.

```bash
helm install iori-db-order deploy/iori -n prt-iori --create-namespace --wait --skip-crds \
  -f "$database_order_values" \
  --set postgresql.enabled=false,walAdmission.enabled=false,walAdmission.profile=kind-single-node,databaseOrder.enabled=true \
  --set-file databaseOrder.schemaSQL=internal/dborderowner/schema.sql \
  --set-file databaseOrder.effectsSQL=internal/dborderowner/effects.sql \
  --set-file databaseOrder.qualificationSQL=internal/dborderowner/qualification.sql \
  --set-file databaseOrder.leaseSQL=deploy/postgresql/openbao-binding-leases.sql
```

Включите `databaseReference.enabled` и `openBaoBindingLease.enabled` в релизе адаптеров. `databaseOrder.signerReleaseName` закрепляет имя релиза подписанта, а `openBaoBindingLease.databaseOrderReleaseName` указывает на подготовленный релиз SQL. Адаптеры используют закреплённый образ `iori-adapter` и разные логины CNPG. OpenBao Agent доставляет подписанту ключ из KV v2. Остальные закрытые ключи доставляет cert-manager. Helm хранит публичную конфигурацию и ссылается на выпущенные пары по имени.

Укажите `https://iori-database-reference-owner.prt-iori.svc.cluster.local:443` как `platform.references.databases.owner.origin` и `spiffe://iori-kind.local/owners/iori-database-reference-owner` как `peerUri`. В `tls` используйте файлы `/var/run/iori/api/d5-reference-api-client.crt`, `/var/run/iori/api/d5-reference-api-client.key` и `/var/run/iori/api/backend-servers-ca.crt`. Читатель проверяет допуск исходного субъекта в Kaname отдельным клиентским удостоверением и запрашивает подтверждение точной привязки у подписанта по mTLS. Передайте только публичные текущие листы в `databaseReference.openBao.servingCertificate` и `databaseReference.openBao.leaseSigner.servingCertificate`. Для обоих соединений сохраняется привязка к точному листу. При замене листа согласуйте новое закрепление с состоянием поколения привязки.

Для WAL зарегистрируйте три независимых удостоверения в `walOwner.allowedCallers`. SPIFFE URI находится в сертификате соответствующего клиента, а его SHA-256 SPKI опубликован в `prt-iori/iori-d5-certificates-public`.

| Роль WAL | Ключ публичного отпечатка | Суффикс URI после `spiffe://iori-kind.local/ns/prt-iori/sa/` |
| --- | --- | --- |
| `databaseReader` | `d5-reference-wal.spki.sha256` | `iori-database-reference-owner` |
| `leaseSigner` | `d5-signer-wal.spki.sha256` | `iori-openbao-binding-lease` |
| `leaseManager` | `d5-manager-wal.spki.sha256` | `iori-openbao-binding-lease-manager` |

Во время регистрации заказа его владелец добавляет три отдельные роли выпуска сертификатов `d5-role-read-<digest>`, `d5-policy-read-<digest>` и `d5-issue-<digest>`. `digest` содержит первые 24 hex-символа SHA-256 от компактного JSON массива `[installationId, clusterId, namespaceUid, accountId, projectId, applicationId, environmentId, generation, requestId]`. Для каждого имени `<role>` выпустите в `prt-iori` Certificate `tls-<role>` с таким же `secretName`, CN `<role>`, ECDSA P-256 PKCS8, `rotationPolicy: Never` и назначениями `digital signature` и `client auth`. Issuer `bao-<role>` использует `/v1/auth/k8s-kind` с отдельной учётной записью `bao-<role>`. Разрешите контроллеру cert-manager TokenRequest для этой записи. Роль Kubernetes auth связывает только `prt-iori/bao-<role>` с аудиторией `vault://prt-iori/bao-<role>` и разрешает подпись исключительно на `pki-d5-binding-client/sign/<role>`. Промежуточный CA создаётся из общего корня OpenBao. Ограничьте каждую роль подписи её CN и ClientAuth. Уже выпущенная пара `tls-iori-database-lease-to-openbao-client` доставляет отдельное удостоверение чтения mount.

При регистрации cert auth свяжите эти сертификаты с отдельными нативными ролями, ACL и entities, указанными в `openBao.mountRead` и `orders[].roleRead`, `orders[].policyRead`, `orders[].issue`. Чтение mount, чтение роли, чтение ACL и выпуск нативного токена сохраняют свои отдельные неизменные разрешения. Читатель ожидает Ready Certificate и Issuer с точной связью по имени, пути, учётной записи и CA. При запуске он проверяет CN, назначение и CA выпущенной пары.

Подписант выпускает подтверждение только после записи срока действия в PostgreSQL и независимого подтверждения WAL. Привязка включает проверенные параметры конкретной роли и ACL OpenBao. За предельное время действия отвечает запись поколения, за неизменность нативной роли, ACL и mount отвечает установочный владелец OpenBao. Ключ подписанта, материал чтения метаданных и учётные данные для изменений OpenBao имеют раздельные назначения.

Для действий установочного владельца включите `databaseOrder.leaseManagerEnabled` при создании реестра и задайте `walOwner.allowedCallers.leaseManager`. Для каждого действия используйте отдельное имя Helm-релиза. При активации передайте `openBaoBindingEnrollment.enrollmentsJSON` как файл. В массиве точных запросов `challenge` заполнен нулями. Передайте фактический mount accessor, отпечаток TLS OpenBao, установленные имена роли и ACL и параметры их действия. Менеджер получает свою пару WAL из `tls-iori-database-enrollment-to-proxy-client`. Перед активацией требуется готовая нативная настройка OpenBao.

```bash
helm install iori-ob-activate-first deploy/iori -n prt-iori --create-namespace --wait --wait-for-jobs --skip-crds \
  -f "$enrollment_values" \
  --set postgresql.enabled=false,walAdmission.enabled=false,walAdmission.profile=kind-single-node \
  --set openBaoBindingEnrollment.enabled=true,openBaoBindingEnrollment.action=activate \
  --set-file "openBaoBindingEnrollment.enrollmentsJSON=$enrollments_json"
```

Job запускает режим `iori-adapter openbao-binding-enrollment --config PATH`. При неопределённом результате активации повторите тот же профиль в новом Helm-релизе или доведите поколение до подтверждённого `retire` перед изменением нативных объектов. Для `drain` и `retire` укажите действие и тот же `generation`, опустив `enrollmentsJSON`.

`drain` закрывает выдачу для поколения и возвращает время окончания последнего подтверждения. После подтверждённой WAL остановки установочный процесс перед завершением `retire` выдерживает полное окно действия подписанных подтверждений по монотонным часам. Успешный `retire` разрешает удаление нативной привязки. Для нового поколения используйте новые имена роли и ACL.

## Прокси провайдеров

Релиз `iori-proxy` объединяет проверку образов Zot и чтение метаданных маршрута Kubernetes. Передайте существующий профиль `registryOwner` и, при необходимости, точные привязки `routeReference`. При двух включённых профилях их `image` и `sourceRevision` совпадают. Внутренние Services `iori-registry-owner:443` и `iori-route-reference:443` используют разные mTLS-слушатели и собственные материалы доверия.

```bash
helm install iori-proxy deploy/iori -n prt-iori --create-namespace --wait --skip-crds \
  -f "$IORI_PROXY_VALUES" --set proxy.enabled=true,postgresql.enabled=false,walAdmission.enabled=false
```

После установки сверяйте оба Service с `Deployment/iori-proxy`. Для чтения маршрута рабочий ServiceAccount получает `get` на закреплённые имена ресурсов. Прокси отдельно проверяет UID из настроек профиля. Остальные режимы прокси подключаются по мере установки их материалов и политик. [Проверка шаблона](tests/proxy.py)

## Админский Pod

Для [поставки Kind с OpenBao](../../docs/deployment/openbao-kind.md) включена [пользовательская консоль](#пользовательская-консоль-в-iori-admin-0). Роль `iori-admin-session` даёт `get` для `iori-admin-0` и `get/create` для `pods/portforward` с тем же именем. Пользователь подключается через `iori admin attach`. В этом профиле запрещено выполнение произвольных команд и получение операторских материалов через консоль.

### Отдельный профиль обслуживания без пользовательского туннеля

Включите `admin.enabled=true` в Helm-релизе API в `prt-iori`. Укажите `admin.image` по digest компонента `iori-admin`, его `admin.sourceRevision` и точную Kubernetes-группу операторов в `admin.operatorGroup`. Для чистой установки передайте в API JSON `maintenance.listen` с адресом `127.0.0.1:10443` и отдельным CA операторов в `clientCAFile`. Задайте `maintenance.operatorTrustDomain` как DNS-имя выделенного домена операторских сертификатов. После регистрации оператора выпустите ему клиентский сертификат с единственным URI `spiffe://<operatorTrustDomain>/iori/maintenance/users/<KanameUserID>`. Запрос предъявляет этот сертификат и личный прямой JWT основного OAuth-клиента Iori. Для закрытия намерения Kaname проверяет `v_closevaultintent` на нужном Environment. Добавьте DNS SAN `internal-gw.prt-envoy.svc.cluster.local` в сертификат API обслуживания.

Чарт использует существующий Envoy Gateway и создаёт для обслуживания `internal-gw` с ClusterIP. `TLSRoute` передаёт TLS-соединение в `iori-api-maintenance:10443`. API проверяет сертификат клиента и личный JWT Kaname. NetworkPolicy разрешают `iori-admin-0` обращаться к внутреннему шлюзу и DNS, а на порту обслуживания API допускают только прокси этого шлюза. Kubernetes-группа из `admin.operatorGroup` получает `pods/exec` для `iori-admin-0`.

Применяйте NetworkPolicy через сетевой плагин кластера. Создание и изменение Pod, сетевых политик и Gateway API в системных namespace `prt-iori` и `prt-envoy` доступны доверенным субъектам площадки. Группе операторов обслуживания достаточно доступа к именованному Pod и его `pods/exec`.

Аварийное закрытие намерения относится к [обслуживанию](../../docs/deployment/platform.md#закрыть-зависшее-намерение-vault). В приёмке чистого Kind оно не используется. Пользовательские операции выполняются через подключение к работающей консоли, без передачи закрытых ключей оператору.

### Пользовательская консоль в iori-admin-0

Включите `admin.userScenarios.enabled=true` вместе с `admin.enabled`. Установите Kaname с профилем `projectGrants` на Auth Edge, основной портал Iori, два портала входа для registration и Vault и профиль федерации workload. Helm берёт ID контроллера из `platform.placement.initialWorkload.controllerId`, а ID читателя регистрации из установочного профиля Kaname. Эти публичные ID определяют адресатов выдач из консоли. Операции выполняются от имени вошедшего пользователя Kaname. [Профиль Auth Edge](../kind-mvp/prerequisites/helm/kaname-auth-edge/README.md) · [Готовая установка](../kind-mvp/prerequisites/README.md#приёмка-после-последнего-helm-install)

В профиле Kind с `kindApplication.enabled=true` оператор площадки открывает локальный канал к консоли и к порту возврата из браузера. Пользователь работает через `iori admin attach` и браузер. Kubernetes-доступ остаётся у оператора. Чарт назначает группе `admin.operatorGroup` роль `iori-admin-session` с `get` для Pod `iori-admin-0` и `get` и `create` для его `pods/portforward`. Права `get` и `create` на `pods/exec` принадлежат роли `iori-admin-exec` в профиле без туннеля. Для Pod задано `automountServiceAccountToken: false`. [Настройки профиля Kind](../kind-mvp/prerequisites/iori-openbao.yaml) · [RBAC чарта](templates/admin.yaml#L270)

Для входа используются четыре точных имени HTTPS. Эти имена задают SNI в TLS и привязку маршрута на одном `Gateway prt-envoy/public-gw`. В профиле Kind `prt-envoy/public-gw-envoy` обслуживает три адреса Iori на `443` и issuer Kaname на `9096`. Используйте установленные имена, покрытые SAN сертификатов слушателей.

| Адрес HTTPS | Секция `prt-envoy/public-gw` |
| --- | --- |
| Основной origin Iori на `443` | `iori-api` |
| Origin входа для Vault на `443` | `iori-vault-login` |
| Origin входа для регистрации на `443` | `iori-registration-login` |
| `https://kaname.prt-kaname.svc.cluster.local:9096` в Kind | `kaname-auth` |

Pod направляет эти имена на установленный `ClusterIP` сервиса `prt-envoy/public-gw-envoy`. Браузеру нужны те же имена и доверие к публичному CA. На Kind оператор площадки настраивает доступ браузера к опубликованным портам Envoy с сохранением DNS-имён. Для проверки выданных JWT консоль получает публичные ключи через отдельный внутренний TLS-адрес `https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json`. Имя `kaname-internal.prt-kaname.svc.cluster.local` используется как SNI с внутренним CA Kaname. [Параметры публичного шлюза](../kind-mvp/prerequisites/helm/public-gateway/README.md)

Оператор открывает локальный канал на `17240` и `48123`. Команды `iori admin attach --port 17240 register --email USER_EMAIL` и `iori admin attach --port 17240 console` запускают отдельные процессы внутри Pod. Пользователь подтверждает адрес, настраивает TOTP в Kaname, проходит основной и registration-вход и выбирает Project из `project list`. `project grant` выдаёт читателю и контроллеру только чтение выбранного Project. После резерва App и первого Env эта же команда с `--reservation OPERATION_ID` выдаёт точные роли на объекты из квитанции. Дальше `resume` завершает нативную регистрацию под тем же пользователем, `env assign` отправляет первое назначение, а `deploy --wait` ждёт сохранённую ревизию. Подробный сеанс с командами, проверкой квитанций, Vault и восстановлением приведён в [CLI через iori-admin-0](../../docs/deployment/cli.md#работа-через-iori-admin-0).

## Контроллер назначений

Релиз запускает `iori-controller reconcile` в `prt-iori`. Укажите образ с digest и исходную ревизию. Контроллер использует свою ServiceAccount, короткоживущий токен Pod и `iori.federatedCredential`. Kaname проверяет привязку к Pod и выпускает удостоверение. Для mTLS используется отдельный клиентский сертификат. Чарт отклоняет `enrollmentRelease`, `enrollmentSecret`, `enrolledCredential` и `bearerFile`.

В `assignmentController.materialFiles` передайте только открытый `config.json`. Сертификаты монтируются из выпусков cert-manager. Укажите точные `environments` или `projectTemplates` с идентификаторами Kaname и профилями владельцев. Состояние журнала хранится в `stateDirectory=/var/lib/iori-controller/journal`. Для получения удостоверения и чтения JWKS укажите отдельные адреса Kaname с закреплёнными CA и SPKI. Удалённый WorkloadPlan и операции управления владельцем используют отдельные клиентские сертификаты и URI.

Для контроллера, который должен принять первое назначение без повторной установки, задайте `accountTemplate.owners` при пустых `environments` и `projectTemplates`. Профиль принимает `iori.federatedCredential` и использует ключи доказательств владельцев и PVC журнала. В API укажите тот же Account, ServiceAccount, OAuth client ID и mTLS URI в `runtime.controllerProfilesFile` или установленной квитанции. При использовании файла профилей свяжите этот client ID с ID ServiceAccount в `runtime.privateKaname.serviceAccountClients`. В `runtime.controllerDiscoveryPeers` укажите точный URI SAN координатора. Установка содержит известный контроллер, поэтому `runtime.emptyControllerCatalog` и `coldStart` опустите.

Контроллер готов по первому успешному `ListAssignedProjects`, даже если ответ пуст. В каждом обходе он получает Project с собственным доступным назначением, читает `ListTargets` и перепроверяет цель через `GetTarget` перед обращением к владельцу. Kaname проверяет `v_get` на каждом Project и `readControllerTarget` на каждом Environment. Первое `pending_barrier` уже появляется в обходе. Отзыв проектного права убирает Project, а отзыв права на Environment закрывает чтение цели в доступном Project. Имя или ID будущего Project в values не требуется.

Первое назначение обычного workload можно разрешить через `platform.placement.initialWorkload` в конфигурации API. Укажите `accountId`, `controllerId`, `controllerPeerUri` и `workloadTargetId` из установленного каталога владельцев и ключей барьера. Iori берёт Project из подтверждённой регистрации Environment и сверяет его с Kaname. Оператор вызывает `AssignController` с ожидаемым поколением `0` до первой записи декларации. API записывает поколение `1` в `pending_barrier` и возвращает квитанцию. Владелец нагрузки ещё должен создать точный закрытый Deployment и подтвердить его UID перед открытием барьера.

Для логического назначения в другом Account можно включить `installationProjects: true` у одной записи в `runtime.controllerProfilesFile`. Запись закрепляет домашний Account ServiceAccount, OAuth client ID и mTLS URI. Укажите URI в `runtime.controllerDiscoveryPeers`. Сошлитесь на тот же ServiceAccount, его домашний Account и URI в `platform.placement.initialWorkload`. Владелец целевого Project выдаёт названному ServiceAccount право чтения Project и права `readControllerTarget`, `reportAssignmentBarrier` и `reportStatus` на нужный Environment. API обнаруживает только собственные сохранённые назначения контроллера и перепроверяет эти права в Kaname. Для физического запуска нужен владелец с полномочиями на точный адрес Environment. Пока такого допуска нет, Account template сообщает ошибку обнаружения при получении назначения в другом Account и удерживает барьер.

Для установки с федеративным контроллером передайте `iori.federatedCredential` с `clientId`, `trustExpiresAt`, `issuance`, `jwks`, `maxTokenTtl` и параметрами `kubernetes`. ID клиента, Account и ServiceAccount должны совпадать с канонической выдачей Kaname. Kubernetes выдаёт новое утверждение на один issuer Kaname по `TokenRequest` с UID текущего Pod. Укажите `assignmentController.federationAPIServer` с точным `cidr` и TCP-портом для этого вызова. Helm монтирует API-удостоверение текущего Pod, создаёт Role на один ServiceAccount и политику допуска к точной аудитории и Pod. OAuth-аудитория возвращённого токена задаётся `iori.privateAudience`.

`jwks.origin` указывает на закрытый HTTPS-слушатель Kaname. В профиле Kind это `https://kaname-internal.prt-kaname.svc.cluster.local:9097`. Укажите `jwks.caFile` в материалах контроллера и `jwks.spkiSha256` из открытого ключа серверного листа Kaname. После выдачи токена контроллер запрашивает актуальный набор по `/.well-known/kaname/jwks.json` и проверяет подпись и свой OAuth-профиль. В `assignmentController.egressPeers` разрешите TCP 9097 к Pod Kaname в `prt-kaname`. Issuer и адрес обмена берутся из `issuance`.

Для динамического профиля в `assignmentController.materialFiles.config.json` включите `accountTemplate.installationProjects` и задайте `accountTemplate.installationWorkload` с полями `clusterId`, `dormantImage`, `kubernetesAudience`, `identityTokenFile` и `deploymentTokenFile`. Укажите один `workloads` target и его компонент в `accountTemplate.owners`. Вложенный `embeddedWorkload` использует установленные mTLS-конфигурации WorkloadPlan и WAL, параметры Registry, базы журнала, подписанта и рендера. Контроллер берёт имена Namespace, ServiceAccount и Deployment из канонических `accountId`, `applicationId` и `environmentId`. JSON хранит параметры установки один раз.

`kubernetesAudience` должна входить в аудитории Kubernetes API этой установки. Helm передаёт её во все четыре проекции токена Pod под `/var/run/iori/kubernetes/`. Используйте следующие пути внутри этого каталога.

| Поле JSON | Файл |
| --- | --- |
| `iori.federatedCredential.kubernetes.tokenFile` | `token` |
| `accountTemplate.installationWorkload.identityTokenFile` | `identity-token` |
| `accountTemplate.installationWorkload.deploymentTokenFile` | `deployment-token` |
| `accountTemplate.owners[0].embeddedWorkload.kubernetesTokenFile` | `effect-token` |

Проекция доступна на чтение в существующем Pod `iori-controller`, использует один установленный Kubernetes ServiceAccount и CA Kubernetes API. Контроллер готов после успешного обхода назначений и удерживает барьер до подтверждения точной нативной идентичности. Этот вариант чарта проецирует токены с существующим правом TokenRequest. Для выдачи прав на нативные ресурсы нужен fail-closed admission, который связывает текущий допуск Iori с точным Kubernetes writer, Namespace UID, ServiceAccount UID и Deployment. `namespaceObject` в ValidatingAdmissionPolicy даёт текущий Namespace, а проверка UID отдельного ServiceAccount и назначения Iori требует доверенного источника этих фактов.

Нативный admission и admission запуска Pod используют один серверный сертификат. До установки `iori` или отдельного релиза `iori-controller` установите `bao-certificates` в `prt-iori` и дождитесь готовности `Certificate/tls-iori-controller-admission-server`. Cert-manager выпускает сертификат для `iori-controller-native-create.prt-iori.svc` и заполняет `caBundle` по аннотации `cert-manager.io/inject-ca-from` на обеих конфигурациях webhook. Kubernetes обновляет пару сертификат–ключ в проекции Secret при ротации.

Для отдельного релиза укажите точный CIDR адреса kube-apiserver в `assignmentController.nativeAdmission.apiServerCIDR`. В JSON слушатель `accountTemplate.installationWorkload.nativeAdmission.listen` принимает `address` (например, `:9444`), `certificateFile` со значением `/var/run/iori/controller/native-admission.crt` и `keyFile` со значением `/var/run/iori/controller/native-admission.key`. Kind заполняет эти параметры своим профилем. Kube-apiserver подключается стандартным HTTPS.

Перед включением прав проверьте на сервере разрешённое первое создание для подтверждённого Environment и запрет для неверного Project, неверного UID ServiceAccount с тем же именем, копии маркера и изменения или удаления чужого ресурса. Штатные обновления статуса Namespace и создание `default` ServiceAccount должны проходить.

Точный профиль Environment федеративного контроллера может задать `initialWorkloadSlot` с полями `targetId`, `clusterId`, `namespaceUid`, `serviceAccountUid`, `deploymentName`, `selectorLabels` и `dormantImage`. Укажите один установленный `workloads` target для одного компонента `worker` или `web` без маршрута и закрепите образ по digest. Контроллер ждёт принятую декларацию назначения поколения 1 и пишет намерение до создания Deployment с нулём реплик. После подтверждения UID он сохраняет квитанцию в PVC. Барьер продолжается после чтения этого же UID у закреплённого владельца. При неизвестном исходе CREATE штатный профиль удерживает попытку в журнале до доверенного доказательства.

Для Kind запрос CREATE идёт от `system:serviceaccount:prt-iori:iori-controller` с проекцией токена Pod. Площадка выдаёт этому субъекту `get` для точного Namespace `accountId` через ClusterRole и `get` для ServiceAccount `applicationId` и указанного Deployment через Role в этом Namespace. Та же Role даёт `create` на коллекцию `apps/deployments`. Допуск площадки в режиме Fail разрешает этому субъекту CREATE только точного зарезервированного имени, селектора и шаблона с нулём реплик, проверяет UID Namespace и ServiceAccount и защищает отметки создания. После CREATE шаблон и число реплик меняет только штатный владелец через ограждение Deployment. Селектор и ссылки владельца защищены на Deployment, ReplicaSet и Pod. Контроллер использует отдельный защищённый интерфейс владельца для барьера. [Граница resourceNames при CREATE](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)

Для первоначального запуска с пустым каталогом задайте `coldStart: true` в JSON-конфигурации контроллера. Оставьте `environments` и `projectTemplates` пустыми и опустите `proofs` и `stateDirectory`. Контроллер использует штатное удостоверение служебной учётной записи и закреплённый mTLS-профиль. Готовность установки зависит от действующего короткоживущего токена. Сверка назначений, PVC журнала и сигнал `targets.ready` доступны в профиле с точным допуском на Project или Environment.

```bash
helm install iori-controller deploy/iori -n prt-iori --create-namespace --wait --skip-crds \
  -f "$IORI_CONTROLLER_VALUES" \
  --set postgresql.enabled=false,walAdmission.enabled=false,assignmentController.enabled=true \
  --set-string walAdmission.profile=kind-single-node
```

Для допуска профиля проверьте вызов приватного API с выпущенным токеном, обновление токена при продолжении работы и восстановление обработки назначения с того же PVC. [Установка через Helm](../../docs/deployment/openbao-kind.md)

## Один релиз для компонентов Iori

Для чистого Kind используйте [последовательность установки и проверки стенда](../../docs/deployment/openbao-kind.md). В финальном релизе `prt-iori/iori` штатные шаблоны создают API, контроллер назначений, прокси, контроллер прав и Pod `admin`. Список `components` остаётся пустым. Чарт отклоняет объекты `Secret` и списки ресурсов в этом поле.

В Pod API Agent подготавливает материалы в памяти. Init-контейнер `iori-migrate` из того же образа, что и API, подключается к CNPG с отдельным клиентским сертификатом. Ошибка миграции блокирует запуск API. Права записи требуют действующего `WALAdmission`. После последней команды установки переходите к проверке через `admin`.
