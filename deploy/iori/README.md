# Установка Iori

## Чистый Kind

Следуйте [инструкции установки Iori и OpenBao на чистом Kind](../../docs/deployment/openbao-kind.md#входы-установки). Подготовьте входы из распакованного пакета и выполните 11 установок Helm в указанном порядке, по одному релизу на namespace. Последним устанавливается `prt-iori/iori` с готовым профилем `kindApplication`. После установки перейдите к приёмке в той же инструкции.

- Релиз `trust-manager` проверяет TLS и ответ вебхука валидации через Kubernetes Service перед установкой OpenBao. OpenBao публикует каталог публичных CA. Trust-manager распространяет их через `Bundle` в namespace потребителей. Рабочие TLS-пары выпускает cert-manager.
- Релиз `iori` создаёт один CNPG Cluster `iori-postgres` с двумя экземплярами, закрытый `WALAdmission/iori-mvp` поколения 0, API, прокси, контроллеры и Pod `admin`. Контроллер `iori-controller` подтверждает исходный WAL и управляет сетевым доступом к PostgreSQL. В каждом Pod API завершающийся init-контейнер `iori-migrate` применяет схему через собственное TLS-подключение к PostgreSQL.
- Контроллер `openbao-platform-controller` регистрирует в Kaname клиентов `primary`, `registration` и `vault`. При повторном запуске он сверяет квитанции с данными OpenBao. Kubelet проецирует в шлюз два обязательных `client-id`. Шлюз запускается без init-контейнеров и доступа к Kubernetes API. [Последовательность вызовов и границы доступа](../../docs/deployment/openbao-bootstrap-calls.md#регистрация-трёх-клиентов-cli)

## Допуск образов приложений

Профиль чистого Kind включает базовый допуск образов через Kyverno и использует ключи поставки. Для конфигурации площадки `imageAdmission.base.enabled` включает базовый допуск с её доверенными материалами. Для `trusted-build` настройте проверку происхождения сборки по закреплённому namespace. [Установка и проверка допуска образов](../kyverno-admission/README.md#базовый-профиль-для-namespace-аккаунтов)

## База и материалы установки

В профиле Kind чарт включает сертификатную аутентификацию PostgreSQL и обязательную физическую синхронную репликацию. OpenBao и cert-manager выпускают отдельные сертификаты для `iori_migrate`, `iori_api`, `iori_wal_observer` и `iori_wal_genesis_consumer`. В полном стенде сертификат потребителя genesis монтируется только в основной контейнер `iori-controller`. Эта роль может однократно израсходовать привязанный к исходной базе nonce. Мигратор и API получают публичные DSN, CA и собственные клиентские пары.

При первом запуске CNPG устанавливает схему журнала попыток `iori_vault_route` из пакета Iori. Отдельный логин защищённого маршрута получает право вызвать `consume_attempt` и подтвердить идентичность primary. Маршрут использует клиентское удостоверение `tls-iori-proxy-to-postgres-client` Pod `iori-proxy`. Для ранее созданного хранилища требуется миграция площадки. [Контракт журнала](../../docs/deployment/platform.md#журнал-попыток-защищённого-маршрута-vault)

CNPG сопоставляет клиентское удостоверение `iori-proxy` с логинами маршрута, guard, проверки доказательства проекции, чтения барьера и чтения состояния workload. Удостоверение `tls-iori-controller-to-postgres-client` обслуживает логины журналов барьера и планов `iori-controller`. Для каждой пары CNPG проверяет источник соединения по селектору Pod и сопоставляет CN с установленными SQL-логинами. Раздельный профиль проекции использует для Pod доказательства отдельное клиентское удостоверение.

### Начальный допуск WAL

В полном релизе Helm создаёт закрытый `WALAdmission/iori-mvp`, пустой `ConfigMap/iori-wal-genesis-intake`, сетевое ограждение и закрытую `NetworkPolicy/iori-postgres-clients`. Изначально TCP/5432 разрешён только членам кластера CNPG и Pod `iori-controller`. Доступ с порта оператора CNPG ограничен TCP/8000.

1. Основной процесс `iori-controller reconcile --wal-controller` проверяет исходный CNPG Cluster и ограждение, записывает UID и `resourceVersion` закрытого допуска в ConfigMap и делает его неизменяемым. Начальный SQL CNPG ждёт проекцию `intake.json`.
2. Контроллер сверяет Pod, тома, все применимые NetworkPolicy и синхронную физическую репликацию. Он расходует nonce в транзакции с `remote_apply`, проверяет flush и запись на обеих копиях. После этого он публикует активное поколение 1 с проверкой UID и `resourceVersion`.
3. Контроллер перечитывает исходный допуск, затем сверяет `spec.ingress` с точным списком клиентов из чарта. При закрытой политике контроллер открывает только этот список на TCP/5432. Kubernetes проверяет переход через `ValidatingAdmissionPolicy`. При потере ответа контроллер сверяет результат чтением.
4. Контроллер начинает обслуживать запросы WAL через внутренний API `iori-proxy`. Init-контейнер `iori-migrate` в Pod API получает только том `migration-material` с DSN без пароля, CA и клиентской TLS-парой. Он подключается от имени `iori_migrate`. Пока политика закрыта, подключиться к PostgreSQL нельзя. Код миграции не читает Kubernetes API. Kubelet запустит основной процесс API после успешной миграции.
5. После первого подтверждения контроллер повторяет сверку каждые 30 секунд. Совпадающая политика сохраняется без записи. При явном отзыве исходного допуска он закрывает клиентский ingress. Потеря ответа Kubernetes и смена UID не считаются отзывом и не дают права перезаписывать чужие ресурсы. При потере подтверждения контроллер останавливает зависящую от допуска обработку.

Для отдельных установок Kind без сверки WAL в контроллере назначений чарт добавляет в Pod `iori-proxy` или `iori-wal-owner` контейнер `iori-wal-controller`. Он получает профиль наблюдения, исходный допуск и удостоверения для чтения Kubernetes и PostgreSQL. При совместной установке с API он также управляет доступом клиентов базы. Контроллер открывает порт готовности `18086` после первой успешной сверки. В полном Kind этот контейнер и порт отсутствуют.

Процесс публикации получает серверный TLS, разрешённых клиентов и локальную очередь запросов WAL. Контроллер забирает из неё одноразовые задания через Unix-сокет `/run/iori/wal-control/api/controller.sock`. Общий том в памяти доступен контроллеру только для чтения. Клиенты получают отказ при отсутствии или запоздании результата. Прежние параметры запуска контроллера у прокси и владельца WAL отклоняются. Для смены процесса не требуется Job, отдельный Service или дополнительный релиз Helm.

Для диагностики во время запуска можно прочитать закрытый допуск и его текущие UID и `resourceVersion`.

```bash
kubectl -n prt-iori get waladmission iori-mvp -o json |
  jq -e 'select(.metadata.generation == 1 and .metadata.deletionTimestamp == null and
    .spec.version == 1 and .spec.installationId == "iori-mvp" and .spec.profile == "kind-single-node" and
    .spec.generation == "0" and .spec.active == false) | .metadata | {uid, resourceVersion}'
```

Проверки установки и ограничений доступа находятся в [тестах полного релиза](../../scripts/test-namespace-charts.py), [сетевых проверках](../../scripts/test-kind-database-install-network.py) и [тестах профилей WAL](tests/unified_wal.py).

Эксплуатационный профиль `production` требует копию в отдельном домене отказа. Для восстановленной базы требуются ограждение прежнего primary и подтверждение сохранённого префикса WAL. Издатель связывает решение с UID записи и CNPG Cluster, удостоверениями и адресами двух Ready Pod, идентификатором системы PostgreSQL и timeline. Он проверяет TLS-удостоверение WAL-клиента, живой sender и receiver на одном физическом слоте и достижение границы flush на standby. Порядок сверки линии WAL описан в файле репозитория `docs/product/production/postgresql-authority.md` · [Привязка CNPG](../postgresql/wal-admission-mvp.md#физическая-реплика-внутри-cloudnativepg)

Публикация поколения `"1"` требует отдельного удостоверения с правом `update` на эту запись и CAS по `metadata.resourceVersion` свежего чтения закрытого поколения `"0"`. При конфликте заново прочитайте запись и сверьте доказательства. Владелец WAL закрепляет UID записи из квитанции в `kubernetes.uid` и выдаёт подтверждения по mTLS после проверки действующего допуска и живого потока. [Схема WALAdmission](crds/wal-admission.yaml) · Владелец WAL (`internal/walauthority/owner.go`) · Наблюдение PostgreSQL (`internal/walauthority/postgres_observer.go`)

## API через values

Профиль `kindApplication` сам задаёт `api.enabled`, `api.baoCertificates.enabled`, `api.generateRuntimeKeys` и `api.database.kindGenesis`. При отдельной настройке API укажите образ по digest и полный Git SHA в `api.sourceRevision`. В `api.peers.public`, `api.peers.private` и `api.peers.projection` задайте пары `namespace` и `podLabels`. Пустой список закрывает доступ к этому порту. При заданных peers проекции чарт открывает отдельный Service на 11443.

Профиль `kindApplication` использует штатные ресурсы чарта и оставляет `components` пустым. Чарт отклоняет `Secret` и списки Kubernetes-ресурсов в `components`.

OpenBao Agent получает независимые ключи предпосылок, курсоров и дайджестов Vault и записывает их в память Pod. Cert-manager получает TLS-пары через Issuer OpenBao. API и мигратор используют отдельные пары и DSN без пароля. Доверенные CA и параметры PostgreSQL проецируются при запуске.

В каждом Pod API `iori-migrate` запускается как обычный init-контейнер с тем же digest образа, что у API. Он подключается к PostgreSQL по TLS под ролью `iori_migrate`, применяет SQL-миграции и завершается. Если подключение или миграция не удались, kubelet повторяет запуск init-контейнера. Основной контейнер API запускается после успешного завершения миграции. Сетевым доступом управляет контроллер. Мигратор не обращается к Kubernetes API и не обслуживает HTTP-запросы.

Профиль монтирует публичный дескриптор CheckRegistration из пакета чарта. В `runtime.kanameAuthorities` укажите путь `/var/run/iori/api/kaname-api.pb`, SHA-256 из `contracts.kanameRegistration.sha256` в `release.json` и полный Git SHA установленного Kaname из `PROVENANCE` его Helm-архива.

В `api.materialFiles` допустимы публичные `config.json` и `controller-profiles.json`. Helm размещает их в неизменяемом `ConfigMap/iori-api-config`. Для передачи конфигурации из файла используйте `--set-file "api.materialFiles.config\.json=$IORI_API_CONFIG"` и экранируйте точку в имени файла.

Укажите в `api.kanamePublicationImage` образ по digest из Deployment `kaname` в `prt-kaname`. Helm сверяет готовый Deployment, цепочку init-контейнеров публикации и неизменяемый `ConfigMap/kaname-publication-receipt` этого релиза. Из квитанции чарт добавляет `modelRevision`, `modelDigest` и `catalogRevision` в `runtime.registration`. Встроенный профиль Kind задаёт `{"nativeOnly":true}` в `runtime.registration` и заполняет `runtime.kanameAuthorities` дескриптором и TLS-профилем читателя регистрации. Iori сверяет подтверждаемую версию и исходного пользователя через штатный `CheckRegistration` Kaname. Владелец Project после регистрации выдаёт читателю доступ только к своему Project. [Выдача доступа](../kaname/README.md#точная-выдача-читателю-на-project)

В [профиле Kind](files/kind/helm-values.yaml) слушатель WAL работает внутри `iori-proxy`. Сервис `https://iori-wal-owner.prt-iori.svc.cluster.local:443` предъявляет `tls-iori-proxy-server` с этим DNS-именем и URI `spiffe://iori-kind.local/owners/iori-proxy`. API предъявляет `tls-iori-api-to-proxy-client`. Значение `walOwner.callerUri` совпадает с URI этого клиента. В объединённом профиле CA проверки клиентов поступает из `ConfigMap/trust-proxy-client` с ключом `ca.crt`. Cert-manager получает подписи через Issuer OpenBao. Слушатель использует `controllerObservations: true`. У него нет токена для чтения `WALAdmission`, ключа наблюдателя PostgreSQL и файлов подключения к репликам. Ключи в values не передаются.

`iori-controller` открывает каналы HTTP/2 на `/internal/iori/v1/wal-observations` с клиентским сертификатом `tls-iori-controller-to-proxy-client`. Для раннего запуска Service публикует адрес до готовности остальных обработчиков. Стороны проверяют TLS 1.3, цепочку сертификатов, SPIFFE URI и открытый ключ другой стороны. Обычное продление сертификата сохраняет закреплённый ключ во всех профилях Kind. Замена ключа требует согласованного обновления доверия. Публичный сертификат прокси монтируется контроллеру один раз для WAL и Job.

На каждый запрос `/v1/wal/verify` API передаёт контроллеру отдельное задание с одноразовым идентификатором и сроком до трёх секунд. Контроллер сверяет исходный допуск и размещение CNPG, проверяет поток репликации через `iori_wal_observer` и повторно читает допуск. Для готовности он использует собственное текущее наблюдение. API принимает ответ только для исходного запроса и срока. При отзыве допуска, потере связи или просроченном результате клиент получает отказ. Сохранённое разрешение повторно использовать нельзя.

При обновлении проекции Kubernetes контроллер проверяет, что файлы наблюдателя и сертификаты CNPG принадлежат одному поколению тома. Изменение CA, серверного сертификата, сертификата репликации или пары наблюдателя приводит к переоткрытию пулов PostgreSQL. Результат запроса, захватившего смену сертификата, отбрасывается. Смена только токена ServiceAccount сохраняет пулы. Высшее подтверждённое поколение допуска остаётся в памяти контроллера.

При первой установке с пустым каталогом контроллеров задайте `runtime.emptyControllerCatalog: true` и подготовьте только публичное удостоверение Kaname, отделённую приватную аудиторию, регистрацию ресурсов, WAL, OCI и Vault. Приватному слушателю по-прежнему нужны TLS и доверенные корни. Профили размещения, барьера и чтения фактического состояния входят в установку с действующими контроллерами. Конфигурация API описана в файле репозитория `docs/deployment/api.md`

### Защищённый маршрут OpenBao

Релиз `prt-iori/iori` с `vaultRoute.enabled=true` использует [профиль маршрута](files/kind/vault-route.yaml). API подключается с `tls-iori-api-to-proxy-client`, маршрут предъявляет `tls-iori-proxy-server`. В этом профиле поля `vaultRoute.materialFiles` и `vaultRoute.materialBinaryFiles` остаются пустыми. В объединённом профиле чарт проецирует CA из `ConfigMap/trust-openbao-server` и монтирует публичный DSN журнала, CA PostgreSQL и сертификат прокси `tls-iori-proxy-to-postgres-client`. Контроллер `openbao-platform-controller` при первом запуске создаёт общий ключ HMAC тела в OpenBao по пути `platform-secrets/data/prt-iori/vault-route-body/v1`. Init-контейнер OpenBao Agent читает этот ключ с ролью `iori-proxy-reader` и записывает 32 байта в `/var/run/iori/openbao-keys/body.key` в памяти Pod. Приложение монтирует каталог только для чтения. Чарт устанавливает `proof.bodyKeyId` в `v1` и подставляет путь к файлу.

В конфигурации задайте `vault.origin` и `kaname.audience` равными `https://openbao.prt-openbao.svc.cluster.local:8200`. Укажите `kaname.iamAddress` с портом 9091 и `kaname.introspectionUrl` на порту 9097 сервиса `kaname-internal.prt-kaname.svc.cluster.local`. `projection.owner.origin` указывает на `https://iori-vault-projection-proof.prt-iori.svc.cluster.local:443`. `wal.owner.origin` указывает на `https://iori-wal-owner.prt-iori.svc.cluster.local:443`, `wal.profile` — `kind-single-node`. Для обращений к сверке проекции и WAL внутри proxy используется `tls-iori-proxy-internal-client`. Профиль `walOwner.allowedCallers.proxy` проверяет его URI и SHA-256 SPKI.

Для запросов к Kaname прокси использует `tls-iori-proxy-to-kaname-client`. Сертификат сервера Kaname называется `tls-kaname-server`. Профиль сохраняет отдельные адреса проверки полномочий и проверки токена.

Для API укажите `https://iori-vault-route.prt-iori.svc.cluster.local:443` в `platform.vault.protected.route.owner.origin`. Приёмка требует действующий профиль OpenBao, доверие к владельцу проекции и успешный нативный запрос с актуальными правами Kaname. [Профиль `openbao-user`](../../docs/deployment/platform.md#защищённый-маршрут-vault)

### Нативная доставка значений в Pod

Встроенный профиль Kind включает `postgresql.vaultWorkloadGuardCredentials` и подключает SQL журнала попыток, барьера и планов workload. Для собственной конфигурации CNPG задайте эти параметры при первом запуске базы. CNPG создаёт логин `iori_vault_workload_guard` с правами погашения попытки. Для чтения подписанных свидетельств Pod прокси использует логин `iori_workload_fence_reader`. Оба подключения используют клиентское удостоверение Pod `iori-proxy`.

В `kindApplication` включены `proxy.workloadGuard.enabled` и `proxy.workloadDelivery.enabled`. Сервисы `iori-workload-delivery-owner` и `iori-vault-workload-route` обслуживает один контейнер `iori-proxy`. Для сверки барьера, правил выдачи и WAL этот процесс предъявляет `tls-iori-proxy-internal-client`. Его URI закреплён в `proxy.fence.readers.proxy`, `proxy.workloadGuard.planPolicyCallerUri` и `walOwner.allowedCallers.proxy.uri`. Для чтения назначения из API используется `tls-iori-proxy-to-api-client`. Его URI задан в `proxy.workloadGuard.targetCallerUri`.

В объединённом Kind `iori-infrastructure-controller` независимо от автора Deployment подтверждает состояние ограждения, UID узла, состав и непрерывность группы реплик, остановку приложения и совпадение материалов доставки. Helm указывает в guard и delivery единый `nativeObservation.workloadFenceConfigFile`. Клиенты получают подтверждения через API. Права `get` и `list` для Pod и ReplicaSet и `watch` для Pod получает инфраструктурный контроллер. Он также подтверждает конкретный Pod перед выдачей данных Deployment или Job. У `iori-proxy` нет прав чтения этих ресурсов. Для аутентификации токена сохраняется `create` для `tokenreviews`. Чарт берёт имя узла из `kindApplication.nodeName`. Читатель ограждения использует клиентское удостоверение `tls-iori-proxy-to-api-client` и защищённый маршрут `iori-api-projection:11443`. Профиль ограждения работает без токена Kubernetes. [Порядок чтения и проверки полномочий](../../docs/deployment/kubernetes-readback.md#проверка-открытого-fence-при-синхронизации-acl)

В отдельной установке Kind с `proxy.fence.enabled` и локальным `iori-wal-controller` чарт закрепляет имя узла, кластер, системный аккаунт и назначение в `workload.json`. Файл и токен наблюдателя получает только контейнер контроллера. Прокси публикует запрос на чтение конкретного Deployment в `/run/iori/wal-control/workload/api.sock`. При включённом guard контроллер также подтверждает Pod и содержимое ConfigMap доставки. Только профиль с `proxy.workloadObservation.enabled` даёт возможность выбирать и отслеживать реплики. Отдельный канал `/run/iori/wal-control/review/api.sock` обслуживает TokenReview двух аудиторий доставки. Контроллер сам выбирает адрес Kubernetes API и загружает удостоверение из тома WAL. Каждый ответ связан с одним запросом и сроком его действия. Потеря контроллера прерывает операцию. Кэш и резервный доступ прокси к Kubernetes для этих запросов отсутствуют.

Для нативных Deployment передайте `nativeWorkloadRuntimeClass.name` и `nativeWorkloadRuntimeClass.handler` основному релизу `prt-iori/iori`. Выберите имя, свободное в кластере, и CRI handler, доступный на каждом узле размещения. Этот релиз создаёт `RuntimeClass` и передаёт его имя контроллеру, обоим профилям Vault Projection и профилям Guard и Delivery. В каждом `render` установите `readOnlyRootFilesystem: true`. Опустите `runtimeClassName` в этих блоках или укажите то же имя. Для закреплённого одноузлового Kind подходит штатный `runc`. [Конфигурация containerd в Kind v0.32.0](https://github.com/kubernetes-sigs/kind/blob/v0.32.0/images/base/files/etc/containerd/config.toml#L13-L22)

В `proxy.workloadGuard.configurationJSON` передайте профиль `openbao-workload` с `nativeObservation`. Используйте профиль подготовки плана в `proof.profileId` и `proof.profileDigest`, а в `vault.openBao` — JWT mount `iori-workload`, роль `kaname` и её ревизию. `callerUri` закрепляет SPIFFE URI клиента доставки с суффиксом `/ns/prt-iori/sa/iori-proxy-internal`. Аудитория доказательства — `https://iori-vault-workload-route.prt-iori.svc.cluster.local:443`. Закрепите публичный ключ подписи свидетельств Pod в `nativeObservation.witnessPublicKey`, конфигурацию рендера, аудиторию исходного токена и CA слушателя доставки. Для стандартного Kind опустите `registry` в `nativeObservation` и в `nativeWorkloads` профилей проекции. Helm подключит CA и удостоверение чтения из установленного релиза материалов Zot. Для `nativeObservation.fence`, `target` и `projection` передайте точные TLS-идентичности читателей. Чарт подставит адреса сервисов, digest профиля проекции, API Kubernetes и подключения PostgreSQL.

Встроенный [профиль доставки](files/kind/workload-delivery.yaml) задаёт параметры Kaname и TokenReview. В утверждённом плане используется адрес `https://iori-workload-delivery-owner.prt-iori.svc.cluster.local:443`. Оба сервиса предъявляют `tls-iori-proxy-server`. Чарт подключает ключ подписи подтверждения из `tls-iori-proxy-delivery-signer`. Передавать ключи через `materialFiles` или `materialBinaryFiles` запрещено. Точечные чтения и создание TokenReview используют bound-токен ServiceAccount `iori-proxy`. Контракт доставки в Pod описан в файле репозитория `docs/product/production/vault-contract.md`

### Нативная проекция Vault

В динамическом профиле один процесс обновляет политики пользователей и приложений двумя независимыми проходами. Сигнал журнала о новой операции поступает через API и будит проход пользователей. Он перечитывает каталог пользователей без ожидания обхода рабочих нагрузок. Второй проход проверяет активные и выведенные из эксплуатации ключи приложений. Перед записью каждый проход проверяет область своего каталога. Готовность контроллера требует успеха обоих проходов и ограничена возрастом более раннего результата. При ошибке любого из них готовность снимается.

Для конкретного приложения proxy повторно проверяет состав назначенных окружений после получения требуемой политики и затем сверяет историю ключей. Если за это время появилось ещё одно окружение, подтверждение не выдаётся.

При утверждении плана и при запуске по утверждённому плану `proof` запрашивает у API точное приложение по `accountId`, `projectId` и `applicationId`. API проверяет все назначенные окружения приложения и все страницы истории его ключей, включая сменённые ключи. Обе выборки назначений ограничены этим приложением до сортировки и ограничения числа строк. Изменение состава окружений или истории между чтениями, чужая строка и отсутствие подтверждения WAL останавливают выдачу. Контроллер синхронизации ACL по-прежнему обходит всю установку.

На чистом Kind API и proxy берутся из одного пакета. При поэтапном обновлении сначала обновите все реплики API и подтвердите их готовность, затем обновите `proof` в proxy. Для отката порядок обратный. Предыдущий API отклоняет новое поле `application` закрытого внутреннего запроса. Автоматического повтора с более широкой областью нет.

Профиль `kindApplication` подключает журнал `postgresql.vaultProjectionJournalSQL` и включает `vaultProjection.enabled` вместе с нативным API и `walAdmission.ownerWorkload=iori-proxy`. При отдельной настройке закрепите образ `iori-vault-projection-owner` по digest и укажите полный `sourceRevision`. Service `iori-vault-projection-proof` принимает mTLS на порту 443 и направляет запросы в слушатель `iori-proxy` на порт 12443. Сверка работает в Deployment `iori-acl-controller` под ServiceAccount `iori-vault-projection-reconcile`.

| Адрес | Кто обращается | Удостоверение |
| --- | --- | --- |
| `iori-api-projection:11443` | `iori-proxy` и зарегистрированные читатели профилей | mTLS с точным именем клиента для каждого маршрута |
| `iori-api-projection:11444` | Deployment `iori-acl-controller` | HTTPS и bearer Kaname для `https://iori-api-projection.prt-iori.svc.cluster.local:11444` |
| `iori-vault-projection-proof:443` | Iori API и защищённый маршрут | mTLS с клиентом из `proof.callers` |

ServiceAccount `prt-iori/iori-vault-projection-reconcile` получает привязанный к Pod токен Kubernetes и обменивает его в Kaname на короткоживущий bearer. Профиль `vaultProjectionAuthority.aclFederation` закрепляет Account, ServiceAccount, OAuth client и аудиторию. При каждом запросе API подтверждает актуальность токена в Kaname. Для чтения данных приложений действуют проверки назначения и полномочий на конкретные ресурсы.

API читает ограждение и выполняет операции журнала синхронизации от имени своего серверного компонента. Пул журнала подключается к PostgreSQL как `iori_vault_projection_reconcile` с правами `iori_vault_projection_runtime`. PostgreSQL разрешает этот логин только Pod `iori-api` и отображает его существующий клиентский сертификат `iori_api` через правило `iori_projection_api`. Прокси использует `spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-internal` для своего WAL-канала и `spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-api` для чтений API на порту 11443. Для соединения API с proxy используется `spiffe://iori-kind.local/ns/prt-iori/sa/iori-api-to-proxy`.

Профили сертификатов `iori-base`, [`iori-database`](../../docs/deployment/openbao-bootstrap-calls.md#какие-ca-распространяет-trust-manager) и `full` используют эту топологию нативного релиза. Для отдельного Deployment с выделенным слушателем и собственными удостоверениями существует [генератор ресурсов проекции](../../docs/deployment/platform.md#владелец-проекции-acl-vault).

Для `proof` и `reconcile` задайте `configurationJSON` версии 1. Включите `api.baoCertificates.enabled`. Открытые CA и параметры подключения поступают из публичного профиля. Рабочие пары выдаёт cert-manager через отдельные Issuer. Закрытые ключи, PEM и двоичные материалы в values не допускаются. Единственный допустимый файл режима `reconcile` — `catalog.json` с публичными данными. Если он не задан, при запуске используется пустой список субъектов.

Контроллер OpenBao сверяет профиль доступа и публикует публичную квитанцию v3 в `prt-iori/openbao-iori-projection-cert-profile`. Для чтения профиля и изменения политик ACL-контроллер использует отдельные роли Kubernetes Auth, привязанные к своему ServiceAccount. Токены независимого профиля `proof` получает только `iori-infrastructure-controller`. Чарт задаёт `proof.controllerObservation` и `vaultProjectionAuthority.controllerProof` совместно. API и миграция запускаются независимо от квитанции `profile.json`. Подтверждение `proof` требует опубликованной квитанции. [Контроллер OpenBao](../../docs/deployment/openbao-kind.md#какие-pod-остаются-после-установки) · [Порядок чтения профиля](../../docs/deployment/kubernetes-readback.md#подтверждение-прав-в-openbao)

В обеих конфигурациях задайте одинаковый `vault.profileDigest`, JWT mount `iori-kind`, роль `kaname` и закреплённую `vault.openBao.revisionDigest`. Начальный список субъектов в профиле v3 пуст. Контроллер применяет права по записям подтверждённого журнала и перечитывает действующий профиль OpenBao. Для входа пользователя используется публичная квитанция OAuth. [Проверки профиля](tests/bao_projection.py)

Для автоматического обнаружения App и Env добавьте в `api.materialFiles.config.json` область `vaultProjectionAuthority.projectEnrollments[].scope` и SPIFFE URI провижионера `callerUri`. Ту же область укажите в `catalog.json` под `subjects[].projectEnrollments` с `candidates: []`. После установки известного Project и субъекта новые App и Env обнаруживаются без переустановки релиза. [Подключение Project и ограничения снимка](../../docs/deployment/platform.md#защищённый-маршрут-vault)

Для конфигурации D6 добавляйте в `proof.additionalEgressPeers` либо `reconcile.additionalEgressPeers` по одной записи с `origin`, namespace и точными `podLabels` для каждого дополнительного владельца. Origin должен совпадать с настроенным владельцем D6 и DNS-именем его Kubernetes Service в указанном namespace. Политика разрешает только TCP-порт этого origin. Сетевой вход proof доступен Pod Iori API и защищённого маршрута, а у reconcile вход закрыт.

### Портал входа

Для встроенного входа включите `api.cliLogin.enabled`, `vaultRoute.enabled` и `portalEdge.enabled` в релизе API. В `api.cliLogin.primary` и `api.cliLogin.vault` задайте только публичные параметры `enrollment` каждого клиента. OpenBao хранит материал клиента, а Agent передаёт его в Pod. В `api.materialFiles.config.json` передайте `cliLogin.primary` и `cliLogin.vault` с разными HTTPS origins и аудиториями API и OpenBao. Оба профиля используют один issuer Kaname. В объединённом профиле клиентов регистрирует `gateway-oauth`. API при запуске читает материалы клиентов и сверяет их `client-id` с запечатанными квитанциями. Пути к материалам обоих клиентов подставляет Helm. Защищённый маршрут OpenBao получает только идентификаторы клиентов.

Iori подключается к `prt-envoy/public-gw` через секции `iori-api`, `iori-vault-login` и `iori-registration-login`. Публичные сертификаты задаются в чарте общего Gateway. `portalEdge.backendCAConfigMap` и `portalEdge.backendHostname` закрепляют TLS от Envoy до Service `iori-api`. [Чарт общего Gateway](../kind-mvp/prerequisites/helm/public-gateway/README.md)

Для регистрации App и Env под исходным пользователем задайте `api.cliLogin.registration` с отдельным `enrollment`. В JSON-конфигурации API добавьте `cliLogin.registration` с отдельным HTTPS origin, `allowedAcrs: ["2", "3"]` и аудиторией, равной issuer публичного Kaname REST. На этом origin Envoy пропускает `/cli/v1` в тот же Pod API. Операторский профиль CLI использует `registration.portalUrl` и `registration.portalClientId`. Пользователь получает это удостоверение командой `iori auth login --registration`.

Через основной origin доступны API и CLI-вход, а через Vault origin доступен только `/cli/v1`. Для нескольких реплик включите `api.cliLogin.postgres.enabled` и задайте `api.replicas`. При первом запуске ключ сессий создаётся в OpenBao по пути `prt-iori/cli-session/v1`. Реплики получают одну и ту же версию через Agent. Реплики используют общий журнал PostgreSQL, а подтверждённая выдача требует допуска WAL. Сессии основного и Vault-входа разделены по OAuth-профилю. Для профиля RAM оставьте одну реплику со стратегией `Recreate`.

Права CLI и журналов PostgreSQL проверяет `iori-controller` через текущее TLS-соединение с primary под ролью `iori_wal_observer`. API и прокси используют результат при открытии операции и подтверждении WAL. Допуск действует две секунды с начала наблюдения и привязан к назначению, установке, поколению WAL, primary, базе и логину. Если при открытии операции результат отсутствует или устарел, вход возвращает HTTP 503, а очистка сессий пропускает запуск. Отказ подтверждения после COMMIT исключает успешный ответ, уже зафиксированные изменения сохраняются. См. [контракты и диагностику](../../docs/deployment/kubernetes-readback.md#допуск-сессий-cli-и-журналов-postgresql).

### Приватные адаптеры установки

В отдельном профиле проверки OCI включите `registryOwner.enabled`, укажите `registryOwner.image` с digest `iori-adapter`, `sourceRevision`, `registryId`, `callerUri` и `profiles` штатного [владельца реестра](../../docs/deployment/platform.md#владелец-метаданных-oci). В отдельном профиле передайте `tls.crt`, `tls.key` и `client-ca.crt` в `materialFiles`. Источник CA для этого профиля — неизменяемый ConfigMap `prt-zot/zot-ca`. В объединённом Kind рабочие пары выдаёт cert-manager, а доверие к Zot берётся из `ConfigMap/trust-zot-server`. Kubernetes проецирует отдельный токен ServiceAccount на 600 секунд с аудиторией `https://zot.prt-zot.svc.cluster.local:5000/registry-read`, а Iori перечитывает его перед каждым запросом к Zot. В общем Pod registry owner, workload guard и Vault projection proof используют `prt-iori/iori-proxy`, у Vault projection reconcile и standalone registry owner собственные ServiceAccount. Процесс принимает mTLS на `iori-registry-owner.prt-iori.svc.cluster.local:443` и читает манифесты у Zot. Политика пропускает Pod API, DNS и назначенный Zot. Проверка доверенного происхождения сборки дополнительно требует профиль с источником аттестаций.

В профиле Kind `registryOwner.applicationProfileId: amd64` разрешает точный
путь `iori/apps/<accountId>--<applicationId>` для приложений,
созданных после установки. Все окружения приложения используют его
репозиторий. Iori проверяет `useImageRepository` через Kaname и сверяет
родительскую цепочку, включая Project. Proxy отдельно сверяет путь и
канонический адрес из mTLS-запроса API. Клиент получает доступ к конкретному Application штатной
привязкой Kaname. Выдачи описаны в файле репозитория `deploy/kaname/README.md`.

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

Для статических внешних маршрутов D5 включите `routeReference.enabled`. Этот профиль предназначен для отдельной площадки с подготовленными Issuer. В стандартном Kind за выпуск HTTPS для опубликованного web-приложения отвечает контроллер назначений. Одновременное включение статического D5 с `kindApplication` или `api.baoCertificates` отклоняется.

В `platform.references.routes.owner` укажите `https://iori-route-reference.prt-iori.svc.cluster.local:443` и настройте mTLS. Передайте `routeReference.image` с digest, полный Git SHA в `sourceRevision`, `accountId`, `caller.{uri,spkiSha256}`, параметры Kubernetes API по образцу WAL и `kaname.{address,peerUri}`. Для `routeReference.tls.server` и `routeReference.tls.kanameClient` задайте разные `issuer` и `uri`. Укажите имена двух Issuer OpenBao в `prt-iori` и разрешённые им SPIFFE URI сервера D5 и клиента Kaname. Клиенту Kaname требуется право проверки исходного субъекта на `v_writespec` в указанных Environment.

Helm объявляет Certificate `tls-iori-route-reference-server` и `tls-iori-route-reference-to-kaname-client`. cert-manager записывает ключи в одноимённые Secret. Корни доверия приходят из ConfigMap `trust-proxy-client` и `trust-kaname-server` от trust-manager. `materialFiles` и `materialBinaryFiles` для D5 запрещены. Контроллер получает токен ServiceAccount на десять минут через проектируемый том Kubernetes.

Передайте `routeReference.bindings` из разрешённых оператором маршрутов. Каждый элемент содержит `address.{accountId,projectId,applicationId,environmentId}`, `componentId`, `routeId`, `routeVersion`, `httpRoute`, `gateway`, `gatewayClass`, `service`, `controllerName`, `listenerName`, `hostname`, `tlsSecretName`, `backendProtocol` и `servicePort`. Ссылки на объекты содержат `name`, `namespace` и `uid`. У GatewayClass namespace пуст. Если UID опущен, Helm считывает точный объект во время установки и закрепляет UID в неизменяемой конфигурации. Профиль проверяет HTTPS listener и локальный HTTP Service. Он разрешает только именованные чтения и проверяет текущие статусы, UID и неизменившуюся версию Kubernetes до положительного ответа. Логическая `routeVersion` задаётся оператором. Мутации маршрутов и проверка реального трафика принадлежат отдельным этапам.

## Дополнительные профили

Примеры в этом разделе предназначены для площадок с подготовленными материалами и отдельно выбранными компонентами. Для чистого Kind используйте [основную последовательность](#чистый-kind).

### Реестр заказов БД и подтверждение OpenBao

В профиле чистого Kind параметр `databaseOrder.bootstrap=true` подключает SQL из ConfigMap к штатному `initdb` единственного кластера CNPG. При первом запуске PostgreSQL создаёт роли, схемы `iori_db_order` и `iori_openbao_lease`. Init-контейнер `iori-migrate` в Pod API применяет миграции после допуска WAL. Для этой последовательности достаточно общего релиза `iori`.

Проверку свидетельств создания объекта, регистрации и публикации выполняет Iori API. Функции доступа к этим данным разрешены логину `iori_api`. Членство в общей роли `iori_runtime` такого доступа не даёт. Контроллеры получают только назначенные им данные через внутренний API с проверкой клиентского сертификата, поколения и срока действия. При смене назначения подтверждение нужно получить заново.

В [описании регистрации базы](../../docs/deployment/openbao-bootstrap-calls.md#регистрация-пользовательской-базы) указаны методы API, участники и порядок повторной сверки. При задержке проверьте состояние `WALAdmission`, текущую сессию записи и результаты работы контроллеров.

Для чтения данных заказа `iori-proxy` запрашивает одноразовый доступ через `iori-api-projection:11443`. Сверку с Kubernetes и OpenBao перед входом и после входа выполняет `iori-infrastructure-controller` в Pod API. Чарт проецирует в него два отдельных JWT для чтения списка ключей и данных, публичный ключ D5 и цепочки доверия. Контроллер получает право на чтение только нужного клиентского сертификата заказа. Существующий контроллер обслуживает оба запроса. Профиль рассчитан на чистую установку. Смена ServiceAccount у старых неизменяемых привязок D5 на месте не поддерживается. [Права и диагностика](../../docs/deployment/kubernetes-readback.md#доступ-к-данным-заказа-postgresql)

### Прокси провайдеров

В одном релизе можно включить `registryOwner` для проверки образов Zot и `routeReference` для внешних маршрутов. При совместном запуске с прокси их `image` и `sourceRevision` должны совпадать. `iori-proxy` обслуживает `iori-registry-owner:443`. У контроллера `iori-route-reference` собственные Deployment, ServiceAccount, NetworkPolicy и Service. Если включён только `routeReference`, Helm создаёт один Deployment независимо от `proxy.enabled`.

```bash
helm install iori-proxy deploy/iori -n prt-iori --create-namespace --wait --skip-crds \
  -f "$IORI_PROXY_VALUES" --set proxy.enabled=true,postgresql.enabled=false,walAdmission.enabled=false
```

После установки убедитесь, что `iori-route-reference:443` ведёт только на Pod контроллера. Его ServiceAccount получает `get` на закреплённые HTTPRoute, Gateway, GatewayClass и Service. Прокси не получает этот токен или права на ресурсы маршрута. Контроллер обрабатывает адреса объектов в пределах срока запроса. Он заново сверяет UID и версии объектов для каждого решения. Отмена запроса прерывает чтение. [Проверка шаблона](tests/proxy.py)

## Админский Pod

В [профиле чистого Kind](#чистый-kind) включена [пользовательская консоль](#пользовательская-консоль-в-iori-admin-0). Роль `iori-admin-session` даёт `get` для `iori-admin-0` и `get/create` для `pods/portforward` с тем же именем. Пользователь подключается через `iori admin attach`. В этом профиле запрещено выполнение произвольных команд и получение операторских материалов через консоль.

### Отдельный профиль обслуживания без пользовательского туннеля

Включите `admin.enabled=true` в Helm-релизе API в `prt-iori`. Укажите `admin.image` по digest компонента `iori-admin`, его `admin.sourceRevision` и точную Kubernetes-группу операторов в `admin.operatorGroup`. Для чистой установки передайте в API JSON `maintenance.listen` с адресом `127.0.0.1:10443` и отдельным CA операторов в `clientCAFile`. Задайте `maintenance.operatorTrustDomain` как DNS-имя выделенного домена операторских сертификатов. После регистрации оператора выпустите ему клиентский сертификат с единственным URI `spiffe://<operatorTrustDomain>/iori/maintenance/users/<KanameUserID>`. Запрос предъявляет этот сертификат и личный прямой JWT основного OAuth-клиента Iori. Для закрытия намерения Kaname проверяет `v_closevaultintent` на нужном Environment. Добавьте DNS SAN `internal-gw.prt-envoy.svc.cluster.local` в сертификат API обслуживания.

Чарт использует существующий Envoy Gateway и создаёт для обслуживания `internal-gw` с ClusterIP. `TLSRoute` передаёт TLS-соединение в `iori-api-maintenance:10443`. API проверяет сертификат клиента и личный JWT Kaname. NetworkPolicy разрешают `iori-admin-0` обращаться к внутреннему шлюзу и DNS, а на порту обслуживания API допускают только прокси этого шлюза. Kubernetes-группа из `admin.operatorGroup` получает `pods/exec` для `iori-admin-0`.

Применяйте NetworkPolicy через сетевой плагин кластера. Создание и изменение Pod, сетевых политик и Gateway API в системных namespace `prt-iori` и `prt-envoy` доступны доверенным субъектам площадки. Группе операторов обслуживания достаточно доступа к именованному Pod и его `pods/exec`.

Аварийное закрытие намерения относится к [обслуживанию](../../docs/deployment/platform.md#закрыть-зависшее-намерение-vault). В приёмке чистого Kind оно не используется. Пользовательские операции выполняются через подключение к работающей консоли, без передачи закрытых ключей оператору.

### Пользовательская консоль в iori-admin-0

В объединённом профиле включены `admin.userScenarios.enabled` и `admin.enabled`. Консоль использует `projectGrants` на Auth Edge Kaname, три профиля входа и федерацию workload. Helm берёт ID контроллера из `platform.placement.initialWorkload.controllerId`, а ID читателя регистрации из установочного профиля Kaname. Эти публичные ID определяют адресатов выдач из консоли. Операции выполняются от имени вошедшего пользователя Kaname. [Профиль Auth Edge](../kind-mvp/prerequisites/kaname/README.md#браузерный-вход-через-envoy) · [Приёмка из Pod admin](../../docs/deployment/openbao-kind.md#приёмка-из-pod-admin)

В профиле Kind с `kindApplication.enabled=true` оператор площадки открывает локальный канал к консоли и к порту возврата из браузера. Пользователь работает через `iori admin attach` и браузер. Kubernetes-доступ остаётся у оператора. Чарт назначает группе `admin.operatorGroup` роль `iori-admin-session` с `get` для Pod `iori-admin-0` и `get` и `create` для его `pods/portforward`. Права `get` и `create` на `pods/exec` принадлежат роли `iori-admin-exec` в профиле без туннеля. Для Pod задано `automountServiceAccountToken: false`. [Встроенные настройки Kind](files/kind/helm-values.yaml) · [RBAC чарта](templates/admin.yaml#L313)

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

Нативный admission и admission запуска Pod используют один серверный сертификат. В объединённом профиле `Certificate/tls-iori-controller-admission-server` объявляет релиз `iori`. Для отдельного релиза контроллера заранее предоставьте этот сертификат в `prt-iori` через профиль `bao-certificates`. Cert-manager выпускает сертификат для `iori-controller-native-create.prt-iori.svc` и заполняет `caBundle` по аннотации `cert-manager.io/inject-ca-from` на обеих конфигурациях webhook. Kubernetes обновляет пару сертификат–ключ в проекции Secret при ротации.

Для отдельного релиза укажите точный CIDR адреса kube-apiserver в `assignmentController.nativeAdmission.apiServerCIDR`. В JSON слушатель `accountTemplate.installationWorkload.nativeAdmission.listen` принимает `address` (например, `:9444`), `certificateFile` со значением `/var/run/iori/controller/native-admission.crt` и `keyFile` со значением `/var/run/iori/controller/native-admission.key`. Kind заполняет эти параметры своим профилем. Kube-apiserver подключается стандартным HTTPS.

Перед включением прав проверьте на сервере разрешённое первое создание для подтверждённого Environment и запрет для неверного Project, неверного UID ServiceAccount с тем же именем, копии маркера и изменения или удаления чужого ресурса. Штатные обновления статуса Namespace и создание `default` ServiceAccount должны проходить.

Точный профиль Environment федеративного контроллера может задать `initialWorkloadSlot` с полями `targetId`, `clusterId`, `namespaceUid`, `serviceAccountUid`, `deploymentName`, `selectorLabels` и `dormantImage`. Укажите один установленный `workloads` target для одного компонента `worker` или `web` без маршрута и закрепите образ по digest. Контроллер ждёт принятую декларацию назначения поколения 1 и пишет намерение до создания Deployment с нулём реплик. После подтверждения UID он сохраняет квитанцию в PVC. Барьер продолжается после чтения этого же UID у закреплённого владельца. При неизвестном исходе CREATE штатный профиль удерживает попытку в журнале до доверенного доказательства.

Для Kind запрос CREATE идёт от `system:serviceaccount:prt-iori:iori-controller` с проекцией токена Pod. Площадка выдаёт этому субъекту `get` для точного Namespace `accountId` через ClusterRole и `get` для ServiceAccount `applicationId` и указанного Deployment через Role в этом Namespace. Та же Role даёт `create` на коллекцию `apps/deployments`. Допуск площадки в режиме Fail разрешает этому субъекту CREATE только точного зарезервированного имени, селектора и шаблона с нулём реплик, проверяет UID Namespace и ServiceAccount и защищает отметки создания. После CREATE шаблон и число реплик меняет только штатный владелец через ограждение Deployment. Селектор и ссылки владельца защищены на Deployment, ReplicaSet и Pod. Контроллер использует отдельный защищённый интерфейс владельца для барьера. [Граница resourceNames при CREATE](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)

### Отдельный релиз контроллера

Для первоначального запуска отдельного контроллера с пустым каталогом задайте `coldStart: true` в JSON-конфигурации контроллера. Оставьте `environments` и `projectTemplates` пустыми и опустите `proofs` и `stateDirectory`. Контроллер использует штатное удостоверение служебной учётной записи и закреплённый mTLS-профиль. Готовность установки зависит от действующего короткоживущего токена. Сверка назначений, PVC журнала и сигнал `targets.ready` доступны в профиле с точным допуском на Project или Environment.

```bash
helm install iori-controller deploy/iori -n prt-iori --create-namespace --wait --skip-crds \
  -f "$IORI_CONTROLLER_VALUES" \
  --set postgresql.enabled=false,walAdmission.enabled=false,assignmentController.enabled=true \
  --set-string walAdmission.profile=kind-single-node
```

Для допуска профиля проверьте вызов приватного API с выпущенным токеном, обновление токена при продолжении работы и восстановление обработки назначения с того же PVC.
