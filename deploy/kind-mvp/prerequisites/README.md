# Зависимости Iori для Kind MVP

Сначала установите Helm-релизы инфраструктуры, затем базы, Kaname и Iori. Чарты и SHA-256 их архивов перечислены в [artifacts.tsv](artifacts.tsv). Образы закреплены в values по digest.

| Релиз | Namespace | Upstream chart | Версия приложения |
| --- | --- | --- | --- |
| `cnpg` | `prt-cnpg` | `cloudnative-pg` 0.30.0 | CloudNativePG 1.31.0 |
| `openbao` | `prt-openbao` | `openbao` 0.30.8 | OpenBao 2.7.3 |
| `zot` | `prt-zot` | `zot` 0.1.124 | Zot v2.1.20 |
| `envoy` | `prt-envoy` | `gateway-helm` v1.10.1 | Envoy Gateway v1.10.1 |
| `iori-victoria-operator` | `prt-observability` | `victoria-metrics-operator` 0.69.0 | VictoriaMetrics Operator v0.76.0 |
| `iori-kyverno` | `prt-kyverno` | `kyverno` 3.10.0 | Kyverno v1.20.0 |

Zot chart по умолчанию указывает v2.1.21. В профиле закреплён проверенный образ v2.1.20 для Linux amd64. Envoy Gateway использует Gateway API Standard v1.6.1 и собственные CRD релиза v1.10.1. OCI manifest чарта Envoy Gateway имеет digest `sha256:5f9c690878489c3560d841a73a9d1228ed6616bbb4e40844aee9a853e0fdee9a`. Скрипт сверяет SHA-256 полученного архивного слоя.

[CloudNativePG Helm](https://github.com/cloudnative-pg/charts) · [OpenBao Helm](https://openbao.org/docs/platform/k8s/helm/run/) · [Zot Helm](https://github.com/project-zot/helm-charts) · [Envoy Gateway Helm](https://gateway.envoyproxy.io/v1.10/install/install-helm/) · [VictoriaMetrics Operator Helm](https://docs.victoriametrics.com/helm/victoria-metrics-operator/) · [Kyverno Helm](https://github.com/kyverno/kyverno/tree/main/charts/kyverno)

## Чистый Kind

Команды ниже поднимают инфраструктуру, базы, Kaname, порталы и WAL. Для установки API и рабочего контроллера дополнительно требуется зарегистрированный Project и допуск провижионера.

Используйте Helm 4.2.4, kubeconfig нового Kind и его StorageClass `standard`. `install.sh fetch` загружает и проверяет закреплённые архивы до установки, `install.sh verify` проверяет готовый кэш. Эти команды не обращаются к Kubernetes. Для установки задайте `prereq` как абсолютный путь к этому каталогу и `cache` как абсолютный путь к проверенному кэшу.

В `PROJECTION_CERT_VALUES` передайте доверенный профиль установки проекции, четыре публичных сертификата и точные исходные `sub` субъектов Kaname выбранной области приёмки. OpenBao создаёт UUID привязок при первом запуске на новом PVC. Начальная сверка ACL-синхронизатора Iori читает их после запуска issuer Kaname. [Профиль регистрации субъектов](helm/openbao-d5-bootstrap/README.md#удостоверения-владельцев-проекции)

```bash
helm install cnpg "$cache/cloudnative-pg-0.30.0.tgz" -n prt-cnpg --create-namespace --wait -f "$prereq/cloudnative-pg.yaml"

helm install openbao-materials "$prereq/helm/provider-materials" -n prt-openbao --create-namespace --wait --set profile=openbao
helm install openbao-jwt-authority "$prereq/helm/openbao-jwt-bootstrap" -n prt-openbao --create-namespace --wait --set-file kanameCaPem="$KANAME_CA"
helm install openbao-d5-bootstrap "$prereq/helm/openbao-d5-bootstrap" -n prt-openbao --create-namespace --wait \
  -f "$PROJECTION_CERT_VALUES"
helm install openbao "$cache/openbao-0.30.8.tgz" -n prt-openbao --create-namespace --wait \
  -f "$prereq/openbao.yaml" -f "$prereq/openbao-kind.yaml" \
  -f "$prereq/helm/openbao-d5-bootstrap/openbao-values.yaml"

helm install zot-materials "$prereq/helm/provider-materials" -n prt-zot --create-namespace --wait --set profile=zot
helm install zot "$cache/zot-0.1.124.tgz" -n prt-zot --create-namespace --wait -f "$prereq/zot.yaml"

helm install gateway-api-crds "$prereq/helm/gateway-api-crds-1.6.1.tgz" -n prt-envoy --create-namespace --wait
helm install envoy-crds "$prereq/helm/envoy-crds-1.10.1.tgz" -n prt-envoy --create-namespace --wait
helm install envoy-materials "$prereq/helm/provider-materials" -n prt-envoy --create-namespace --wait --set profile=envoy
helm install envoy "$cache/gateway-helm-v1.10.1.tgz" -n prt-envoy --create-namespace --wait --no-hooks \
  -f "$prereq/envoy-gateway.yaml" \
  --set topologyInjector.enabled=false,config.envoyGateway.provider.kubernetes.proxyTopologyInjector.disabled=true
helm install envoy-class "$prereq/helm/envoy-class" -n prt-envoy --create-namespace --wait

helm install iori-victoria-operator "$cache/victoria-metrics-operator-0.69.0.tgz" -n prt-observability --create-namespace --wait -f "$prereq/victoria-operator.yaml"
helm install iori-observability "$prereq/../../observability" -n prt-observability --create-namespace --wait -f "$prereq/observability.yaml" --set-string clusterId="$IORI_CLUSTER_ID"

helm install iori-kyverno-rbac "$prereq/helm/kyverno-admission-rbac" -n prt-kyverno --create-namespace --wait
helm install iori-kyverno "$cache/kyverno-3.10.0.tgz" -n prt-kyverno --create-namespace --wait \
  -f "$prereq/kyverno.yaml" --set crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false
```

Для одноузлового Kind чарт `envoy-materials` доставляет TLS для управляющих соединений и ключ OIDC. У Kyverno профиль чистой установки отключает перенос существующих CRD и проверку прежних политик. Применяйте эту последовательность к пустому кластеру. [Материалы Envoy Gateway](helm/provider-materials/README.md)

Укажите `gatewayClassName: envoy` в values прикладных маршрутов. OpenBao на Kind использует ключ автозапечатывания из отдельного Secret и декларативную инициализацию. Для приёмки проверьте `initialized=true` и `sealed=false` по HTTPS с доверенным CA. В Zot анонимный запрос к `/v2/` получает 401. Reader и publisher работают с префиксом `iori/**`. Kyverno использует отдельный [Helm-релиз RBAC](helm/kyverno-admission-rbac/README.md).

После инфраструктуры установите закрытый `WALAdmission` и PostgreSQL Iori, затем Kaname с собственной базой CNPG. Helm закрепляет UID и `resourceVersion` закрытого допуска в неизменяемом `iori-wal-genesis-intake` при установке базы. Отдельную проверку исходной записи при необходимости выполните с машины оператора. Версия установленного Kaname и descriptor Iori должны соответствовать одному пину. `$KANAME_CA` из первого этапа содержит публичный CA внутреннего HTTPS-сервиса Kaname, к которому обращается OpenBao. Для браузерного фронта Envoy используется его публичный корень. Укажите его до запуска OpenBao, поскольку `initialize` выполняется на новом хранилище один раз. [Проверка WALAdmission](../../iori/README.md#начальный-допуск-wal) · [Входы Kaname](kaname/README.md) · [JWT OpenBao](helm/openbao-jwt-bootstrap/README.md)

Для `KANAME_CLIENT_TOKEN_AUDIENCES` укажите разделённые запятыми аудитории Zot, нативного issuer Kaname, публичного и приватного API Iori и OpenBao. В Kind OpenBao принимает `https://openbao.prt-openbao.svc.cluster.local:8200`, а приватный API использует `https://iori-api-private.prt-iori.svc.cluster.local:9443`. Срок нативного клиентского токена в этом профиле — 15 минут. Сохраните аудитории остальных разрешённых сервисов площадки.

В `IORI_BUNDLE` укажите абсолютный путь к проверенному пакету Iori с каталогом `contracts`. Укажите `KANAME_CATALOG` и `KANAME_INSTALLATION` на `contracts/kaname-catalog.iam.yaml` и `contracts/kaname-installation.iam.yaml`. При установке из исходного Git-дерева той же ревизии их пути — `deploy/kaname/iori.iam.yaml` и `deploy/kaname/iori-installation.iam.yaml`.

В Kind профиль `iori-postgres` создаёт один кластер CNPG с двумя экземплярами для проверки физической репликации. Их роли меняются при переключении primary и видны в метках CNPG. Адрес записи `iori-postgres-rw` следует за текущим primary.

```bash
kubectl -n prt-iori get pods -l cnpg.io/cluster=iori-postgres -L cnpg.io/instanceRole
kubectl -n prt-iori get clusters.postgresql.cnpg.io iori-postgres
```

Передайте в `IORI_PORTAL_VALUES` и `IORI_VAULT_PORTAL_VALUES` образы, origins, точные TLS и IAM-параметры двух рабочих порталов. У каждого релиза свои имя OAuth-клиента, установочные TLS-листы и Secret для квитанции. [Вход и регистрация клиентов](../../iori/README.md#портал-входа)

Для синтетической регистрации в Kind установите `kaname-mailbox` первым релизом в `prt-kaname` и укажите его SMTP endpoint в values Kaname. Для площадки с рабочей доставкой писем укажите её штатный релей. [Тестовый SMTPS и команды приёмки](helm/kaname-test-mailbox/README.md)

Для браузерного входа передайте в Kaname отдельный установочный `KANAME_LOGIN_EDGE_VALUES` из [профиля входа](helm/kaname-auth-edge/README.md). Он выделяет CA полосы входа. Фиксированный профиль Kind сохраняет `https://kaname.prt-kaname.svc.cluster.local:9096` как OAuth issuer. Браузер обращается с этим именем к локально проброшенному порту Envoy. Внутренние клиенты достигают нативного issuer через штатный DNS кластера. Для иной площадки закрепите одну внешнюю HTTPS-строку issuer в Kaname и OpenBao. Нативный порт Kaname обслуживает OAuth, а страницы регистрации и входа публикует `kaname-auth-edge`. Саморегистрация и вход доступны на страницах Kaname. Пользователь создаёт свою учётную запись через форму регистрации и подтверждает почту. Для дополнительной проверки чтения своих Account и Project через REST с машины оператора можно подключить интерактивного OAuth-клиента. [Чтение Account и Project](helm/kaname-auth-edge/README.md#чтение-своего-account-и-project)

В перечне машинных аудиторий сохраните точный `service` токена реестра `zot.prt-zot.svc.cluster.local`. Zot указывает эту строку в Docker challenge, а Kaname сверяет её с `kaname.authn.clientToken.allowedAudiences` при запуске.

В `KANAME_VALUES` передайте `authnMaterial.bootstrapSigner` как приватный ключ ECDSA P‑256 в PEM PKCS#8. Kaname подписывает им установочный допуск с алгоритмом ES256. В `authnMaterial.bootstrapPublicKeySHA256` укажите SHA-256 точных байтов публичного PEM. Этот отпечаток связывает допуск с публикацией модели. [Входы чарта Kaname](kaname/README.md)

```bash
KANAME_CLIENT_TOKEN_AUDIENCES='zot.prt-zot.svc.cluster.local,https://kaname.prt-kaname.svc.cluster.local:9096,https://iori-api.prt-iori.svc.cluster.local,https://iori-api-private.prt-iori.svc.cluster.local:9443,https://openbao.prt-openbao.svc.cluster.local:8200'

helm install iori-wal-record "$prereq/../../iori" -n prt-iori --create-namespace --wait \
  --set postgresql.enabled=false \
  --set-string walAdmission.profile=kind-single-node

helm install iori-postgres "$prereq/../../iori" -n prt-iori --create-namespace --wait --skip-crds \
  -f "$prereq/iori-postgres.yaml" \
  --set databaseOrder.bootstrap=true \
  --set-file "postgresql.walObservationSQL=$prereq/../../postgresql/wal-observation-functions.sql" \
  --set-file "postgresql.walGenesisSQL=$prereq/../../postgresql/wal-genesis.sql" \
  --set-file "postgresql.vaultRouteAttemptSQL=$IORI_BUNDLE/contracts/vault-route-attempts.sql" \
  --set-file "postgresql.vaultProjectionJournalSQL=$IORI_BUNDLE/contracts/vault-projection-journal.sql"

helm install kaname "$prereq/helm/kaname-installation-0.1.6.tgz" \
  -n prt-kaname --create-namespace --wait --timeout=12m \
  -f "$KANAME_VALUES" -f "$KANAME_LOGIN_EDGE_VALUES" \
  --set-literal "kaname.authn.clientToken.allowedAudiences=$KANAME_CLIENT_TOKEN_AUDIENCES" \
  --set-string kaname.authn.clientToken.tokenTtl=15m \
  --set-string "kaname.env.KANAME_INTERACTIVE_CLIENT_AUDIENCE=$IORI_PUBLIC_OAUTH_AUDIENCE" \
  --set-string 'kaname.authn.interactiveClient.allowedAudiences[0]=https://openbao.prt-openbao.svc.cluster.local:8200' \
  --set-string 'kaname.authn.interactiveClient.allowedAudiences[1]=https://kaname.prt-kaname.svc.cluster.local:9096' \
  --set-file "publication.manifests.iori\.iam\.yaml=$KANAME_CATALOG" \
  --set-file "publication.manifests.iori-installation\.iam\.yaml=$KANAME_INSTALLATION"

helm install kaname-auth-edge "$prereq/helm/kaname-auth-edge" -n prt-kaname --create-namespace --wait \
  --set enabled=true,catalogReadsEnabled=true \
  --set-string publicTLSSecret=kaname-edge-tls,kanameServerCAConfigMap=kaname-server-ca,loginClientTLSSecret=kaname-login-edge-client \
  --set-file "materials.publicTLS.certificate=$KANAME_EDGE_CERT" \
  --set-file "materials.publicTLS.privateKey=$KANAME_EDGE_KEY" \
  --set-file "materials.kanameServerCA=$KANAME_CA" \
  --set-file "materials.loginClientTLS.certificate=$KANAME_LOGIN_CLIENT_CERT" \
  --set-file "materials.loginClientTLS.privateKey=$KANAME_LOGIN_CLIENT_KEY"

helm install iori-portal "$prereq/../../iori" -n prt-iori --create-namespace --wait --skip-crds \
  -f "$IORI_PORTAL_VALUES" \
  --set api.enabled=false,postgresql.enabled=false,walAdmission.enabled=false,portal.enabled=true \
  --set-string "portal.kaname.audience=$IORI_PUBLIC_OAUTH_AUDIENCE"

helm install iori-vault-portal "$prereq/../../iori" -n prt-iori --create-namespace --wait --skip-crds \
  -f "$IORI_VAULT_PORTAL_VALUES" \
  --set api.enabled=false,postgresql.enabled=false,walAdmission.enabled=false,portal.enabled=true,portal.loginOnly=true \
  --set-string portal.kaname.audience=https://openbao.prt-openbao.svc.cluster.local:8200

helm install iori-wal-owner "$prereq/../../iori" -n prt-iori --create-namespace --wait --skip-crds \
  -f "$IORI_WAL_OWNER_VALUES" \
  --set api.enabled=false,postgresql.enabled=false,walAdmission.enabled=false,walOwner.enabled=true \
  --set-string walAdmission.profile=kind-single-node \
  --set-string "walOwner.image=$IORI_WAL_OWNER_IMAGE" \
  --set-string "walOwner.kubernetes.apiServerIP=$IORI_KUBE_API_IP"
```

Архив `kaname-installation-0.1.6.tgz` собран из закреплённого дерева Kaname `5f65479bad8190bcb8323d01e03879434aa99f6f`. Его SHA-256 `db413d74aa8ec18d93fe1e0641fd17df6fdc18f34ed89a2b5b2ffd91ec2c4dc7`. Архив входит в проверяемую опись поставки Iori. Миграция PostgreSQL запускается как нативный sidecar в Pod Kaname и должна завершиться до старта API. Для этого профиля используйте Kubernetes 1.33 или новее. В `KANAME_VALUES` передайте полный OCI reference по digest из доступного узлам доверенного реестра. Укажите `kaname.authn.trustDomain` из SPIFFE URI клиентского сертификата собственного REST-фронта. Для URI `spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname` значение — `kaname.local`. [Профиль читателя регистрации](kaname/README.md#профиль-читателя-регистрации)

Передайте в `IORI_WAL_OWNER_VALUES` ревизию образа, TLS-материалы и разрешённые удостоверения вызывающих компонентов. Передайте в основной релиз тот же профиль `walOwner`, включая точный digest, ревизию и удостоверения вызывающих компонентов.

Установите Iori в `prt-iori` по его чарту. Передайте тот же закреплённый образ Kaname в `api.kanamePublicationImage`. Модель публикуют init-контейнеры Pod Kaname. Helm сверяет неизменяемую квитанцию с готовым Deployment того же Helm-релиза, точным образом и отпечатком поставки. Редакция модели и оба digest поступают в конфигурацию API через Helm. Для этого профиля задайте `api.database.kindGenesis=true` и `walAdmission.profile=kind-single-node`. `WALAdmission` хранит допуск, а CNPG управляет физической репликацией. JWT-роль OpenBao после установки имеет пустой список KV-политик. Проверка доступа к значениям проходит через Iori с актуальной проверкой полномочий Kaname и действующей ACL. Victoria размещает `VLSingle` и `VMSingle` в `prt-observability`. Привязки маршрутов и контейнеров определяют сбор и разрешённую область чтения. [Установка Iori](../../iori/README.md) · [Допуск WAL](../../postgresql/wal-admission-mvp.md) · [Наблюдаемость](../../observability/README.md)

Журнал проекции устанавливается при инициализации `iori-postgres`. Для читателя доказательств и провижионера созданы отдельные неизменяемые Secret `iori-vault-projection-proof-connection` и `iori-vault-projection-reconcile-connection` с ключом `dsn`. PostgreSQL выдаёт читателю право чтения подтверждённой ревизии, а провижионеру также право открытия и завершения записи. Для доступа к WAL передайте отдельные `uri` и `spkiSha256` в `walOwner.allowedCallers.projectionProof` и `walOwner.allowedCallers.projectionReconciler`. SPIFFE URI оканчиваются на `/ns/prt-iori/sa/iori-vault-projection-proof` и `/ns/prt-iori/sa/iori-vault-projection-reconcile`.

Передайте в основной релиз `portal.enabled=true`, `portal.externalRelease=iori-portal` и публичный профиль этого портала. Для Kind используйте `IORI_PUBLIC_OAUTH_AUDIENCE=https://iori-api.prt-iori.svc.cluster.local`. API проверяет квитанции обоих OAuth-клиентов из рабочих Helm-релизов и получает нужные идентификаторы. [Настройка CLI и порталов](../../iori/README.md#портал-входа)

Для установки контроллера на уже выданном Project подготовьте точную служебную учётку Kaname, делегированное удостоверение выпуска и отдельный mTLS-профиль. Установите `iori-controller-seed`, подготовительный `iori-controller-enrollment` с `phase=prepare` и рабочий `iori-controller`. Выпуск ключа проходит в init работающего контроллера. Передайте API публичную проекцию подтверждённой квитанции. Для нового стенда без выданных проектов доступен профиль `runtime.emptyControllerCatalog: true`, который оставляет приватный допуск закрытым. Подключение контроллера к Project, созданному после установки, ещё требует штатного назначения области. [Регистрация контроллера](helm/kaname-controller-enrollment/README.md) · [Профиль Helm контроллера](../../iori/README.md#контроллер-назначений)

Первый запуск OpenBao объявляет отдельные пустые mount для KV v2 и certificate auth. Провижионер привязывает к ним роли и точные пути после принятия действительного заказа. [Начальные mount D5](helm/openbao-d5-bootstrap/README.md)

## Текущий Kind с действующими провайдерами

`eg` и `iori-victoria-operator` уже имеют Helm-релизы. Перед переносом сверяйте владельцев исходных OpenBao, Zot и CNPG. Для текущего стенда пользуйтесь существующими TLS endpoints и данными до согласованного переключения. Штатное добавление недостающего Kyverno выполняется отдельно из того же закреплённого архива.

**OpenBao.** Новый upstream StatefulSet по умолчанию создаёт `data-openbao-0`. Вариант переноса [openbao-existing-pvc.yaml](migration/openbao-existing-pvc.yaml) рендерит отдельный StatefulSet `openbao-pvc` с существующим `PVC/openbao-data`, прежней точкой `/bao/data`, UID/GID 10001 и прежним `Secret/openbao-tls`. Метки нового Pod соответствуют существующему `Service/openbao`, а имя порта остаётся `https`. До переключения подтвердите восстановление зашифрованной копии PebbleDB и журнала с сохранёнными разрешениями. При штатном переключении остановите старый writer и дождитесь удаления его Pod, только затем разрешите новому монтировать PVC. Проверьте распечатывание существующего хранилища, TLS, чтение контрольного секрета без вывода его значения и запись аудита. Для возврата сначала остановите новый writer и дождитесь удаления его Pod, затем поднимите прежний Deployment и штатно распечатайте хранилище.

**Zot.** Новый upstream StatefulSet по умолчанию создаёт `zot-data-zot-0`. Вариант переноса [zot-existing-pvc.yaml](migration/zot-existing-pvc.yaml) использует существующий `PVC/zot-data` в `/var/lib/registry`, прежние TLS и htpasswd Secrets и прежний selector существующего `Service/zot`. Chart объявляет порт контейнера с именем `zot`, а действующий Service использует имя `https`. До переключения подтвердите числовой `targetPort: 5000` и живые endpoints старого Pod. Создайте восстанавливаемую копию OCI-хранилища, остановите старый writer и дождитесь удаления его Pod. После запуска нового проверьте, что TLS, проверка ACL и чтение по известному digest сохранились. При возврате остановите новый writer до запуска прежнего. Single-node `ReadWriteOnce` допускает два Pod на одном узле, поэтому эксклюзивность обеспечивайте последовательностью переключения.

Для проверки отрисовки вариантов переноса используйте закреплённые архивы и по два файла values.

```bash
helm template openbao-pvc "$cache/openbao-0.30.8.tgz" -n iory-system \
  -f "$prereq/openbao.yaml" -f "$prereq/migration/openbao-existing-pvc.yaml"
helm template zot-pvc "$cache/zot-0.1.124.tgz" -n iory-system \
  -f "$prereq/zot.yaml" -f "$prereq/migration/zot-existing-pvc.yaml"
```

**CloudNativePG.** В исходном выпуске и в официальном chart совпадают схемы всех 11 CRD. Имена Deployment и Service совпадают. Chart добавляет `app.kubernetes.io/instance: cnpg` в неизменяемый Deployment selector, меняет selector Service и ServiceAccount. Два новых webhook имеют суффикс namespace, политику `Fail` и селектор только `iory-system`. Одних Helm ownership-аннотаций для перехода недостаточно. Сохраните текущий оператор и рабочие PostgreSQL. Для отдельного согласованного окна сначала проверьте `crds.create=false` и сохранение UID CRD и кластеров. Отрепетируйте последовательную смену единственного активного reconciler, явную смену Service selector и передачу webhook TLS и endpoint с остановленными административными записями CNPG. Готовность требует действующего Fail admission и валидного TLS до открытия записей, неизменных PVC и проверенного подключения к существующим PostgreSQL. [CloudNativePG 1.31 installation](https://cloudnative-pg.io/docs/1.31/installation_upgrade/)
