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

Последовательность ниже задаёт холодный профиль одного релиза Iori. Подготовьте доверенные значения площадки и точные ссылки на образы из одного проверенного пакета. Полный прогон команд на чистом Kind и путь от регистрации до Ready входят в приёмку.

Используйте Helm 4.2.4, kubeconfig нового Kind и его StorageClass `standard`. `install.sh fetch` загружает и проверяет закреплённые архивы до установки, `install.sh verify` проверяет готовый кэш. Эти команды не обращаются к Kubernetes. Для установки задайте `prereq` как абсолютный путь к этому каталогу и `cache` как абсолютный путь к проверенному кэшу.

В `PROJECTION_CERT_VALUES` передайте доверенный профиль установки проекции, четыре публичных сертификата, точный `installationId` и digest профиля. Для холодного профиля используйте `projectionCertificateAuth.closedBootstrap=true` и пустые массивы `subjects` и `groupIds`. Начальная сверка ACL-синхронизатора Iori читает их после запуска issuer Kaname. [Профиль регистрации субъектов](helm/openbao-d5-bootstrap/README.md#удостоверения-владельцев-проекции)

```bash
helm install cnpg "$cache/cloudnative-pg-0.30.0.tgz" -n prt-cnpg --create-namespace --wait -f "$prereq/cloudnative-pg.yaml"

helm install openbao-materials "$prereq/helm/provider-materials" -n prt-openbao --create-namespace --wait --set profile=openbao
helm install openbao-jwt-authority "$prereq/helm/openbao-jwt-bootstrap" -n prt-openbao --create-namespace --wait --set-file kanameCaPem="$KANAME_CA"
helm install openbao-d5-bootstrap "$prereq/helm/openbao-d5-bootstrap" -n prt-openbao --create-namespace --wait \
  -f "$PROJECTION_CERT_VALUES" --set projectionCertificateAuth.enabled=true,projectionCertificateAuth.closedBootstrap=true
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

Передайте в основной релиз [профиль iori-combined.yaml](iori-combined.yaml) и отдельный файл площадки `IORI_INSTALL_VALUES`. В файле площадки укажите digest образов и полную ревизию из того же пакета, API config JSON, транспортные ключи и CA, два OAuth-профиля и точные peer identity WAL, OpenBao и Zot. Для первой установки, которая примет назначения без повторной выкатки, подключите уже выданное техническое удостоверение контроллера и `accountTemplate.owners`. В API установите его точный профиль, разрешённый URI координатора, `platform.placement.initialWorkload` и ключи доказательств владельца. Оставьте Project, App и Environment вне установочных values. Helm проверяет готовность приватного обнаружения, включая первый успешный пустой обход. После штатных выдач в Kaname и `AssignController` с ожидаемым поколением `0` контроллер увидит Project с назначением `pending_barrier`. [Профиль контроллера и API](../../iori/README.md#контроллер-назначений)

Передайте публичный дескриптор Kaname из пакета и точную группу для доступа к `iori-admin-0`. Helm создаёт внутренние ключи предпосылок, курсоров, дайджестов Vault и общей CLI-сессии в неизменяемом API Secret. Опустите эти поля и файлы в значениях площадки. Общий ключ подписи тела Vault создаётся в отдельном Secret и монтируется только в API и прокси. Для этого профиля опустите `vaultRoute.bodyKeyBase64` и оба описания `bodyKeyId` и `bodyKeyFile`.

Для синтетической регистрации в Kind установите `kaname-mailbox` первым релизом в `prt-kaname` и укажите его SMTP endpoint в values Kaname. Для площадки с рабочей доставкой писем укажите её штатный релей. [Тестовый SMTPS и команды приёмки](helm/kaname-test-mailbox/README.md)

Для браузерного входа передайте в Kaname отдельный установочный `KANAME_LOGIN_EDGE_VALUES` из [профиля входа](helm/kaname-auth-edge/README.md). Он выделяет CA полосы входа. Фиксированный профиль Kind сохраняет `https://kaname.prt-kaname.svc.cluster.local:9096` как OAuth issuer. Браузер обращается с этим именем к локально проброшенному порту Envoy. Внутренние клиенты достигают нативного issuer через штатный DNS кластера. Для иной площадки закрепите одну внешнюю HTTPS-строку issuer в Kaname и OpenBao. Нативный порт Kaname обслуживает OAuth, а страницы регистрации и входа публикует `kaname-auth-edge`. Саморегистрация и вход доступны на страницах Kaname. Пользователь создаёт свою учётную запись через форму регистрации и подтверждает почту. Для дополнительной проверки чтения своих Account и Project через REST с машины оператора можно подключить интерактивного OAuth-клиента. [Чтение Account и Project](helm/kaname-auth-edge/README.md#чтение-своего-account-и-project)

В перечне машинных аудиторий сохраните точный `service` токена реестра `zot.prt-zot.svc.cluster.local`. Zot указывает эту строку в Docker challenge, а Kaname сверяет её с `kaname.authn.clientToken.allowedAudiences` при запуске.

В `KANAME_VALUES` передайте `authnMaterial.bootstrapSigner` как приватный ключ ECDSA P‑256 в PEM PKCS#8. Kaname подписывает им установочный допуск с алгоритмом ES256. В `authnMaterial.bootstrapPublicKeySHA256` укажите SHA-256 точных байтов публичного PEM. Этот отпечаток связывает допуск с публикацией модели. [Входы чарта Kaname](kaname/README.md)

```bash
KANAME_CLIENT_TOKEN_AUDIENCES='zot.prt-zot.svc.cluster.local,https://kaname.prt-kaname.svc.cluster.local:9096,https://iori-api.prt-iori.svc.cluster.local,https://iori-api-private.prt-iori.svc.cluster.local:9443,https://openbao.prt-openbao.svc.cluster.local:8200'

helm install iori-wal-record "$prereq/../../iori" -n prt-iori --create-namespace --wait \
  --set postgresql.enabled=false \
  --set-string walAdmission.profile=kind-single-node,walAdmission.ownerWorkload=iori-proxy

helm install iori-postgres "$prereq/../../iori" -n prt-iori --create-namespace --wait --skip-crds \
  -f "$prereq/iori-postgres.yaml" \
  --set databaseOrder.bootstrap=true \
  --set-string walAdmission.ownerWorkload=iori-proxy \
  --set-file "postgresql.walObservationSQL=$prereq/../../postgresql/wal-observation-functions.sql" \
  --set-file "postgresql.walGenesisSQL=$prereq/../../postgresql/wal-genesis.sql" \
  --set-file "postgresql.vaultRouteAttemptSQL=$IORI_BUNDLE/contracts/vault-route-attempts.sql" \
  --set-file "postgresql.vaultProjectionJournalSQL=$IORI_BUNDLE/contracts/vault-projection-journal.sql"

helm install kaname-mailbox "$prereq/helm/kaname-test-mailbox" -n prt-kaname --create-namespace --wait \
  --set enabled=true \
  --set-file "tls.certificate=$MAILBOX_PKI/mailbox.crt" \
  --set-file "tls.privateKey=$MAILBOX_PKI/mailbox.key" \
  --set-string "portForwardUser=$MAILBOX_READER"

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
  --set enabled=true,projectGrants.enabled=true \
  --set-string projectGrants.audience=https://kaname.prt-kaname.svc.cluster.local:9096,projectGrants.requiredAcr=2 \
  --set-string publicTLSSecret=kaname-edge-tls,kanameServerCAConfigMap=kaname-server-ca,loginClientTLSSecret=kaname-login-edge-client \
  --set-file "materials.publicTLS.certificate=$KANAME_EDGE_CERT" \
  --set-file "materials.publicTLS.privateKey=$KANAME_EDGE_KEY" \
  --set-file "materials.kanameServerCA=$KANAME_CA" \
  --set-file "materials.loginClientTLS.certificate=$KANAME_LOGIN_CLIENT_CERT" \
  --set-file "materials.loginClientTLS.privateKey=$KANAME_LOGIN_CLIENT_KEY"

helm install iori-controller-seed "$prereq/helm/kaname-controller-enrollment" -n prt-iori --create-namespace --wait \
  -f "$CONTROLLER_SCOPE_VALUES" --set-string phase=seed

helm install iori-controller-enrollment "$prereq/helm/kaname-controller-enrollment" -n prt-iori --create-namespace --wait \
  -f "$CONTROLLER_SCOPE_VALUES" -f "$CONTROLLER_ENROLLMENT_VALUES" \
  --set-string phase=prepare,seedReleaseName=iori-controller-seed

helm install iori "$prereq/../../iori" -n prt-iori --create-namespace --wait --skip-crds --timeout=15m \
  -f "$prereq/iori-combined.yaml" -f "$IORI_INSTALL_VALUES" \
  --set-string "walOwner.kubernetes.apiServerIP=$IORI_KUBE_API_IP" \
  --set-string assignmentController.enrollmentRelease=iori-controller-enrollment
```

Архив `kaname-installation-0.1.6.tgz` собран из закреплённого дерева Kaname `5f65479bad8190bcb8323d01e03879434aa99f6f`. Его SHA-256 `db413d74aa8ec18d93fe1e0641fd17df6fdc18f34ed89a2b5b2ffd91ec2c4dc7`. Архив входит в проверяемую опись поставки Iori. Миграция PostgreSQL запускается как нативный sidecar в Pod Kaname и должна завершиться до старта API. Для этого профиля используйте Kubernetes 1.33 или новее. В `KANAME_VALUES` передайте полный OCI reference по digest из доступного узлам доверенного реестра. Укажите `kaname.authn.trustDomain` из SPIFFE URI клиентского сертификата собственного REST-фронта. Для URI `spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname` значение — `kaname.local`. [Профиль читателя регистрации](kaname/README.md#профиль-читателя-регистрации)

Для выпуска удостоверения контроллера подготовьте два файла values из [инструкции регистрации](helm/kaname-controller-enrollment/README.md). Используйте техническую учётную запись площадки, точный делегированный допуск и образ контроллера того же кандидата. Подготовительные релизы создают материалы, а init рабочего Pod выпускает ключ. Профиль `runtime.emptyControllerCatalog: true` сохраняет пустой каталог API при старте. Подключение нового Project требует живой нативной выдачи области.

В values укажите точный образ Kaname в `api.kanamePublicationImage`. Публикацию выполняет init Pod Kaname, а Helm связывает конфигурацию API с его готовым Deployment и неизменяемой квитанцией. WAL init выполняется в Pod прокси. Миграция PostgreSQL и регистрация двух разных OAuth-клиентов проходят в init-контейнерах Pod API. В конфигурации проекции передайте явный пустой массив `vaultProjectionAuthority.projects: []` и отдельные материалы читателя и синхронизатора. [Вход и PostgreSQL](../../iori/README.md) · [Холодный запуск ACL](helm/openbao-d5-bootstrap/README.md#старт-без-зарегистрированных-субъектов)

### Приёмка после последнего Helm install

Проверьте один кластер PostgreSQL `iori-postgres` с двумя Ready экземплярами и опубликованный `WALAdmission`. В `prt-iori` сверяйте `iori-api`, `iori-controller`, `iori-acl-controller`, `iori-proxy` и `iori-admin-0`. Затем выполните самостоятельную регистрацию через Kaname, выдачу ограниченного доступа к своему Project, вход через CLI и маршрут до Ready по [матрице приёмки](../../../docs/product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны). Прямые обращения к зависимостям используйте только для проверок.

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
