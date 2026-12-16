# Зависимости Iori для Kind MVP

**Для установки с OpenBao используйте [проверенную последовательность базовых релизов](../../../docs/deployment/openbao-kind.md).** На одном чистом Kind проверены системные службы, выдача сертификатов и первый цикл KV. Следующие разделы описывают также прежний профиль со входными секретами и внешними этапами подготовки. Он несовместим с правилами нового стенда. Его команды нельзя добавлять к проверенному прогону. [Границы ответственности и незакрытые проверки](../../../docs/product/production/openbao-platform.md) · [Закреплённые архивы и SHA-256](artifacts.tsv)

| Релиз | Namespace | Upstream chart | Версия приложения |
| --- | --- | --- | --- |
| `cnpg` | `prt-cnpg` | `cloudnative-pg` 0.30.0 | CloudNativePG 1.31.0 |
| `openbao` | `prt-openbao` | `openbao` 0.30.8 | OpenBao 2.7.3 |
| `zot` | `prt-zot` | `zot` 0.1.124 | Zot v2.1.24 |
| `envoy` | `prt-envoy` | `gateway-helm` v1.10.1 | Envoy Gateway v1.10.1 |
| `iori-victoria-operator` | `prt-observability` | `victoria-metrics-operator` 0.69.0 | VictoriaMetrics Operator v0.76.0 |
| `iori-kyverno` | `prt-kyverno` | `kyverno` 3.10.0 | Kyverno v1.20.0 |

Zot chart по умолчанию указывает v2.1.21. В профиле закреплён образ v2.1.24 для Linux amd64 по digest из официального пакета. Envoy Gateway использует Gateway API Standard v1.6.1 и собственные CRD релиза v1.10.1. OCI manifest чарта Envoy Gateway имеет digest `sha256:5f9c690878489c3560d841a73a9d1228ed6616bbb4e40844aee9a853e0fdee9a`. Скрипт сверяет SHA-256 полученного архивного слоя. [Образы Zot для Linux amd64](https://github.com/project-zot/zot/pkgs/container/zot-linux-amd64/versions)

[CloudNativePG Helm](https://github.com/cloudnative-pg/charts) · [OpenBao Helm](https://openbao.org/docs/platform/k8s/helm/run/) · [Zot Helm](https://github.com/project-zot/helm-charts) · [Envoy Gateway Helm](https://gateway.envoyproxy.io/v1.10/install/install-helm/) · [VictoriaMetrics Operator Helm](https://docs.victoriametrics.com/helm/victoria-metrics-operator/) · [Kyverno Helm](https://github.com/kyverno/kyverno/tree/main/charts/kyverno)

Для закрытого OCI с токенами ServiceAccount добавьте [opt-in профиль Zot](zot-workload-identity.md) к штатному релизу `zot`.

## Чистый Kind

Последовательность ниже задаёт холодный профиль одного релиза Iori. Подготовьте доверенные значения площадки и точные ссылки на образы из одного проверенного пакета. Полный прогон команд на чистом Kind и путь от регистрации до Ready входят в приёмку.

Используйте Helm 4.2.4, kubeconfig нового Kind и его StorageClass `standard`. `install.sh fetch` загружает и проверяет закреплённые архивы до установки, `install.sh verify` проверяет готовый кэш. Эти команды не обращаются к Kubernetes. Для установки задайте `prereq` как абсолютный путь к этому каталогу и `cache` как абсолютный путь к проверенному кэшу.

### mTLS для первого создания ресурсов Kubernetes

Для профиля `accountTemplate.installationWorkload.nativeAdmission` настройте клиент webhook при создании самого Kind. Подготовьте отдельный клиентский сертификат kube-apiserver с `clientAuth` и точным URI, который укажете в `callerUri`. Смонтируйте каталог с конфигурацией и клиентской парой только для чтения через `extraMounts` в Kind и `apiServer.extraVolumes` в kubeadm. Helm установит один внутренний Service контроллера и правила admission. [Конфигурация Kind](https://kind.sigs.k8s.io/docs/user/configuration/#extra-mounts) · [Настройка kubeadm](https://kubernetes.io/docs/reference/config-api/kubeadm-config.v1beta4/#controlplanecomponent)

В `kubeadmConfigPatches` control-plane добавьте следующий фрагмент `ClusterConfiguration` и смонтируйте подготовленный каталог из машины в узел Kind по пути `/etc/kubernetes/iori-admission`.

```yaml
apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
apiServer:
  extraArgs:
    - name: admission-control-config-file
      value: /etc/kubernetes/iori-admission/admission.yaml
  extraVolumes:
    - name: iori-admission
      hostPath: /etc/kubernetes/iori-admission
      mountPath: /etc/kubernetes/iori-admission
      readOnly: true
      pathType: Directory
```

В `admission.yaml` настройте одну клиентскую пару для `MutatingAdmissionWebhook` и `ValidatingAdmissionWebhook`. Для уже установленной AdmissionConfiguration добавьте эту пару в настройки обоих плагинов. [Аутентификация kube-apiserver](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#authenticate-api-servers)

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
  - name: MutatingAdmissionWebhook
    configuration:
      apiVersion: apiserver.config.k8s.io/v1
      kind: WebhookAdmissionConfiguration
      kubeConfigFile: /etc/kubernetes/iori-admission/webhook.kubeconfig
  - name: ValidatingAdmissionWebhook
    configuration:
      apiVersion: apiserver.config.k8s.io/v1
      kind: WebhookAdmissionConfiguration
      kubeConfigFile: /etc/kubernetes/iori-admission/webhook.kubeconfig
```

В `webhook.kubeconfig` закрепите пару только за DNS-именем внутреннего Service. Серверный сертификат Iori должен содержать это имя в DNS SAN. В Helm укажите выпустивший его CA через `assignmentController.nativeAdmission.caBundleFile`, а CA сертификата kube-apiserver через `nativeAdmission.listen.clientCAFile`. Для входящего NetworkPolicy задайте точный адрес kube-apiserver в `assignmentController.nativeAdmission.apiServerCIDR`. [Идентификация Service и TLS](https://v1-35.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#service-reference)

```yaml
apiVersion: v1
kind: Config
users:
  - name: iori-controller-native-create.prt-iori.svc
    user:
      client-certificate: /etc/kubernetes/iori-admission/client.crt
      client-key: /etc/kubernetes/iori-admission/client.key
```

Этот профиль даёт ServiceAccount `prt-iori/iori-controller` доступ `get` и `create` к Namespace, ServiceAccount и Deployment, а также `patch` основного ресурса Deployment. Admission принимает вызовы kube-apiserver через один внутренний Service. CREATE проверяет сохранённое намерение, назначение Iori и UID родителей, а также попытки других Kubernetes-субъектов занять имена Account, App и Environment. UPDATE проверяет подготовленное изменение Deployment, его UID и `resourceVersion` для запросов контроллера и всех изменений канонического Deployment в namespace аккаунта. Попытка изменить его через `/scale` получает отказ. Для обычных записей Kubernetes в `deployments/status` действует штатный путь. При включённом `localPlan.preparation` тот же Service принимает запросы на инъекцию и проверку Pod в namespace аккаунтов. Обработчики используют утверждённый план и точечное чтение ReplicaSet. Для приёмки проверьте штатный PATCH, отказ для неподготовленного PATCH и `/scale`, отказ без клиентского сертификата kube-apiserver, запрос контроллера в системный namespace, столкновение имён и создание системного `default` ServiceAccount. [Ограничения имён в RBAC](https://v1-36.docs.kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources) · [Условия отбора webhook](https://v1-36.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#matching-requests-matchconditions)

### Pull образов приложения по идентичности Pod

Для профиля приватного OCI подключите стандартный exec provider kubelet при
создании Kind. Из проверенного пакета возьмите `bin/iori`. Поместите его и
конфигурацию provider в один каталог площадки и смонтируйте этот каталог
`extraMounts` только для чтения в `/etc/kubernetes/iori-registry`.

Профиль Zot закрепляет ClusterIP `10.96.0.50` в стандартной сервисной сети
Kind. До создания Kind настройте разрешение
`zot.prt-zot.svc.cluster.local` в этот адрес в сетевом окружении узла.
Ссылки на образы, HTTPS endpoint containerd и адрес токенов Zot используют
одно DNS-имя. До создания Kind смонтируйте отдельный
каталог с `hosts.toml` и публичным `ca.crt` в
`/etc/containerd/certs.d/zot.prt-zot.svc.cluster.local_5000_`.
Для containerd 2.x установите `config_path = "/etc/containerd/certs.d"` в
`plugins."io.containerd.cri.v1.images".registry` через
`containerdConfigPatches`, сохраняя настройки остальных реестров.
[Registry hosts containerd](https://github.com/containerd/containerd/blob/v2.3.1/docs/hosts.md#registry-host-namespace)

```toml
server = "https://zot.prt-zot.svc.cluster.local:5000"
capabilities = ["pull", "resolve"]
ca = "ca.crt"
```

При установке Zot используйте тот же CA и сертификат с DNS и IP SAN.
[Установка TLS материалов Zot](helm/provider-materials/README.md)

В `/etc/kubernetes/iori-registry/credentials.yaml` используйте фактическое
имя registry и точную аудиторию runtime. Для общего launcher используйте
второй точный repository в `matchImages` и его ссылку с OCI digest в
`--carrier-image`. Для своего registry проверьте те же имя, порт и audience
в profile Zot, в конфигурации провайдера и в values основного релиза Iori.

```yaml
apiVersion: kubelet.config.k8s.io/v1
kind: CredentialProviderConfig
providers:
  - name: iori
    apiVersion: credentialprovider.kubelet.k8s.io/v1
    defaultCacheDuration: "0s"
    matchImages:
      - "zot.prt-zot.svc.cluster.local:5000/iori/apps"
      - "zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init"
    args:
      - kubelet-credential-provider
      - --registry
      - zot.prt-zot.svc.cluster.local:5000
      - --carrier-image
      - "zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@sha256:<DIGEST>"
    tokenAttributes:
      serviceAccountTokenAudience: "https://zot.prt-zot.svc.cluster.local:5000/runtime"
      cacheType: Token
      requireServiceAccount: true
```

Подставьте фактический digest launch-init из того же пакета, который
использует план запуска. В `kubeadmConfigPatches` узла добавьте два
аргумента kubelet и проверку credentials для локального кеша образов.

```yaml
apiVersion: kubeadm.k8s.io/v1beta4
kind: InitConfiguration
nodeRegistration:
  kubeletExtraArgs:
    - name: image-credential-provider-bin-dir
      value: /etc/kubernetes/iori-registry
    - name: image-credential-provider-config
      value: /etc/kubernetes/iori-registry/credentials.yaml
---
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
imagePullCredentialsVerificationPolicy: AlwaysVerify
```

В `IORI_INSTALL_VALUES` передайте разрешение для единственного узла.
Helm назначает конкретному kubelet один дополнительный audience.
Сохраняйте Node authorization и NodeRestriction, которые связывают
запрос токена с назначенным на этот узел Pod. Credential provider передаёт
выданный kubelet JWT реестру для точного repository. Zot проверяет
подпись Kubernetes, audience, Pod, subject и область доступа. Для
получения OIDC-метаданных и открытых ключей Helm использует штатную
роль Kubernetes `system:service-account-issuer-discovery` для
`system:anonymous`. Релиз материалов Zot включает эту выдачу до установки
реестра. Она разрешает только GET документа discovery и JWKS. Профиль Zot
проверяет TLS issuer по CA Kubernetes.

```yaml
registryOwner:
  applicationProfileId: amd64
  kubeletPull:
    nodeName: iori-control-plane
    audience: "https://zot.prt-zot.svc.cluster.local:5000/runtime"
```

При установке штатного чарта Zot передайте профиль с
`http.auth.bearer.oidc` и проверяемым Kubernetes issuer. Сопоставьте
namespace Account и ServiceAccount Application с OCI username
`<accountId>--<applicationId>`. Политика runtime даёт `read` на
`iori/apps/${username}` и разрешённый репозиторий launch-init. Издатель
использует выделенную аудиторию и отдельный ServiceAccount. Скопируйте
допуски чтения OCI метаданных и подписи в соответствующие доверенные
профили proxy и Kyverno. При приёмке проверьте pull своего digest на
пустом узле и отказ чужому ServiceAccount после успешного прогрева кеша.
[Провайдер kubelet](https://v1-36.docs.kubernetes.io/docs/tasks/administer-cluster/kubelet-credential-provider/) · [Ограничение audience](https://v1-36.docs.kubernetes.io/docs/reference/access-authn-authz/node/#allowing-additional-audiences-with-rbac) · [OIDC в Zot](https://zotregistry.dev/v2.1.24/articles/authn-authz/#oidc-bearer-workload-identity)

### Установка зависимостей

Для проверки образов подготовьте открытый PEM-ключ издателя и CA реестра. Издатель подписывает точный OCI digest, Zot хранит подпись, Kyverno проверяет её по закреплённому ключу. [Базовый профиль допуска образов](../../kyverno-admission/README.md#базовый-профиль-для-namespace-аккаунтов)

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
helm install public-gw "$prereq/helm/public-gateway" -n prt-envoy --create-namespace --wait -f "$PUBLIC_GW_VALUES"

helm install iori-victoria-operator "$cache/victoria-metrics-operator-0.69.0.tgz" -n prt-observability --create-namespace --wait -f "$prereq/victoria-operator.yaml"
helm install iori-observability "$prereq/../../observability" -n prt-observability --create-namespace --wait -f "$prereq/observability.yaml" --set-string clusterId="$IORI_CLUSTER_ID"

helm install iori-kyverno-rbac "$prereq/helm/kyverno-admission-rbac" -n prt-kyverno --create-namespace --wait
helm install iori-kyverno-zot-materials "$prereq/helm/provider-materials" -n prt-kyverno --create-namespace --wait --set profile=kyverno
helm install iori-kyverno "$cache/kyverno-3.10.0.tgz" -n prt-kyverno --create-namespace --wait \
  -f "$prereq/kyverno.yaml" --set crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false
```

Для одноузлового Kind чарт `envoy-materials` доставляет TLS для управляющих соединений и ключ OIDC. У Kyverno профиль чистой установки отключает перенос существующих CRD и проверку прежних политик. Применяйте эту последовательность к пустому кластеру. [Материалы Envoy Gateway](helm/provider-materials/README.md)

В `IORI_IMAGE_TRUST_VALUES` включите `imageAdmission.base.enabled` и передайте PEM-ключ издателя в `imageAdmission.base.publicKey`. Для закрытого Zot задайте `imageAdmission.base.registrySecrets: [iori-zot-admission-read]`. Релиз `iori-kyverno-zot-materials` доставляет этот Secret и открытый CA Zot из установленных материалов `prt-zot`. Последний релиз Iori установит политику для namespace аккаунтов. [Профиль проверки подписей](../../kyverno-admission/README.md#базовый-профиль-для-namespace-аккаунтов)

В `PUBLIC_GW_VALUES` задайте точные HTTPS-имена и сертификаты `ioriApi`, `kanameAuth` и включённых `ioriVaultLogin` и `ioriRegistrationLogin`. Для чистого Kind передайте PEM в `listeners.<профиль>.tls`, и Helm создаст секреты слушателей. Для публичной площадки используйте Service `LoadBalancer` и направьте HTTPS-имена на его адрес. Оба продукта подключают HTTPRoute к одному `prt-envoy/public-gw`, TLS к backend проверяется политикой соответствующего продукта. Административный API использует отдельный `internal-gw` с ClusterIP. [Чарт общего входа](helm/public-gateway/README.md)

Укажите `gatewayClassName: envoy` в values прикладных маршрутов. OpenBao на Kind использует ключ автозапечатывания из отдельного Secret и декларативную инициализацию. Для приёмки проверьте `initialized=true` и `sealed=false` по HTTPS с доверенным CA. В Zot анонимный запрос к `/v2/` получает 401. Reader и publisher работают с префиксом `iori/**`. Kyverno использует отдельный [Helm-релиз RBAC](helm/kyverno-admission-rbac/README.md).

После инфраструктуры установите закрытый `WALAdmission` и PostgreSQL Iori, затем Kaname с собственной базой CNPG. Helm закрепляет UID и `resourceVersion` закрытого допуска в неизменяемом `iori-wal-genesis-intake` при установке базы. Отдельную проверку исходной записи при необходимости выполните с машины оператора. Версия установленного Kaname и descriptor Iori должны соответствовать одному пину. `$KANAME_CA` из первого этапа содержит публичный CA внутреннего HTTPS-сервиса Kaname, к которому обращается OpenBao. Для браузерного фронта Envoy используется его публичный корень. Укажите его до запуска OpenBao, поскольку `initialize` выполняется на новом хранилище один раз. [Проверка WALAdmission](../../iori/README.md#начальный-допуск-wal) · [Входы Kaname](kaname/README.md) · [JWT OpenBao](helm/openbao-jwt-bootstrap/README.md)

Для `KANAME_CLIENT_TOKEN_AUDIENCES` укажите разделённые запятыми аудитории Zot, нативного issuer Kaname, публичного и приватного API Iori и OpenBao. JWT приложений используют отдельную аудиторию `https://openbao.prt-openbao.svc.cluster.local:8200/workload`. Закрепите её в регистрации федеративного ключа и в профиле доставки. Приватный API использует `https://iori-api-private.prt-iori.svc.cluster.local:9443`. Срок нативного клиентского токена в этом профиле — 15 минут. Сохраните аудитории остальных разрешённых сервисов площадки.

В `IORI_BUNDLE` укажите абсолютный путь к проверенному пакету Iori с каталогом `contracts`. Укажите `KANAME_CATALOG` и `KANAME_INSTALLATION` на `contracts/kaname-catalog.iam.yaml` и `contracts/kaname-installation.iam.yaml`. При установке из исходного Git-дерева той же ревизии их пути — `deploy/kaname/iori.iam.yaml` и `deploy/kaname/iori-installation.iam.yaml`.

При первой установке CNPG применяет контракты `workload-fence.sql`, `workload-plans.sql` и `workload-readback.sql` из пакета в отдельных схемах базы `iori`. Каждый контракт получает собственную группу и учётную запись с отдельным случайным паролем. Подключение журнала fencing использует ключ `dsn` Secret `iori-workload-fence-connection`, а чтение утверждённых планов использует ключ `dsn` Secret `iori-workload-plan-connection`. Наблюдатель и читатель снимков используют ключ `dsn` Secret `iori-workload-readback-connection`. Все три подключения проверяют имя сервера по ключу `ca.crt` Secret `iori-postgres-ca`.

Для чтения ранее утверждённых планов в контроллере задайте `embeddedWorkload.localPlan` вместо `embeddedWorkload.planOwner`. Укажите `profileId` и `material` с закреплённым профилем защищённой доставки. `material.kubernetes` использует установленный адрес API и `/var/run/iori/kubernetes/ca.crt`. Для чистой установки с `localPlan.preparation` задайте `material.subjects` пустым объектом `{}` и опустите `material.kubernetes.readTokenFile`. Контроллер использует проецируемый токен своего Pod для точечных чтений Namespace, ServiceAccount и ConfigMap. При необходимости передайте отдельный токен через `readTokenFile`. Передайте путь к CA слушателя доставки в `preparation.protectedOwnerCaFile`. Для чтения ранее утверждённых планов без `localPlan.preparation` укажите точные субъекты App и отдельный токен. При включённом `assignmentController.workloadJournal` Helm сам задаёт `localPlan.database` из существующего Secret CNPG. Локальный режим повторно проверяет fence и материал при чтении.

Передайте в основной релиз [профиль iori-combined.yaml](iori-combined.yaml) и файл площадки `IORI_INSTALL_VALUES`. Укажите digest образов и полную ревизию из одного пакета, конфигурацию API, транспортные ключи и CA, OAuth-профили Iori, OpenBao и регистрации App и Env, точные peer identity WAL, OpenBao и Zot.

Возьмите `IORI_KUBE_API_IP` и `IORI_KUBE_API_PORT` из одного готового endpoint Kubernetes API в `EndpointSlice` сервиса `default/kubernetes`. Для типового Kind порт endpoint равен `6443`. Iori использует IP и порт вместе для чтения `WALAdmission` и настройки сетевого доступа к Kubernetes API. Проверьте, что IP присутствует в сертификате Kubernetes API.

Для контроллера подготовьте установочный манифест `KANAME_CONTROLLER_IDENTITY` и утверждённое решение `CONTROLLER_FEDERATION_INTENT` с SHA-256 `CONTROLLER_FEDERATION_SHA256`. Манифест содержит один технический ServiceAccount, а решение связывает его с issuer и публичным ключом Kubernetes, субъектом `system:serviceaccount:prt-iori:iori-controller` и аудиторией `https://iori-api-private.prt-iori.svc.cluster.local:9443`. Init Pod Kaname применяет это удостоверение при публикации. В `KANAME_LOGIN_EDGE_VALUES` включите в `kaname.moduleManifests.configMaps` ключи `iori.iam.yaml`, `iori-installation.iam.yaml` и `iori-controller.iam.yaml` одного ConfigMap `kaname-authority-delivery`. [Форма решения и технической записи](kaname/README.md#первое-федеративное-удостоверение)

В `IORI_INSTALL_VALUES` свяжите `iori.federatedCredential` с тем же client ID, TTL и временем окончания доверия. Укажите точные Kubernetes API origin и CIDR, URI mTLS контроллера и `accountTemplate.installationWorkload.nativeAdmission`. Для проверки токенов задайте `jwks.origin` на `https://kaname-internal.prt-kaname.svc.cluster.local:9097`, `jwks.caFile` и `jwks.spkiSha256` из публичных TLS-материалов установки. В `assignmentController.egressPeers` разрешите к Pod Kaname в `prt-kaname` TCP 9097 для JWKS и TCP 9096 для обмена. В API укажите `runtime.controllerProfilesFile`, соответствие client ID → ServiceAccount ID в `runtime.privateKaname.serviceAccountClients` и тот же URI в `runtime.controllerDiscoveryPeers`. Для первого размещения укажите `platform.placement.initialWorkload` и ключи доказательств владельца. Укажите SPIFFE URI сертификата клиента WAL с суффиксом `/ns/prt-iori/sa/iori-controller-wal` и его SHA-256 SPKI в `walOwner.allowedCallers.assignmentController`. Helm разрешит соединение с WAL только из Pod контроллера по этой роли. Формат `accountTemplate` требует пустые списки `environments` и `projectTemplates`. Профиль журнала подставляет `embeddedWorkload.database` из Secret CNPG. [Профиль контроллера и API](../../iori/README.md#контроллер-назначений)

Готовность контроллера подтверждает первый успешный `ListAssignedProjects`, включая пустой ответ. Будущий Project появляется в выдаче после регистрации пользователя и штатной выдачи в Kaname. После `AssignController` с ожидаемым поколением `0` контроллер видит назначение `pending_barrier`.

В профиле OpenBao только Agent читает системные HMAC, ключ шифрования CLI и общий ключ подписи тела. У API и proxy разные ServiceAccount. Только разрешённые файлы монтируются в память соответствующего Pod. Значения `vaultRoute.bodyKeyBase64` и `vaultRoute.generateBodyKey` отклоняются. Пользовательские значения доставляются через инжектор Iori с проверкой Kaname. [Админский Pod](../../iori/README.md#админский-pod)

Для синтетической регистрации в Kind установите `kaname-mailbox` первым релизом в `prt-kaname` и укажите его SMTP endpoint в values Kaname. Для площадки с рабочей доставкой писем укажите её штатный релей. [Тестовый SMTPS и команды приёмки](helm/kaname-test-mailbox/README.md)

Для браузерного входа передайте в Kaname отдельный установочный `KANAME_LOGIN_EDGE_VALUES` из [профиля входа](helm/kaname-auth-edge/README.md). Он выделяет CA полосы входа. Фиксированный профиль Kind сохраняет `https://kaname.prt-kaname.svc.cluster.local:9096` как OAuth issuer. Браузер обращается с этим именем к локально проброшенному порту Envoy. Внутренние клиенты достигают нативного issuer через штатный DNS кластера. Для иной площадки закрепите одну внешнюю HTTPS-строку issuer в Kaname и OpenBao. Нативный порт Kaname обслуживает OAuth, а страницы регистрации и входа публикует `kaname-auth-edge`. Саморегистрация и вход доступны на страницах Kaname. Пользователь создаёт свою учётную запись через форму регистрации и подтверждает почту. Для дополнительной проверки чтения своих Account и Project через REST с машины оператора можно подключить интерактивного OAuth-клиента. [Чтение Account и Project](helm/kaname-auth-edge/README.md#чтение-своего-account-и-project)

В перечне машинных аудиторий сохраните точный `service` токена реестра `zot.prt-zot.svc.cluster.local`. Zot указывает эту строку в Docker challenge, а Kaname сверяет её с `kaname.authn.clientToken.allowedAudiences` при запуске.

В `IORI_INSTALL_VALUES` передайте материалы двух профилей существующего прокси. `proxy.workloadDelivery` принимает исходные токены Pod, `proxy.workloadGuard` подтверждает текущее состояние и обращается к OpenBao. Подготовьте соответствие профиля плана, ключа webhook и TLS-удостоверений, как описано в инструкции чарта. Для проверки двух окружений привяжите разные конфиги к одному приложению, измените ACL второго окружения, дождитесь сверки и перезапустите реплику первого. Сверьте версию конфига и отказ при попытке получить значение второго окружения из первого. [Профили нативной доставки](../../iori/README.md#нативная-доставка-значений-в-pod)

Для одноузлового Kind [профиль Iori](iori-combined.yaml) закрепляет `RuntimeClass/iori-native-workload`
с обработчиком `runc`. Его создаёт релиз `iori`. Контроллер, оба читателя профиля ACL
и прокси используют один класс и `readOnlyRootFilesystem=true`. Пустой класс при
подготовке материалов первого приложения останавливает установку.

В `KANAME_VALUES` передайте `authnMaterial.bootstrapSigner` как приватный ключ ECDSA P‑256 в PEM PKCS#8. Kaname подписывает им установочный допуск с алгоритмом ES256. В `authnMaterial.bootstrapPublicKeySHA256` укажите SHA-256 точных байтов публичного PEM. Этот отпечаток связывает допуск с публикацией модели. [Входы чарта Kaname](kaname/README.md)

```bash
KANAME_CLIENT_TOKEN_AUDIENCES='zot.prt-zot.svc.cluster.local,https://kaname.prt-kaname.svc.cluster.local:9096,https://iori-api.prt-iori.svc.cluster.local,https://iori-api-private.prt-iori.svc.cluster.local:9443,https://openbao.prt-openbao.svc.cluster.local:8200,https://openbao.prt-openbao.svc.cluster.local:8200/workload'

helm install iori-wal-record "$prereq/../../iori" -n prt-iori --create-namespace --wait \
  --set postgresql.enabled=false \
  --set-string walAdmission.profile=kind-single-node,walAdmission.ownerWorkload=iori-proxy

helm install iori-postgres "$prereq/../../iori" -n prt-iori --create-namespace --wait --skip-crds \
  -f "$prereq/iori-postgres.yaml" \
  --set databaseOrder.bootstrap=true,postgresql.vaultWorkloadGuardCredentials=true \
  --set-string walAdmission.ownerWorkload=iori-proxy \
  --set-file "postgresql.walObservationSQL=$prereq/../../postgresql/wal-observation-functions.sql" \
  --set-file "postgresql.walGenesisSQL=$prereq/../../postgresql/wal-genesis.sql" \
  --set-file "postgresql.vaultRouteAttemptSQL=$IORI_BUNDLE/contracts/vault-route-attempts.sql" \
  --set-file "postgresql.vaultProjectionJournalSQL=$IORI_BUNDLE/contracts/vault-projection-journal.sql" \
  --set-file "postgresql.workloadFenceSQL=$IORI_BUNDLE/contracts/workload-fence.sql" \
  --set-file "postgresql.workloadPlansSQL=$IORI_BUNDLE/contracts/workload-plans.sql" \
  --set-file "postgresql.workloadReadbackSQL=$IORI_BUNDLE/contracts/workload-readback.sql"

helm install kaname-mailbox "$prereq/helm/kaname-test-mailbox" -n prt-kaname --create-namespace --wait \
  --set enabled=true \
  --set-file "tls.certificate=$MAILBOX_PKI/mailbox.crt" \
  --set-file "tls.privateKey=$MAILBOX_PKI/mailbox.key" \
  --set-string "portForwardUser=$MAILBOX_READER"

helm install kaname "$prereq/helm/kaname-installation-0.1.8.tgz" \
  -n prt-kaname --create-namespace --wait --timeout=12m \
  -f "$KANAME_VALUES" -f "$KANAME_LOGIN_EDGE_VALUES" \
  --set-json 'kaname.authn.trustedForwarderSANs=["spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway","spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname"]' \
  --set-literal "kaname.authn.clientToken.allowedAudiences=$KANAME_CLIENT_TOKEN_AUDIENCES" \
  --set-string kaname.authn.clientToken.tokenTtl=15m \
  --set-string "kaname.env.KANAME_INTERACTIVE_CLIENT_AUDIENCE=$IORI_PUBLIC_OAUTH_AUDIENCE" \
  --set-string 'kaname.authn.interactiveClient.allowedAudiences[0]=https://openbao.prt-openbao.svc.cluster.local:8200' \
  --set-string 'kaname.authn.interactiveClient.allowedAudiences[1]=https://kaname.prt-kaname.svc.cluster.local:9096' \
  --set-file "publication.manifests.iori\.iam\.yaml=$KANAME_CATALOG" \
  --set-file "publication.manifests.iori-installation\.iam\.yaml=$KANAME_INSTALLATION" \
  --set-file "publication.manifests.iori-controller\.iam\.yaml=$KANAME_CONTROLLER_IDENTITY" \
  --set-file "publication.initialFederation=$CONTROLLER_FEDERATION_INTENT" \
  --set-string "publication.initialFederationSHA256=$CONTROLLER_FEDERATION_SHA256"

helm install kaname-auth-edge "$prereq/helm/kaname-auth-edge" -n prt-kaname --create-namespace --wait \
  --set enabled=true,projectGrants.enabled=true,childRegistrationEnabled=true \
  --set-string projectGrants.audience=https://kaname.prt-kaname.svc.cluster.local:9096,projectGrants.requiredAcr=2 \
  --set-string kanameServerCAConfigMap=kaname-server-ca,loginClientTLSSecret=kaname-login-edge-client \
  --set-file "materials.kanameServerCA=$KANAME_CA" \
  --set-file "materials.loginClientTLS.certificate=$KANAME_LOGIN_CLIENT_CERT" \
  --set-file "materials.loginClientTLS.privateKey=$KANAME_LOGIN_CLIENT_KEY"

helm install iori "$prereq/../../iori" -n prt-iori --create-namespace --wait --skip-crds --timeout=15m \
  -f "$prereq/iori-combined.yaml" -f "$IORI_INSTALL_VALUES" -f "$IORI_IMAGE_TRUST_VALUES" \
  --set-string "walOwner.kubernetes.apiServerIP=$IORI_KUBE_API_IP" \
  --set "walOwner.kubernetes.apiServerPort=$IORI_KUBE_API_PORT" \
  --set assignmentController.workloadJournal.enabled=true,imageAdmission.base.enabled=true \
  --set proxy.workloadGuard.enabled=true,proxy.workloadDelivery.enabled=true
```

Опись Iori формата `49` закрепляет `kaname-installation-0.1.8.tgz` для ревизии Kaname `f564026b1a9776b19a08a781a6ddbbd8fe239764`. SHA-256 архива `748153cc135f156ed4d4834d90a9a0ddc43950012a1ac558661629f622225bd4`. В `KANAME_VALUES` передайте полный OCI reference той же ревизии по digest из доступного узлам доверенного реестра. Миграция PostgreSQL запускается как нативный sidecar в Pod Kaname. После миграции владелец применяет роли Gen1, Kaname публикует начальную редакцию и запечатывает квитанцию до запуска API. Для этого профиля используйте Kubernetes 1.33 или новее. Укажите `kaname.authn.trustDomain` из SPIFFE URI клиентского сертификата собственного REST-фронта. Для URI `spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname` значение `kaname.local`. [Профиль читателя регистрации](kaname/README.md#профиль-читателя-регистрации)

В values укажите точный образ Kaname в `api.kanamePublicationImage`. В API JSON задайте `runtime.registration.nativeOnly: true` и `runtime.kanameAuthorities` с дескриптором и TLS-удостоверением читателя регистрации. Публикацию каталога и определений ролей выполняет init Pod Kaname, а Helm добавляет пины модели и каталога из неизменяемой квитанции готового Deployment. WAL init выполняется в Pod прокси. Миграция PostgreSQL и регистрация OAuth-клиентов проходят в init-контейнерах Pod API. Для маршрута первого App добавьте `api.cliLogin.registration`, `cliLogin.registration` в API config JSON и слушатель `ioriRegistrationLogin` в `PUBLIC_GW_VALUES`. В конфигурации проекции передайте явный пустой массив `vaultProjectionAuthority.projects: []` и отдельные материалы читателя и синхронизатора. [Вход и PostgreSQL](../../iori/README.md) · [Холодный запуск ACL](helm/openbao-d5-bootstrap/README.md#старт-без-зарегистрированных-субъектов)

### Приёмка после последнего Helm install

Проверьте, что платформу обслуживают `prt-envoy/public-gw` и `prt-iori/internal-gw`. У обоих ожидается `Programmed=True`. Публичные HTTPRoute должны ссылаться на `prt-envoy/public-gw`, а административный TLSRoute — на `prt-iori/internal-gw`. У каждого маршрута проверьте `Accepted=True` и `ResolvedRefs=True` у ожидаемого родителя.

```bash
kubectl get gateways,httproutes,tlsroutes -A
kubectl -n prt-envoy get service public-gw-envoy internal-gw
```

Для проверки Kind с HTTPS-портами `443` и `9096` пробросьте оба порта одного публичного Service. Направьте имена всех включённых слушателей в локальном DNS на `127.0.0.1` и добавьте их CA в доверие тестового браузера и CLI. Используйте в URL порты из `PUBLIC_GW_VALUES`.

```bash
kubectl -n prt-envoy port-forward --address=127.0.0.1 service/public-gw-envoy 443:443 9096:9096
```

Проверьте, что `internal-gw` имеет тип `ClusterIP`. С уже запущенного неадминистративного Pod проверьте отказ TCP к внутреннему шлюзу и напрямую к `iori-api-maintenance:10443`. Через `iori-admin-0` проверьте доступ с личным mTLS и JWT Kaname и отказ при отсутствии каждого из удостоверений. С публичного адреса путь обслуживания `/v1/vault-intents:close` должен вернуть `404`.

Проверьте один кластер PostgreSQL `iori-postgres` с двумя Ready экземплярами и опубликованный `WALAdmission`. В `prt-iori` сверяйте `iori-api`, `iori-controller`, `iori-acl-controller`, `iori-proxy` и `iori-admin-0`. Затем выполните самостоятельную регистрацию через Kaname, выдачу ограниченного доступа к своему Project, вход через CLI и маршрут до Ready по [матрице приёмки](../../../docs/product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны). Прямые обращения к зависимостям используйте только для проверок.

До прогона пользовательского деплоя найдите в `ValidatingWebhookConfiguration` запись Kyverno, у которой путь `clientConfig.service.path` оканчивается на `/iori-base-signed-images`. Сверьте `failurePolicy: Fail` и условие `iori-account-namespace`. Подтвердите допуск подписанного digest и отказ для неподписанного образа. [Матрица допуска Kyverno](../../kyverno-admission/README.md#матрица-приёмки)

Для первого App войдите под своим пользователем командами `iori auth login` и `iori auth login --registration`. После [точной выдачи чтения Project](../../kaname/README.md#точная-выдача-читателю-на-project) читателю и контроллеру зарезервируйте App и первый Env командой `iori app create --project "$PROJECT_ID" --reserve-only --intent-file ./first-app.intention.json`. Из квитанции возьмите ID App и Env и сделайте [две точные выдачи](../../kaname/README.md#выдачи) в Kaname. Статус создания и отзыва проверяйте по ID операции и ID самой выдачи. При потере обоих ID остановите попытку и проверьте состояние в Kaname перед любой новой выдачей.

Завершите регистрацию командой `iori resume --intent-file ./first-app.intention.json`. CLI использует нативное удостоверение Kaname исходного пользователя для регистрации и основное удостоверение Iori для подтверждения. После завершения операции выполните `iori env assign --env "$ENV_ID" --controller "$CONTROLLER_ID" --expected-generation 0` и продолжите первый деплой.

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
