# Zot с удостоверениями ServiceAccount в Kind

`zot-workload-identity.yaml` содержит полные values для штатного чарта Zot `0.1.124` и закреплённого образа `v2.1.24` для Linux amd64. Профиль принимает Kubernetes JWT. Zot обслуживает HTTPS с сертификатом `prt-zot/tls-zot-server` и SAN `zot`, `zot.prt-zot.svc`, `zot.prt-zot.svc.cluster.local` и `10.96.0.50`.

В новом Kind зарезервируйте `10.96.0.50` в Service CIDR и обеспечьте [разрешение имени Zot и TLS-доверие на узлах](README.md#pull-образов-приложения-по-идентичности-pod). Ссылки на образы и endpoint для токенов используют один HTTPS authority `zot.prt-zot.svc.cluster.local:5000`. Параметр `service` содержит DNS-имя без порта.

Установите cert-manager и настройте OpenBao PKI для `zot-server` до установки этих релизов. `prereq` указывает на каталог `deploy/kind-mvp/prerequisites`. `IORI_ADAPTER_IMAGE` и `IORI_CARRIER_IMAGE` — точные ссылки с digest для Iori Adapter и служебного образа запуска из одного пакета. В копии `helm/acceptance` заменены только два тестовых Pod. Состав, контрольные суммы и все команды приведены в [инструкции Kind](../../../docs/deployment/openbao-kind.md).

```bash
helm install bao-certificates "$prereq/helm/bao-certificates" -n prt-zot --create-namespace --wait --timeout 10m \
  --set-string "adapterImage=$IORI_ADAPTER_IMAGE"

helm install zot-ca "$prereq/helm/provider-materials" -n prt-zot --create-namespace --wait \
  --set profile=zot-public

helm install zot "$prereq/helm/acceptance/zot-0.1.124.tgz" -n prt-zot --create-namespace --wait \
  -f "$prereq/zot-workload-identity.yaml" \
  --set-string "ioriAdapterImage=$IORI_ADAPTER_IMAGE" --set-string "ioriCarrierImage=$IORI_CARRIER_IMAGE"
```

Релиз `zot-ca` копирует из `prt-zot/bao-certificates-trust` только `zot-server.ca.crt` в `prt-zot/zot-ca` под именем `ca.crt`. Он также создаёт ServiceAccount `zot` с выключенным автоматическим монтированием токена и выдаёт `system:anonymous` штатную роль `system:service-account-issuer-discovery`. Роль разрешает GET двух публичных endpoint — discovery и JWKS. API server Kind должен допускать анонимную аутентификацию на этих путях. Zot использует системный ConfigMap `kube-root-ca.crt` для проверки HTTPS issuer `https://kubernetes.default.svc.cluster.local` и опубликованного в discovery `jwks_uri`. [Роль Kubernetes](https://github.com/kubernetes/kubernetes/blob/v1.36.0/plugin/pkg/auth/authorizer/rbac/bootstrappolicy/policy.go#L521-L532) · [Обнаружение issuer Kubernetes](https://v1-36.docs.kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#service-account-issuer-discovery)

| Клиент | Точная audience JWT | Права Zot |
| --- | --- | --- |
| Приёмка Zot | `https://zot.prt-zot.svc.cluster.local:5000/acceptance` | Только чтение `iori/system/iori-launch-init`. Релиз `zot-ca` создаёт ServiceAccount `prt-zot/zot-acceptance` без автоматического монтирования токена. Для проверки манифеста Pod получает привязанный к нему JWT на 600 секунд. |
| Kubelet/runtime | `https://zot.prt-zot.svc.cluster.local:5000/runtime` | Чтение своего `iori/apps/<accountId>--<applicationId>` и платформенного `iori/system/iori-launch-init`. |
| Издатель приложения | `https://zot.prt-zot.svc.cluster.local:5000/publisher` | `read`, `create`, `update` своего репозитория. ServiceAccount `<accountId>--<applicationId>` принадлежит доверенному Pod в `prt-oci-publish`. |
| Издатель carrier | `https://zot.prt-zot.svc.cluster.local:5000/platform-publisher` | `read`, `create`, `update` только `iori/system/iori-launch-init`. ServiceAccount `prt-zot/iori-launch-publisher`. |
| Kyverno admission | `https://zot.prt-zot.svc.cluster.local:5000/verifier` | Чтение приложений под `iori/apps/` и `iori/system/iori-launch-init`. ServiceAccount `prt-kyverno/kyverno-admission-controller`. |
| Читатели Iori | `https://zot.prt-zot.svc.cluster.local:5000/registry-read` | Чтение приложений под `iori/apps/` и `iori/system/iori-launch-init`. ServiceAccount `prt-iori/iori-proxy`, `prt-iori/iori-registry-owner` при отдельном запуске и `prt-iori/iori-vault-projection-reconcile`. |

Kyverno, kubelet и издатели проходят штатный OCI challenge. Они передают краткоживущий JWT на HTTPS endpoint `/zot/auth/token` как пароль протокола и используют возвращённый JWT как Bearer. Iori читает OCI напрямую через `Authorization: Bearer`. У потребителей Iori kubelet проецирует JWT на 600 секунд с audience `/registry-read` из таблицы. Iori перечитывает файл при каждом запросе к Zot. [OIDC в Zot v2.1.24](https://zotregistry.dev/v2.1.24/articles/authn-authz/#oidc-bearer-workload-identity) · [Обмен токена](https://zotregistry.dev/v2.1.24/articles/authn-authz/#registry-token-service-login) · [ACL по имени](https://zotregistry.dev/v2.1.24/articles/authn-authz/#per-user-repository-namespaces)

Если установка использует платформенный carrier, после Zot установите его [чарт публикации](helm/launch-publisher/README.md). Чарт публикует carrier и подпись до включения политики Iori. Для этой установки используйте ту же точную ссылку на образ carrier с digest в конфигурации kubelet credential provider и в Iori. В узловой конфигурации credential provider задайте точную audience `/runtime` из таблицы.

```bash
helm install iori-launch-publisher "$prereq/helm/launch-publisher" -n prt-zot --create-namespace --wait --timeout 10m \
  --set-string "adapterImage=$IORI_ADAPTER_IMAGE" \
  --set-string "toolingImage=$IORI_PUBLISHER_TOOLING_IMAGE" \
  --set-string "source.image=$IORI_CARRIER_SOURCE" \
  --set-string "source.ip=$IORI_CARRIER_SOURCE_IP" \
  --set-file "source.caPEM=$IORI_CARRIER_SOURCE_CA"
```

Установите RBAC admission controller и материалы Kyverno перед самим Kyverno. Материалы читают публичный CA из `prt-zot/bao-certificates-trust` и добавляют `credHelpers` для точного адреса Zot. `cache` указывает на каталог проверенных архивов Helm. В `IORI_BOOTSTRAP_REGISTRY` укажите адрес TLS-реестра, где опубликованы пять образов Kyverno из values для Linux amd64. Узлам должен быть доступен закреплённый образ `IORI_ADMIN_IMAGE` с credential helper из того же пакета.

```bash
helm install iori-kyverno-rbac "$prereq/helm/kyverno-admission-rbac" -n prt-kyverno --create-namespace --wait
helm install iori-kyverno-zot-materials "$prereq/helm/provider-materials" -n prt-kyverno --create-namespace --wait \
  --set profile=kyverno,kyvernoWorkloadIdentity=true
helm install iori-kyverno "$cache/kyverno-3.10.0.tgz" -n prt-kyverno --create-namespace --wait \
  -f "$prereq/kyverno.yaml" -f "$prereq/kyverno-zot-workload-identity.yaml" \
  --set crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false \
  --set-string "admissionController.container.image.registry=${IORI_BOOTSTRAP_REGISTRY:?}" \
  --set-string "admissionController.initContainer.image.registry=${IORI_BOOTSTRAP_REGISTRY:?}" \
  --set-string "backgroundController.image.registry=${IORI_BOOTSTRAP_REGISTRY:?}" \
  --set-string "cleanupController.image.registry=${IORI_BOOTSTRAP_REGISTRY:?}" \
  --set-string "reportsController.image.registry=${IORI_BOOTSTRAP_REGISTRY:?}" \
  --set-string "admissionController.extraInitContainers[0].image=$IORI_ADMIN_IMAGE"
```

Kyverno читает действующий 10-минутный JWT из проекции kubelet при вызове helper. В values Iori задайте `imageAdmission.base.registryCredentialHelper: true` и `imageAdmission.base.registrySecrets: []`. Политика проверки подписи выбирает `providers: [default]` и блокирует приём workload, если подпись проверить не удалось. [Доступ Kyverno к приватному OCI](https://kyverno.io/docs/policy-types/image-validating-policy/#credentials)
