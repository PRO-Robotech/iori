# Zot с удостоверениями ServiceAccount в Kind

Добавьте `zot-workload-identity.yaml` после `zot.yaml` в команду первой установки штатного чарта Zot `0.1.124`. В `zot.yaml` закреплён образ `v2.1.24` для Linux amd64. Профиль использует Helm-материалы `zot-tls` и `zot-htpasswd`. При подготовке Kind зарезервируйте `10.96.0.50` в Service CIDR и передайте сертификат Zot с SAN для `zot.prt-zot.svc.cluster.local` и `10.96.0.50`.

```bash
helm install zot "$cache/zot-0.1.124.tgz" -n prt-zot --create-namespace --wait \
  -f "$prereq/zot.yaml" -f "$prereq/zot-workload-identity.yaml"
```

Ссылки на образы и Bearer challenge используют один HTTPS authority `zot.prt-zot.svc.cluster.local:5000`. Zot объявляет адрес `https://zot.prt-zot.svc.cluster.local:5000/zot/auth/token`, а параметр `service` содержит DNS-имя Zot без порта. До создания Kind [настройте разрешение имени Zot на узле](README.md#pull-образов-приложения-по-идентичности-pod) в закреплённый Service IP `10.96.0.50`. Поддерживайте один и тот же адрес в OCI-ссылках и в адресе токенов для Cosign и Kyverno. [Bearer challenge Zot](https://zotregistry.dev/v2.1.24/articles/authn-authz/#registry-token-service-login)

Issuer Kubernetes `https://kubernetes.default.svc.cluster.local` проверяется по `kube-root-ca.crt` из `prt-zot`. API server разрешает Zot читать по HTTPS `/.well-known/openid-configuration` и URL `jwks_uri` из этого документа. Для встроенного API это `GET /openid/v1/jwks`, а права можно ограничить ролью `system:service-account-issuer-discovery`. Указанный в discovery адрес должен разрешаться из Zot, а сертификат должен совпадать с именем или IP адреса. [Обнаружение issuer Kubernetes](https://v1-36.docs.kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#service-account-issuer-discovery)

| Клиент | Точная audience JWT | Права Zot |
| --- | --- | --- |
| Kubelet/runtime | `https://zot.prt-zot.svc.cluster.local:5000/runtime` | `read` своего `iori/apps/<accountId>--<applicationId>` и платформенного `iori/system/iori-launch-init`. |
| Издатель | `https://zot.prt-zot.svc.cluster.local:5000/publisher` | `read`, `create`, `update` одного репозитория приложения. ServiceAccount `<accountId>--<applicationId>` принадлежит доверенному Pod в `prt-oci-publish`. |
| Kyverno admission | `https://zot.prt-zot.svc.cluster.local:5000/verifier` | `read` управляемых приложений под `iori/apps/` и точного репозитория `iori/system/iori-launch-init`. Принимается Pod-bound токен `prt-kyverno/kyverno-admission-controller`. |

Для проверки метаданных Iori использует существующего `iori-reader` через прямой HTTP Basic поверх TLS. Этот читатель имеет те же read-only области, что и admission. При OCI Bearer challenge Zot выдаёт токен только для удостоверений, подходящих настроенному OIDC-профилю. В этом профиле право публиковать приложение выдаётся через ServiceAccount издателя. [Совместная аутентификация Zot](https://zotregistry.dev/v2.1.24/articles/authn-authz/#combined-authentication)

Для Kyverno установите профиль материалов `kyverno` с `--set kyvernoWorkloadIdentity=true`. Helm доставит открытый CA Zot и Docker-конфигурацию с точной записью `credHelpers`. При установке Kyverno добавьте `kyverno-zot-workload-identity.yaml` после `kyverno.yaml`. Передайте digest существующего образа `iori-admin` из того же проверенного пакета через `--set-string "admissionController.extraInitContainers[0].image=$IORI_ADMIN_IMAGE"`. Этот образ должен быть доступен узлам до запуска Kyverno. Init-контейнер копирует helper из `/iori` в `emptyDir`. Admission controller читает его и конфигурацию с read-only томов. Kubelet выдаёт и обновляет 10-минутный Pod-bound JWT с audience `/verifier` из таблицы, helper читает текущую проекцию при каждом запросе Docker. В values Iori задайте `imageAdmission.base.registryCredentialHelper: true` и `imageAdmission.base.registrySecrets: []`. Тогда `ImageValidatingPolicy` выбирает `providers: [default]`. При недоступной проверке подписи admission закрывается. [Доступ Kyverno к приватному OCI](https://kyverno.io/docs/policy-types/image-validating-policy/#credentials)

При совместной установке с приватным Sigstore список `extraVolumeMounts` задаёт последний файл values. После `kyverno-zot-workload-identity.yaml` передайте следующие параметры вместо отдельного `kyverno-private-sigstore.yaml`. В профиль материалов передайте `sigstoreCABundle` с CA приватных HTTPS endpoints.

```bash
helm install iori-kyverno "$cache/kyverno-3.10.0.tgz" -n prt-kyverno --wait \
  -f "$prereq/kyverno.yaml" -f "$prereq/kyverno-zot-workload-identity.yaml" \
  --set-string "admissionController.extraInitContainers[0].image=$IORI_ADMIN_IMAGE" \
  --set-string 'admissionController.container.extraEnvVars[2].name=SSL_CERT_FILE,admissionController.container.extraEnvVars[2].value=/etc/iori/kyverno/sigstore-ca.crt' \
  --set-string 'admissionController.extraVolumeMounts[4].name=iori-zot-admission-ca,admissionController.extraVolumeMounts[4].mountPath=/etc/iori/kyverno/sigstore-ca.crt,admissionController.extraVolumeMounts[4].subPath=sigstore-ca.crt' \
  --set 'admissionController.extraVolumeMounts[4].readOnly=true,crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false'
```

В узловой конфигурации credential provider задайте audience `/runtime` из таблицы. Если в workload используется carrier, передайте в `iori kubelet-credential-provider --carrier-image` точную закреплённую ссылку на `zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@sha256:…`. На этапе подготовки площадки у этого репозитория должны быть доступны carrier и подпись, подтверждаемая действующей политикой Kyverno. ACL профиля даёт приложениям право читать carrier.

Для другой площадки скопируйте overlay и согласованно замените Service IP, TLS-адрес токенов, OCI `service`, три audience в списках и проверках CEL, issuer и его доверенный CA. Сохраните префикс управляемых OCI-репозиториев, точный репозиторий carrier и соответствие namespace/ServiceAccount правилам профиля. Выдача `writeSpec` и `useImageRepository` идёт через штатные Iori и Kaname. [Правила OCI в Iori](../../iori/README.md#приватные-адаптеры-установки)
