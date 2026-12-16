# Zot с удостоверениями ServiceAccount в Kind

Добавьте `zot-workload-identity.yaml` после `zot.yaml` в команду первой установки штатного чарта Zot `0.1.124`. В `zot.yaml` закреплён образ `v2.1.24` для Linux amd64. Профиль использует Helm-материалы `zot-tls` и `zot-htpasswd`. При подготовке Kind зарезервируйте `10.96.0.50` в Service CIDR и передайте сертификат Zot с SAN для `zot.prt-zot.svc.cluster.local` и `10.96.0.50`.

```bash
helm install zot "$cache/zot-0.1.124.tgz" -n prt-zot --create-namespace --wait \
  -f "$prereq/zot.yaml" -f "$prereq/zot-workload-identity.yaml"
```

В ссылках на образы, параметре `service` и audience используется `zot.prt-zot.svc.cluster.local`. Узел направляет запросы к этому реестру на Service IP `10.96.0.50`, а Zot объявляет `https://10.96.0.50:5000/zot/auth/token` в OCI challenge. Issuer Kubernetes `https://kubernetes.default.svc.cluster.local` проверяется по `kube-root-ca.crt` из `prt-zot`. API server разрешает Zot читать по HTTPS `/.well-known/openid-configuration` и URL `jwks_uri` из этого документа. Для встроенного API это `GET /openid/v1/jwks`, а права можно ограничить ролью `system:service-account-issuer-discovery`. Указанный в discovery адрес должен разрешаться из Zot, а сертификат должен совпадать с именем или IP адреса. [Обнаружение issuer Kubernetes](https://v1-36.docs.kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#service-account-issuer-discovery)

| Клиент | Точная audience JWT | Права Zot |
| --- | --- | --- |
| Kubelet/runtime | `https://zot.prt-zot.svc.cluster.local:5000/runtime` | `read` своего `iori/apps/<accountId>--<applicationId>` и платформенного `iori/system/iori-launch-init`. |
| Издатель | `https://zot.prt-zot.svc.cluster.local:5000/publisher` | `read`, `create`, `update` одного репозитория приложения. ServiceAccount `<accountId>--<applicationId>` принадлежит доверенному Pod в `prt-oci-publish`. |
| Kyverno admission | `https://zot.prt-zot.svc.cluster.local:5000/verifier` | `read` управляемых приложений под `iori/apps/` и точного репозитория `iori/system/iori-launch-init`. Принимается Pod-bound токен `prt-kyverno/kyverno-admission-controller`. |

Для проверки метаданных Iori использует существующего `iori-reader` через прямой HTTP Basic поверх TLS. Этот читатель имеет те же read-only области, что и admission. При OCI Bearer challenge Zot выдаёт токен только для удостоверений, подходящих настроенному OIDC-профилю. В этом профиле право публиковать приложение выдаётся через ServiceAccount издателя. [Совместная аутентификация Zot](https://zotregistry.dev/v2.1.24/articles/authn-authz/#combined-authentication)

Для Kyverno передайте в защищённых материалах площадки Secret `iori-zot-kyverno-verifier` типа `kubernetes.io/dockerconfigjson` в `prt-kyverno`. Запись `auths` относится к `zot.prt-zot.svc.cluster.local:5000`, использует имя `zot` и Pod-bound JWT admission controller с audience `/verifier` из таблицы как пароль. Zot принимает срок выдачи до 15 минут. Укажите `imageAdmission.base.registrySecrets: [iori-zot-kyverno-verifier]` в values основного релиза Iori. CA реестра для Kyverno доставляется существующим релизом материалов. Площадка обновляет этот JWT до истечения его срока. При недоступной проверке подписи admission закрывается. В values Zot находятся только публичные параметры. [Доступ Kyverno к приватному OCI](https://kyverno.io/docs/policy-types/image-validating-policy/#credentials)

В узловой конфигурации credential provider задайте audience `/runtime` из таблицы. Если в workload используется carrier, передайте в `iori kubelet-credential-provider --carrier-image` точную закреплённую ссылку на `zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@sha256:…`. На этапе подготовки площадки у этого репозитория должны быть доступны carrier и подпись, подтверждаемая действующей политикой Kyverno. ACL профиля даёт приложениям право читать carrier.

Для другой площадки скопируйте overlay и согласованно замените Service IP, TLS-адрес токенов, OCI `service`, три audience в списках и проверках CEL, issuer и его доверенный CA. Сохраните префикс управляемых OCI-репозиториев, точный репозиторий carrier и соответствие namespace/ServiceAccount правилам профиля. Выдача `writeSpec` и `useImageRepository` идёт через штатные Iori и Kaname. [Правила OCI в Iori](../../iori/README.md#приватные-адаптеры-установки)
