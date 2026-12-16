# Материалы провайдеров для Kind

В [установке с OpenBao](../../../../../docs/deployment/openbao-kind.md)
используются три профиля этого чарта.

| Релиз | Профиль | Ответственность |
| --- | --- | --- |
| `prt-openbao/openbao-materials` | `openbao` | Права на первичную инициализацию, проверка допуска записи долей Shamir, резервирование открытых ConfigMap |
| `prt-zot/zot-ca` | `zot-public` | Открытая цепочка доверия Zot и доступ к проверке токенов Kubernetes |
| `prt-kyverno/iori-kyverno-zot-materials` | `kyverno` с `kyvernoWorkloadIdentity=true` | Доверие к Zot и получение краткоживущих токенов от имени Kyverno |

После инициализации `postStart` сохраняет пять долей с порогом три в неизменяемом
`Secret/openbao-shamir` на одноразовом Kind. Это позволяет открыть хранилище
после перезапуска. Владелец доступа ко всему этому Secret получает полный
порог, поэтому данный профиль требует изолированной среды. Helm хранит
правила доступа. Значения долей и начальный привилегированный токен в релиз
не передаются.

`openbao-bootstrap-ca` содержит доверие к начальному слушателю,
`openbao-ca` содержит издателя рабочего сертификата OpenBao, а
`openbao-pki` содержит открытые цепочки. Выпуском рабочих сертификатов
управляет [bao-certificates](../bao-certificates/README.md).
HMAC Envoy поступает из KV v2 через [OpenBao Agent](../bao-agent-keys/README.md).
Zot принимает краткоживущие токены Kubernetes.

Перед `openbao-materials` установите cert-manager и `iori-kind-certificates`
в `prt-openbao`. Чарт сверяет актуальный `Ready` у
`Certificate/iori-kind-openbao`, назначение, издателя, имена сервиса и срок
действия. Штатный чарт OpenBao монтирует выданный cert-manager
`Secret/openbao-tls`. После снятия печати `postStart` публикует проверенный
открытый CA в `ConfigMap/openbao-ca`. Политика допуска разрешает сервисному
аккаунту `prt-openbao/openbao` создать только пустую запись
`Secret/openbao-shamir`. Для этой политики требуется Kubernetes 1.30 или
новее. При неопределённом результате `sys/init` обработчик сохраняет
отметку о попытке, чтобы следующая реплика использовала исходную запись
и не повторяла инициализацию.

## Доверие Zot и Kyverno

После установки `bao-certificates` в `prt-zot` установите релиз `zot-ca`,
а перед установкой Kyverno добавьте его материалы в `prt-kyverno`.

```bash
helm install zot-ca ./helm/provider-materials -n prt-zot --create-namespace --wait --set profile=zot-public
helm install iori-kyverno-zot-materials ./helm/provider-materials -n prt-kyverno --create-namespace --wait \
  --set profile=kyverno,kyvernoWorkloadIdentity=true
```

Оба профиля читают открытый CA из `ConfigMap/bao-certificates-trust` в
`prt-zot`. Профиль `zot-public` публикует `ConfigMap/zot-ca`, создаёт
ServiceAccount `zot` и назначает штатную роль чтения открытых discovery и
JWKS Kubernetes. Zot монтирует серверный сертификат `tls-zot-server`,
выпущенный через `bao-certificates`.

Профиль `kyverno` публикует CA и Docker-конфигурацию с `credHelpers` для
`zot.prt-zot.svc.cluster.local:5000` в `ConfigMap/iori-zot-admission-ca`.
Admission controller получает текущий токен из проекции kubelet.
[Установка профиля с удостоверением ServiceAccount](../../zot-workload-identity.md)

## Envoy Gateway 1.10.1

Для одноузлового Kind подготовьте Gateway API и Envoy Gateway CRD. Установите `iori-kind-certificates` в `prt-envoy` и дождитесь завершения его Job. Затем выполните команды из каталога `deploy/kind-mvp/prerequisites`. `UPSTREAM_CHARTS` указывает на каталог с проверенным официальным архивом из [artifacts.tsv](../../artifacts.tsv).

```bash
helm install envoy-materials ./helm/provider-materials -n prt-envoy --wait --set profile=envoy
helm install envoy "$UPSTREAM_CHARTS/gateway-helm-v1.10.1.tgz" -n prt-envoy --wait --no-hooks \
  -f envoy-gateway.yaml
```

Envoy Gateway 1.10.1 читает готовые Secrets в `prt-envoy`.

| Secret | Поля и назначение |
| --- | --- |
| `envoy-gateway` | `ca.crt`, `tls.crt`, `tls.key` для xDS. DNS SAN охватывает `envoy-gateway`, `envoy-gateway.prt-envoy`, `envoy-gateway.prt-envoy.svc` и `envoy-gateway.prt-envoy.svc.cluster.local`. |
| `envoy` | `ca.crt`, `tls.crt`, `tls.key` для прокси. DNS SAN — `*.prt-envoy`. |
| `envoy-rate-limit` | `ca.crt`, `tls.crt`, `tls.key` для сервиса ограничения частоты. DNS SAN — `*.prt-envoy`. |
| `envoy-oidc-hmac` | `hmac-secret` содержит 32 байта для OIDC. Их публикует Job `iori-kind-certificates` один раз из выделенного ключа cert-manager. |

Cert-manager выпускает три TLS-сертификата с отдельными закрытыми ключами от Issuer `iori-kind-envoy-ca`. При установке `envoy-materials` Helm проверяет срок действия и актуальный `Ready` сертификатов, соответствие полей и общий CA, а также происхождение и формат Secret HMAC. Envoy монтирует выданные TLS Secrets напрямую. [Формат Secrets Envoy Gateway](https://github.com/envoyproxy/gateway/blob/v1.10.1/internal/provider/kubernetes/secrets.go#L23-L83)

`--no-hooks` пропускает certgen и его RBAC. В `envoy-gateway.yaml` оба параметра топологии выключены для одной ноды. Там же закреплены образы по digest. [Шаблон certgen](https://github.com/envoyproxy/gateway/blob/v1.10.1/charts/gateway-helm/templates/certgen.yaml#L1-L36) · [Параметр топологии runtime](https://github.com/envoyproxy/gateway/blob/v1.10.1/api/v1alpha1/envoygateway_helpers.go#L129-L136)

Локальная проверка использует Helm, OpenSSL и Python с PyYAML. Она сверяет архив, декларации cert-manager, TLS-цепочки, SAN, назначения и отказ при несовместимом наборе. Она также проверяет, что с `--no-hooks` официальный чарт рендерит Deployment без certgen и webhook топологии.

```bash
python3 -B helm/provider-materials/tests/verify-envoy.py "$UPSTREAM_CHARTS/gateway-helm-v1.10.1.tgz"
```
