# Материалы провайдеров для Kind

Установите материалы перед штатным чартом соответствующего провайдера.

```bash
helm install openbao-materials ./helm/provider-materials -n prt-openbao --create-namespace --wait --set profile=openbao
helm install zot-materials ./helm/provider-materials -n prt-zot --create-namespace --wait --set profile=zot
```

TLS Secrets `openbao-tls` и `zot-tls` содержат сертификат сервиса, его ключ и цепочку доверия. Клиенты берут только `ca.crt` из публичного ConfigMap `openbao-ca` или `zot-ca`. У каждого профиля свой CA. Закрытый ключ CA существует только во время выпуска сертификата.

OpenBao получает отдельный 32-байтный ключ из `openbao-seal`, ключ `key`. Zot читает `zot-htpasswd/htpasswd`. Клиентские учётные данные находятся в `zot-iori-reader` и `zot-iori-publisher`, у каждой записи стандартные поля `username` и `password`. Права на репозиторий задаются в штатном чарте Zot.

Материалы неизменяемые. При повторной установке полный набор ресурсов того же выпуска используется повторно. Частичный набор или несовпадение владельца блокирует установку. Вывод `helm template` содержит сгенерированные Secrets, поэтому проверка рендера должна обрабатывать их без печати содержимого.

Для Kind с kubelet OIDC передайте подготовленные материалы Zot. Сертификат
содержит DNS SAN `zot.prt-zot.svc.cluster.local` и IP SAN `10.96.0.50` из
профиля Zot. Тот же открытый CA монтируется на узел до создания Kind.

```bash
helm install zot-materials ./helm/provider-materials -n prt-zot --create-namespace --wait \
  --set profile=zot,zotWorkloadIdentity=true \
  --set-file "zotTLS.caCertificate=$ZOT_CA" \
  --set-file "zotTLS.certificate=$ZOT_TLS_CERT" \
  --set-file "zotTLS.privateKey=$ZOT_TLS_KEY"
```

Helm доставит заданную цепочку и ключ в `zot-tls`, а её CA в `zot-ca`.
Повторная установка сверяет предоставленные файлы с неизменяемыми материалами.
Этот же релиз открывает штатные GET discovery и JWKS для Zot до первого
запроса токена. Право на выдачу токена kubelet остаётся в релизе Iori.

## Доступ Kyverno к Zot

После `zot-materials` и перед установкой Kyverno установите профиль в `prt-kyverno`.

```bash
helm install iori-kyverno-zot-materials ./helm/provider-materials -n prt-kyverno --create-namespace --wait --set profile=kyverno
```

Helm читает штатные `prt-zot/zot-ca` и `prt-zot/zot-iori-reader`, затем доставляет `ConfigMap/iori-zot-admission-ca` и `Secret/iori-zot-admission-read`. Secret содержит учётные данные `iori-reader` для `zot.prt-zot.svc.cluster.local:5000`. Файл `kyverno.yaml` монтирует открытый CA в каталог доверия admission controller. Укажите имя Secret в `imageAdmission.base.registrySecrets` основного релиза Iori. [Чистая установка Kind](../../README.md#установка-зависимостей)

В режиме `kyvernoWorkloadIdentity=true` профиль `kyverno` читает только открытый `prt-zot/zot-ca`. В тот же ConfigMap он кладёт Docker-конфигурацию для точного адреса Zot. Admission controller получает текущий токен из штатной проекции kubelet. [Установка профиля с удостоверением ServiceAccount](../../zot-workload-identity.md)

## Envoy Gateway 1.10.1

Для одноузлового Kind после установки зависимостей Gateway API и Envoy Gateway CRD выполните команды из каталога `deploy/kind-mvp/prerequisites`. `UPSTREAM_CHARTS` указывает на каталог с проверенным официальным архивом из [artifacts.tsv](../../artifacts.tsv).

```bash
helm install envoy-materials ./helm/provider-materials -n prt-envoy --create-namespace --wait --set profile=envoy
helm install envoy "$UPSTREAM_CHARTS/gateway-helm-v1.10.1.tgz" -n prt-envoy --wait --no-hooks \
  -f envoy-gateway.yaml \
  --set topologyInjector.enabled=false,config.envoyGateway.provider.kubernetes.proxyTopologyInjector.disabled=true
```

Профиль создаёт четыре неизменяемых Secrets в `prt-envoy` с точными именами и полями, которые использует Envoy Gateway 1.10.1.

| Secret | Поля и назначение |
| --- | --- |
| `envoy-gateway` | `ca.crt`, `tls.crt`, `tls.key` для xDS. DNS SAN охватывает `envoy-gateway`, `envoy-gateway.prt-envoy`, `envoy-gateway.prt-envoy.svc` и `envoy-gateway.prt-envoy.svc.cluster.local`. |
| `envoy` | `ca.crt`, `tls.crt`, `tls.key` для прокси. DNS SAN — `*.prt-envoy`. |
| `envoy-rate-limit` | `ca.crt`, `tls.crt`, `tls.key` для сервиса ограничения частоты. DNS SAN — `*.prt-envoy`. |
| `envoy-oidc-hmac` | `hmac-secret` содержит 32 случайных байта для OIDC. |

Все три TLS Secrets несут публичную часть одного CA и отдельные RSA-ключи. Закрытый ключ CA остаётся в памяти при рендере Helm. При повторной установке используются те же материалы, если чарт находит полный неизменяемый набор своего выпуска и сверяет отпечаток набора. Частичный набор, изменённый отпечаток или материалы, созданные прежним certgen, останавливают установку. [Формат Secrets Envoy Gateway](https://github.com/envoyproxy/gateway/blob/v1.10.1/internal/provider/kubernetes/secrets.go#L23-L83) · [Профили сертификатов](https://github.com/envoyproxy/gateway/blob/v1.10.1/internal/crypto/certgen.go#L87-L163)

`--no-hooks` пропускает certgen и его RBAC. Для одной ноды оба параметра топологии выключают admission webhook и использование топологии в runtime. Образы берутся по digest из `envoy-gateway.yaml`. [Шаблон certgen](https://github.com/envoyproxy/gateway/blob/v1.10.1/charts/gateway-helm/templates/certgen.yaml#L1-L36) · [Параметр топологии runtime](https://github.com/envoyproxy/gateway/blob/v1.10.1/api/v1alpha1/envoygateway_helpers.go#L129-L136)

Локальная проверка использует Helm, OpenSSL и Python с PyYAML. Она сверяет проверенный архив, форму Secrets, TLS-цепочки и SAN, повторное использование и отказ при несовместимом наборе, а также рендер официального Deployment без Job и webhook.

```bash
python3 -B helm/provider-materials/tests/verify-envoy.py "$UPSTREAM_CHARTS/gateway-helm-v1.10.1.tgz"
```
