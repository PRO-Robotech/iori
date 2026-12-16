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

## Приватный Rekor и TUF

Профиль Kind использует один экземпляр официального чарта Rekor Tiles 1.3.3 с POSIX v2.4.2. Служба доступна по `https://rekor-tiles.prt-rekor.svc.cluster.local` через ClusterIP. Укажите этот DNS SAN в сертификате сервера и тот же DNS без схемы и порта в origin при подготовке корня доверия Sigstore. Плитки и checkpoint хранятся в PVC `rekor-tiles-storage` класса `standard`. При замене Pod тот же релиз использует прежний журнал и ключ. При плановой смене чарта сначала остановите прежний экземпляр Rekor и сохраните релиз материалов с PVC и ключом.

Площадка предоставляет готовое приватное HTTPS-зеркало TUF и проверенный bootstrap root. Зеркало раздаёт подписанные метаданные ролей root, timestamp, snapshot и targets, а также `trusted_root.json`. Корень Sigstore содержит ключи Rekor и CT и сертификат Fulcio, которые текущий Kyverno загружает при инициализации даже для подписи ключом издателя. Для этого профиля подписи издатель использует свой ключ и приватный Rekor v2. В конфигурации Cosign 3.1.6 задайте единственный Rekor URL, `api-version=2` и `--rekor-config=ANY`. Передайте конфигурацию и корень доверия явными флагами `--signing-config` и `--trusted-root` при подписи digest в Zot. [Материалы Cosign](https://github.com/sigstore/cosign/blob/v3.1.6/cmd/cosign/cli/trustedroot/trustedroot.go#L184-L199) · [Проверка TUF и журнала в Kyverno](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/image/verifiers/ivpol/cosign/opts.go#L359-L405)

Задайте в защищённом файле `REKOR_PUBLISHER_VALUES` только параметры доступа издателя. Используйте namespace площадки с контролируемым созданием Pod и точные метки Pod издателя.

```yaml
provider-materials:
  rekor:
    publisher:
      namespace: prt-build
      podLabels:
        app.kubernetes.io/name: image-publisher
```

Подготовьте PEM сертификата и ключа TLS и отдельный ECDSA P‑256 PEM-ключ журнала. Передайте их из файлов с закрытым доступом. `SIGSTORE_TRANSPORT_CA_BUNDLE` содержит открытые CA для TLS Rekor и TUF. Helm добавит их к CA Zot в `iori-zot-admission-ca`, а конфигурация Kyverno подключит общий файл через `SSL_CERT_FILE`. Значения площадки и рендер Secrets обрабатывайте в защищённом контуре.

Релиз `rekor-tiles` содержит штатный чарт и материалы площадки. Helm создаёт PVC и Deployment в одном релизе, после чего планировщик выбирает узел для `WaitForFirstConsumer`. При удалении релиза Helm сохраняет PVC с журналом. Перед установкой Kyverno уже должны быть готовы его RBAC и Zot.

```bash
"$prereq/install.sh" fetch "$cache" --private-sigstore

rekor_chart=$("$prereq/install.sh" prepare-rekor "$cache" --private-sigstore)
helm install rekor-tiles "$rekor_chart" -n prt-rekor --create-namespace --wait \
  -f "$prereq/rekor-posix.yaml" -f "$REKOR_PUBLISHER_VALUES" \
  --set-file "provider-materials.rekor.tlsCertificate=$REKOR_TLS_CERT" \
  --set-file "provider-materials.rekor.tlsPrivateKey=$REKOR_TLS_KEY" \
  --set-file "provider-materials.rekor.signingPrivateKey=$REKOR_CHECKPOINT_KEY"

helm install iori-kyverno-zot-materials "$prereq/helm/provider-materials" -n prt-kyverno --wait \
  --set profile=kyverno --set-file "sigstoreCABundle=$SIGSTORE_TRANSPORT_CA_BUNDLE"
helm install iori-kyverno "$cache/kyverno-3.10.0.tgz" -n prt-kyverno --wait \
  -f "$prereq/kyverno.yaml" -f "$prereq/kyverno-private-sigstore.yaml" \
  --set crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false
```

В `IORI_IMAGE_TRUST_VALUES` задайте `imageAdmission.base.enabled: true`, `rekorURL: https://rekor-tiles.prt-rekor.svc.cluster.local`, `tufMirror` утверждённого зеркала, открытый `publicKey` издателя, `trustedRoot` и `tufRoot`, а также `registrySecrets: [iori-zot-admission-read]`. Используйте тот же `trusted_root.json` у издателя, в ветке TUF и в политике. Проверки журнала и SCT остаются включёнными.

Для приёмки профиля включите CNI с поддержкой NetworkPolicy и закройте публичный egress у издателя и Kyverno. Проверьте доступ к приватным Zot, TUF и Rekor и отказ запроса к журналу из постороннего namespace. Подпишите тестовый образ в Zot. Проверьте, что допуск принимает его digest и отклоняет образ без подписи либо из другой доверенной ветки. Сетевой профиль Rekor разрешает вход издателю и Kyverno и закрывает исходящий трафик журнала.

```bash
python3 -B "$prereq/helm/provider-materials/tests/verify-kyverno.py" \
  "$cache/kyverno-3.10.0.tgz" --rekor-chart "$cache/rekor-tiles-1.3.3.tgz"
```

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
