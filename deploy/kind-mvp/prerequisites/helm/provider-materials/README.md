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
Zot принимает токены Kubernetes. Релизы с паролями Zot и HMAC в
Kubernetes Secret в этот профиль установки не входят.

## Исторические профили

Ниже сохранены сведения о предыдущих конфигурациях для проверки их замены.
Для воспроизведения текущего кандидата используйте только указанную выше
инструкцию стенда.

Установите cert-manager и релиз `iori-kind-certificates` в `prt-openbao` и `prt-zot`. Дождитесь актуального `Ready=True` у `Certificate/iori-kind-openbao` и `Certificate/iori-kind-zot`. Затем установите материалы перед штатным чартом соответствующего провайдера.

```bash
helm install openbao-materials ./helm/provider-materials -n prt-openbao --create-namespace --wait --set profile=openbao
helm install zot-materials ./helm/provider-materials -n prt-zot --create-namespace --wait --set profile=zot
```

Cert-manager выпускает сертификаты в TLS Secrets `openbao-tls` и `zot-tls`. Штатные чарты монтируют выданные сертификаты и ключи напрямую. `provider-materials` сверяет `Certificate`, его `Issuer`, срок действия и имена сервиса. В профиле Zot чарт публикует `ca.crt` из выданного TLS Secret в `ConfigMap/zot-ca`. В профиле OpenBao чарт резервирует `ConfigMap/openbao-ca`, а обработчик `postStart` после снятия печати публикует туда проверенный открытый `ca.crt` из смонтированного сертификата. Обработчик закрепляет ConfigMap как неизменяемый. У каждого профиля свой CA. [Выпуск и обновление сертификатов](https://cert-manager.io/docs/usage/certificate/)

Профиль OpenBao требует Kubernetes 1.30 или новее. Перед первой инициализацией `postStart` проверяет план начальной настройки и резервирует `Secret/openbao-shamir` в `prt-openbao`. Политика допуска Kubernetes разрешает сервисному аккаунту `prt-openbao/openbao` создавать только этот пустой объект. После инициализации обработчик записывает пять оригинальных долей Shamir с порогом три и выставляет `immutable: true`. При следующих запусках обработчик использует сохранённые доли для снятия печати. Инициализированному хранилищу требуется завершённая запись с исходными долями. При неопределённом результате `sys/init` обработчик сохраняет отметку о попытке, чтобы следующий запуск не повторил инициализацию. Сервисный аккаунт может читать и изменять по имени только `Secret/openbao-shamir` и `ConfigMap/openbao-ca`.

Zot читает `zot-htpasswd/htpasswd`. Клиентские учётные данные находятся в `zot-iori-reader` и `zot-iori-publisher`, у каждой записи стандартные поля `username` и `password`. Права на репозиторий задаются в штатном чарте Zot.

Опубликованные ConfigMap CA и учётные данные Zot неизменяемы. При повторной установке чарт сверяет их владельца и состояние. Cert-manager продлевает серверные сертификаты в прежних TLS Secrets. Helm читает объекты `Certificate` для обоих профилей и `Secret` для профиля Zot. Рендер профиля Zot содержит данные Basic Auth, поэтому проверка обрабатывает его без печати секретов.

Для Kind с kubelet OIDC `Certificate/iori-kind-zot` содержит DNS SAN `zot.prt-zot.svc.cluster.local` и IP SAN `10.96.0.50`. После выпуска добавьте открытый CA Zot в доверие containerd на узле до первого использования приватного реестра.

```bash
helm install zot-materials ./helm/provider-materials -n prt-zot --create-namespace --wait \
  --set profile=zot,zotWorkloadIdentity=true
```

Helm публикует `zot-ca` по выданному `zot-tls` и открывает штатные GET discovery и JWKS для Zot до первого запроса токена. Право на выдачу токена kubelet остаётся в релизе Iori.

## Доступ Kyverno к Zot

После `zot-materials` и перед установкой Kyverno установите профиль в `prt-kyverno`.

```bash
helm install iori-kyverno-zot-materials ./helm/provider-materials -n prt-kyverno --create-namespace --wait --set profile=kyverno
```

Helm читает штатные `prt-zot/zot-ca` и `prt-zot/zot-iori-reader`, затем доставляет `ConfigMap/iori-zot-admission-ca` и `Secret/iori-zot-admission-read`. Secret содержит учётные данные `iori-reader` для `zot.prt-zot.svc.cluster.local:5000`. Файл `kyverno.yaml` монтирует открытый CA в каталог доверия admission controller. Укажите имя Secret в `imageAdmission.base.registrySecrets` основного релиза Iori. [Чистая установка Kind](../../README.md#установка-зависимостей)

В режиме `kyvernoWorkloadIdentity=true` профиль `kyverno` читает только открытый `prt-zot/zot-ca`. В тот же ConfigMap он кладёт Docker-конфигурацию для точного адреса Zot. Admission controller получает текущий токен из штатной проекции kubelet. [Установка профиля с удостоверением ServiceAccount](../../zot-workload-identity.md)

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
