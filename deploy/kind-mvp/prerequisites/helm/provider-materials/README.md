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
`Certificate/tls-openbao-bootstrap-server`, назначение, издателя, имена сервиса и срок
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

В `prt-envoy` сначала устанавливаются `bao-certificates` и `bao-agent-keys`. Для xDS, прокси и ограничения частоты отдельные сертификаты выпускает cert-manager с подписью OpenBao. Контроллеру Envoy доступен только результат работы Agent в томе в памяти. Agent получает короткоживущий токен для `iori://kind/envoy-reader`, дожидается готовности записи и читает одну версию ключа HMAC. Повторный запуск использует ту же запись. Отдельный профиль `envoy` в этом чарте удалён.

Точные параметры приведены в [порядке установки](../../../../../docs/deployment/openbao-kind.md). Штатный чарт Envoy устанавливается с `--no-hooks`, чтобы не запускать штатный генератор сертификатов. Проверка профиля сверяет архив и выбранные образы, удостоверение Agent, режим доступа к тому и отсутствие Secret в манифестах.

```bash
python3 -B helm/provider-materials/tests/verify-envoy.py helm/gateway-helm-v1.10.1.tgz
```
