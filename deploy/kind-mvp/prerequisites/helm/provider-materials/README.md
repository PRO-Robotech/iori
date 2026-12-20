# Материалы провайдеров для Kind

В [профиле Kind](../../../../../docs/deployment/openbao-kind.md#последовательность-установки) каждый родительский чарт поставляет материалы своего компонента. Отдельная установка `provider-materials` не требуется.

| Релиз | Назначение |
| --- | --- |
| `trust-manager` в `prt-trust-manager` | Резервирует каталог открытых CA. Контроллер trust-manager синхронизирует Bundle. |
| `openbao` в `prt-openbao` | Управляет инициализацией, доступом к долям Shamir, выпуском сертификатов и правилами доставки доверия. |
| `zot` в `prt-zot` | Настраивает TLS, проверку токенов Kubernetes и публикацию служебного образа. |
| `iori-kyverno` в `prt-kyverno` | Подключает CA Zot, помощник для реестра и краткоживущее удостоверение ServiceAccount. |

После инициализации `postStart` сохраняет пять долей с порогом три в неизменяемом
`Secret/openbao-shamir` на одноразовом Kind. Это позволяет открыть хранилище
после перезапуска. Владелец доступа ко всему этому Secret получает полный
порог, поэтому данный профиль требует изолированной среды. Helm хранит
правила доступа. Значения долей и начальный привилегированный токен в релиз
не передаются.

Начальный TLS OpenBao выпускает cert-manager. После инициализации OpenBao публикует открытые CA в `prt-trust-manager/openbao-trust-source`. Издатель рабочего сертификата OpenBao доставляется в `trust-openbao-server`. [Описание вызовов и прав](../../../../../docs/deployment/openbao-bootstrap-calls.md#как-создаётся-и-распространяется-доверие-openbao) охватывает первый запуск, проверку цепочки и доступ к долям. За выпуск рабочих сертификатов отвечают [cert-manager и OpenBao](../bao-certificates/README.md).

## Доверие Zot и Kyverno

В `prt-kyverno` Pod admission-контроллера получает открытый CA из `ConfigMap/trust-zot-server` и Docker-конфигурацию из `ConfigMap/iori-zot-admission-ca`. Поле `credHelpers` выбирает `iori-zot` для `zot.prt-zot.svc.cluster.local:5000`. Помощник читает актуальный токен из проекции kubelet с аудиторией `https://zot.prt-zot.svc.cluster.local:5000/verifier`. [Удостоверение ServiceAccount](../../zot-workload-identity.md)

## Envoy Gateway 1.10.1

В `prt-envoy` релиз `envoy` объявляет объекты Certificate и резервирует ConfigMap `bao-agent-keys-state`. [Контроллер OpenBao](../bao-agent-keys/README.md) проверяет Deployment и готовит ключ OIDC. Для xDS, прокси и ограничения частоты отдельные сертификаты выпускает cert-manager с подписью OpenBao. Контроллеру Envoy доступен только результат работы Agent в томе в памяти. Agent получает короткоживущий токен для `iori://kind/envoy-reader`, дожидается готовности записи и читает одну версию ключа HMAC. Повторный запуск использует ту же запись. Отдельный профиль `envoy` в этом чарте удалён.

Точные параметры приведены в [порядке установки](../../../../../docs/deployment/openbao-kind.md). Штатный чарт Envoy устанавливается с `--no-hooks`, чтобы не запускать штатный генератор сертификатов. Проверка профиля сверяет архив и выбранные образы, удостоверение Agent, режим доступа к тому и отсутствие Secret в манифестах.

```bash
python3 -B helm/provider-materials/tests/verify-envoy.py helm/gateway-helm-v1.10.1.tgz
```
