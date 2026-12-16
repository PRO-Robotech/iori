# Первичная инициализация ключей в OpenBao

Релиз `bao-agent-keys` устанавливается отдельно в `prt-iori`, `prt-kaname` и
`prt-envoy` после настройки ролей Kubernetes Auth и каталога KV v2 в OpenBao.
Чарту нужны `adapterImage` с SHA-256 digest и доступ Helm на чтение публичного
`ConfigMap/openbao-ca` в `prt-openbao`. Источником CA служит неизменяемый
ConfigMap релиза `openbao-materials`.

## Порядок установки

Подготовьте материалы приложения и установите `bao-agent-keys`
непосредственно перед соответствующим Helm-релизом.
Используйте `--wait` без `--wait-for-jobs`. Обычный Job ожидает первый Pod
приложения, пока Helm завершает установку подготовительного релиза.

```bash
helm install --create-namespace --wait bao-agent-keys "$prereq/helm/bao-agent-keys" -n prt-kaname \
  --set-string "adapterImage=$IORI_ADAPTER_IMAGE"
# Затем helm install kaname в prt-kaname.

helm install --create-namespace --wait bao-agent-keys "$prereq/helm/bao-agent-keys" -n prt-iori \
  --set-string "adapterImage=$IORI_ADAPTER_IMAGE"
# Затем helm install iori в prt-iori.

helm install --create-namespace --wait bao-agent-keys "$prereq/helm/bao-agent-keys" -n prt-envoy \
  --set-string "adapterImage=$IORI_ADAPTER_IMAGE" \
  --set-string "envoyGatewayImage=$IORI_ENVOY_GATEWAY_IMAGE"
helm install --create-namespace --wait --no-hooks envoy "$prereq/helm/gateway-helm-v1.10.1.tgz" -n prt-envoy \
  -f "$prereq/envoy-gateway.yaml" \
  --set topologyInjector.enabled=false,config.envoyGateway.provider.kubernetes.proxyTopologyInjector.disabled=true \
  --set-string "global.images.envoyGateway.image=$IORI_ENVOY_GATEWAY_IMAGE"
```

`IORI_ENVOY_GATEWAY_IMAGE` — образ Iori Envoy Gateway с поддержкой файла
HMAC и закреплённым SHA-256 digest. Политика допуска в `prt-envoy` принимает
точно этот образ. После установки приложения проверьте завершение Job
`bao-agent-keys` в его namespace.

## Выпуск и повторное использование ключей

Init-контейнер Job использует Kubernetes JWT и читает только заданный
Deployment в своём namespace. Он сверяет владельца Helm и ServiceAccount
приложения, шаблон контейнера и наличие реплики в текущем поколении
Deployment. На одну попытку ожидания отведено до четырёх минут.

Затем OpenBao Agent выполняет Kubernetes auto-auth по отдельному JWT и
обслуживает адаптер через Unix-сокет в памяти Pod. Первый Pod Job создаёт
недостающие записи через CAS 0 и закрывает инициализацию. Второй Pod с новым
входом проверяет сохранённые версии в режиме чтения. Kubernetes останавливает
Agent при завершении основного контейнера Job. Envoy получает свой ключ через
отдельный Agent с ролью `envoy-reader`. Этот Agent пишет 32 байта HMAC в
`/run/iori/envoy-hmac/hmac-secret` в памяти Pod до запуска Envoy. Envoy монтирует
этот каталог только для чтения.
[OpenBao Agent](https://openbao.org/docs/agent-and-proxy/agent/apiproxy/)
[Native sidecars в Kubernetes](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/)

При первой установке Helm создаёт пустой ConfigMap состояния. После проверки
ключей адаптер сохраняет `phase: ready`, `format: "1"` и делает ConfigMap
неизменяемым. Helm сохраняет состояние при удалении релиза. Повторная установка
с этим состоянием проверяет существующие ключи. Обновление релиза проверяет
ConfigMap при рендеринге. Заранее существующий пустой, изменяемый, повреждённый
или чужой ConfigMap останавливает рендеринг.

Проверка рендеринга на локальном имитаторе Kubernetes API запускается из корня
репозитория командой `python3 deploy/kind-mvp/prerequisites/helm/bao-agent-keys/tests/render.py`.
