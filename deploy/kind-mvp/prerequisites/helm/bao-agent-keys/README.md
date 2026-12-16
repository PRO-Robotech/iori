# Первичная инициализация ключей в OpenBao

Релиз `bao-agent-keys` устанавливается отдельно в `prt-iori`, `prt-kaname` и
`prt-envoy` после настройки ролей Kubernetes Auth и каталога KV v2 в OpenBao.
Чарту нужны `adapterImage` с SHA-256 digest и доступ Helm на чтение публичного
`ConfigMap/openbao-ca` в `prt-openbao`. Источником CA служит неизменяемый
ConfigMap релиза `openbao-materials`.

Каждая установка запускает Job `bao-agent-keys` с двумя последовательными Pod.
Первый создаёт недостающие записи при первом запуске и закрывает инициализацию.
Второй с новым входом проверяет уже сохранённые версии в режиме только чтения.
OpenBao Agent выполняет
Kubernetes auto-auth по выделенному JWT и обслуживает адаптер через Unix-сокет
в памяти Pod. Адаптер использует отдельный Kubernetes JWT для чтения и записи
состояния `ConfigMap/bao-agent-keys-state` в своём namespace. Job завершается
вместе с адаптером, Kubernetes останавливает Agent по завершении Job.
[OpenBao Agent](https://openbao.org/docs/agent-and-proxy/agent/apiproxy/)
[Native sidecars в Kubernetes](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/)

При первой установке Helm создаёт пустой ConfigMap состояния. После проверки
ключей адаптер сохраняет `phase: ready`, `format: "1"` и делает ConfigMap
неизменяемым. Helm сохраняет состояние при удалении релиза. Повторная установка
при наличии этого состояния запускает проверку существующих ключей. Заранее
существующий пустой, изменяемый, повреждённый или чужой ConfigMap останавливает
рендеринг.

Проверка рендеринга на локальном имитаторе Kubernetes API запускается из корня
репозитория командой `python3 deploy/kind-mvp/prerequisites/helm/bao-agent-keys/tests/render.py`.
