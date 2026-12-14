# Установить узловой CRI guard

Пакет v17 содержит `bin/iori-runtime-guard` для Linux amd64. Guard принимает CRI RuntimeService и ImageService от kubelet на одном Unix-сокете, проверяет CREATE допущенных контейнеров и сохраняет выбранный containerd манифест перед Start. Узловой процесс выдаёт записи текущей эпохи через закрытый mTLS-вход `POST /v1/container-create:read`. [Проверка пакета и подписи](platform.md#собрать-и-проверить-пакет-компонентов) · [Контракт истории CREATE](../product/production/platform-adapters.md)

## Подготовить узел

Используйте зарегистрированный worker с доступом к действующему Kubernetes API. Введите узел в обслуживание и завершите размещённые на нём нагрузки перед сменой runtime. Сохраните точные `metadata.uid` Node и каждого разрешённого namespace из API. `nodeName` должен совпадать с `spec.nodeName` Pod на этом узле.

Запускайте отдельно штатный containerd `2.2.10-k3s1` из закреплённого K3s `v1.34.13+k3s1` через распакованный `bin/containerd`. K3s использует имя запуска для выбора команды общего бинарника. Включите этот же каталог в `PATH` узлового сервиса для `runc` и shim. Возьмите настройки CRI образов, CNI, snapshotter и runtime handlers из конфигурации этого K3s. Подготовьте новый каталог данных containerd. Укажите прямой digest sandbox-образа в `pinned_images.sandbox` и включите `use_local_image_pull = true`. Перенесите настройки доверенных реестров и CNI для данного узла. [Сборка бинарников K3s](https://github.com/k3s-io/k3s/blob/v1.34.13%2Bk3s1/scripts/build#L115-L126) · [Версия containerd](https://github.com/k3s-io/k3s/blob/v1.34.13%2Bk3s1/go.mod#L8-L11) · [Шаблон containerd v3](https://github.com/k3s-io/k3s/blob/v1.34.13%2Bk3s1/pkg/agent/templates/templates.go#L181-L248)

Разместите backend в `/run/iori-containerd/containerd.sock` с отдельным каталогом владельца процесса `0700`. Guard держит блокировку этого каталога и оставляет в нём маркер инкарнации до остановки соответствующего процесса containerd. Запускайте guard на хосте в PID namespace runtime с доступом к его `/proc`. Kubelet получает только `/run/iori-runtime-guard/cri.sock`. Закройте доступ Pod, preload, `ctr` и других узловых клиентов к нативным операциям с образами, контейнерами и задачами. Проведите загрузку образов kubelet через ImageService guard. Контроль этого доступа нужен на всём интервале CREATE, подтверждения записи и Start.

На узле установите бинарник и подготовьте каталоги. Хранилище журнала должно поддерживать `fsync` и атомарное переименование без замены файла. Сохраните его при перезапуске или обновлении процесса.

```bash
install -o root -g root -m 0755 "$IORI_BUNDLE/bin/iori-runtime-guard" /usr/local/sbin/iori-runtime-guard
install -d -o root -g root -m 0700 /etc/iori/runtime-guard /var/lib/iori-runtime-guard
```

## Настроить доверие и правила допуска

Выделите узлу отдельное удостоверение Kubernetes. Через ClusterRole и ClusterRoleBinding дайте `get` на `nodes` с `resourceNames` для точного `nodeName` и `get` на `namespaces` со списком закреплённых namespace. В каждом таком namespace дайте `get` на `pods` через Role и RoleBinding. Guard сверяет UID Node по API до и после проверки области Pod. Сохраните CA Kubernetes и ограниченный bearer token в файлах узла. Обновляйте token до истечения и сохраняйте права `0400` или `0600` для владельца процесса. [Права Kubernetes RBAC](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources)

Профиль `managed: true` проверяет обычный контейнер `app`. Возьмите ссылку платформенного manifest из допущенного плана и укажите её в Pod в форме `registry/repository@sha256:…`. Guard связывает точный Pod UID, переданную kubelet ссылку, CRI config digest и манифест, выбранный containerd. Для двух init-контейнеров закрепите `containerName`, образ и OCI config digest. Сохраняйте соответствие namespace идентификатору `accountId` и имени ServiceAccount идентификатору `applicationId`.

`podName` и `podUid` закрепляют конкретный Pod. Для заменяемых Pod оставьте оба поля пустыми и закрепите `serviceAccountName`. Ограничьте использование этого ServiceAccount и создание соответствующих Pod доверенным контроллером и admission. `managed: false` допускает только контейнеры из `exemptions`, включая служебные workload узла. Для каждого задайте точные поля Pod или ServiceAccount, имя контейнера, прямую ссылку platform manifest, отдельный config digest и признак `init`. Укажите те же ссылки в Pod spec, включая образ Vault Agent в Injector. Каждый допущенный контейнер получает запись CREATE до Start. Неизвестный namespace, попытка и неподтверждённый контейнер получают отказ.

Настройте TLS 1.3 для чтения журнала. У сертификата сервера должны быть DNS SAN для имени входа и единственный URI SAN `peerUri`. У сертификата наблюдателя задайте другой единственный URI SAN `callerUri`. Укажите собственный CA клиентских удостоверений в `clientCAFile` и храните закрытый ключ сервера с правами `0400` или `0600`. Подключите вход только к сети доверенного наблюдателя.

Поместите конфигурацию в `/etc/iori/runtime-guard/config.json` с правами `0600`. В примере замените UID, адреса, ссылки и digest значениями площадки. Числовые UID на обоих Unix-соединениях должны совпадать с эффективным UID guard. Профиль ниже использует root для трёх процессов. `scopeFile` guard записывает атомарно с правами `0600` в каталоге процесса. Задайте `timeout` до `30s` и базовый `mutationTimeout` от `timeout` до `10m`. Для `StopContainer` guard добавляет к нему настроенный kubelet grace period. Для остановки и удаления используйте полные идентификаторы контейнеров и sandbox.

```json
{
  "version": 1,
  "installationId": "iori-prod",
  "clusterId": "k3s-prod",
  "nodeUid": "node-uid-from-api",
  "runtime": {
    "socket": "/run/iori-containerd/containerd.sock",
    "nodeName": "worker-01",
    "peerUid": 0
  },
  "frontend": {
    "socket": "/run/iori-runtime-guard/cri.sock",
    "clientUid": 0
  },
  "journalDirectory": "/var/lib/iori-runtime-guard",
  "scopeFile": "/run/iori-runtime-guard/scope.json",
  "timeout": "10s",
  "mutationTimeout": "2m",
  "birthListener": {
    "listen": {
      "address": "10.20.30.44:9444",
      "certificateFile": "/etc/iori/runtime-guard/server.crt",
      "keyFile": "/etc/iori/runtime-guard/server.key",
      "clientCAFile": "/etc/iori/runtime-guard/observer-ca.crt"
    },
    "peerUri": "spiffe://iori.example/runtime-guard/worker-01",
    "callerUri": "spiffe://iori.example/runtime-observer"
  },
  "kubernetes": {
    "origin": "https://control.example:6443",
    "caFile": "/etc/iori/runtime-guard/kubernetes-ca.crt",
    "tokenFile": "/etc/iori/runtime-guard/kubernetes.token",
    "namespaces": {
      "account-a": {
        "uid": "account-namespace-uid-from-api",
        "managed": true,
        "exemptions": [
          {
            "podName": "",
            "podUid": "",
            "serviceAccountName": "iap-aaaaaaaaaaaaaaaaa",
            "containerName": "iori-launch-init",
            "image": "registry.example/platform/iori-launch-init@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "configDigest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "init": true
          },
          {
            "podName": "",
            "podUid": "",
            "serviceAccountName": "iap-aaaaaaaaaaaaaaaaa",
            "containerName": "vault-agent-init",
            "image": "registry.example/platform/vault-agent@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "configDigest": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "init": true
          }
        ]
      }
    }
  }
}
```

## Перевести kubelet на guard

В примере systemd `iori-containerd.service` запускает закреплённый внешний containerd и сигнализирует о готовности через `Type=notify`. Для его backend задайте `RuntimeDirectory=iori-containerd` и `RuntimeDirectoryMode=0700`. Укажите этот же сокет в `[grpc].address` конфигурации containerd. Сохраните зависимости и параметры штатного сервиса containerd для cgroup и CNI. [Unit containerd закреплённой версии](https://github.com/k3s-io/containerd/blob/203605655a9ab5f95ef12485464f9b0ec78f634d/containerd.service)

Установите `/etc/systemd/system/iori-runtime-guard.service`.

```ini
[Unit]
Description=Iori runtime CREATE guard
BindsTo=iori-containerd.service
After=iori-containerd.service

[Service]
User=root
Group=root
UMask=0077
RuntimeDirectory=iori-runtime-guard
RuntimeDirectoryMode=0700
StateDirectory=iori-runtime-guard
StateDirectoryMode=0700
ExecStart=/usr/local/sbin/iori-runtime-guard --config /etc/iori/runtime-guard/config.json
```

В drop-in узлового сервиса K3s добавьте `Requires=iori-runtime-guard.service` и `After=iori-runtime-guard.service` в секцию `[Unit]`. Укажите оба endpoint в действующем конфигурационном файле K3s. `container-runtime-endpoint` переводит K3s на внешний CRI. [Флаги K3s v1.34.13+k3s1](https://github.com/k3s-io/k3s/blob/v1.34.13%2Bk3s1/pkg/cli/cmds/agent.go#L131-L144)

```yaml
container-runtime-endpoint: /run/iori-runtime-guard/cri.sock
image-service-endpoint: /run/iori-runtime-guard/cri.sock
```

После `systemctl daemon-reload` запустите `iori-runtime-guard.service`, дождитесь нового `scopeFile` и проверьте frontend командой `k3s crictl --runtime-endpoint unix:///run/iori-runtime-guard/cri.sock --timeout 15s version`. Затем поднимите узловой сервис K3s с указанными зависимостями. Проверьте URI сервера и передайте наблюдателю текущие `installationId`, `clusterId`, `nodeUid`, `runtimeEpoch` и `runtimeIncarnation` из защищённого `scopeFile`. Верните узел в планирование для проверочной нагрузки штатного контроллера. По точному container ID, UID Pod, sandbox и номеру попытки запросите историю mTLS-наблюдателем. Проверьте SHA-256 платформенного манифеста, текущий `scope` и время сохранения записи до CRI StartedAt. Для отклонённого CREATE проверьте отсутствие записи и старта. [Параметры CRI клиента](https://github.com/kubernetes-sigs/cri-tools/blob/v1.34.0/cmd/crictl/main.go#L231-L250)

Guard сериализует изменение образов и жизненного цикла. Пока выполняется `PullImage` или остановка, другие мутации ждут в пределах срока вызова kubelet. Неопределённый результат мутации или записи закрывает эпоху. Для восстановления снимите узел с размещения, остановите kubelet и guard, запустите новый процесс containerd и поднимите guard с тем же долговечным корневым каталогом журнала. Guard выделит новую эпоху и новый каталог. Создайте нагрузки заново и передайте наблюдателю новый `scopeFile`. Запись предыдущей эпохи сохраняется для аудита.

## Подтвердить запуск процесса после launcher

Для Linux amd64 с BTF и поддержкой eBPF `sched_process_exec` настройте отдельный runtime handler containerd и сопоставленный Kubernetes RuntimeClass. На этом handler `runc` запускает OCI `createRuntime` hook до первого exec задачи. Настройте вызов установленного бинарника `iori-runtime-guard --exec-hook --exec-socket /run/iori-runtime-guard/exec.sock --exec-bundle-root /run/iori-containerd/io.containerd.runtime.v2.task/k8s.io`. Подставьте фактический корень OCI bundle данного backend и сохраните закрытые права каталога сокета.

В конфигурацию guard добавьте объект `execObservation`. В `socket` и `bundleRoot` укажите те же пути, что в hook. В `runtimeClass` укажите имя RuntimeClass, в `launcherSha256` — SHA-256 исполняемого файла из утверждённого launcher carrier. `applications` связывает каждый допущенный платформенный OCI digest в форме `registry/repository@sha256:…` с его точными полями `path` и `sha256`. `path` указывает абсолютный путь к ELF приложения в корне образа без символических ссылок. Размер ELF приложения может достигать 128 МиБ, размер launcher — 64 МиБ. Ожидаемый SHA-256 — 64 строчных шестнадцатеричных символа.

У владельца шаблона укажите `render.runtimeClassName` с тем же именем и `render.readOnlyRootFilesystem: true`. Guard подтверждает текущий Start только для штатного контейнера `app` выбранного класса. Читатель использует прежние удостоверения mTLS и `POST /v1/container-exec:read` с тем же ключом записи CREATE. В проверке запуска подтвердите один успешный переход с закреплённого launcher к закреплённому ELF на текущей задаче containerd. Проверьте отсутствие подтверждения при ошибке launcher, отсутствии приложения или остановке задачи. При перезапуске узлового наблюдателя подтвердите, что читатель использует новую эпоху.

Для чтения завершившегося защищённого Job задайте `execObservation.terminalReaderUri` с отдельным удостоверением владельца Job. Его точный SPIFFE URI должен отличаться от `birthListener.callerUri` и `birthListener.peerUri`, а CA сертификата должен входить в `birthListener.listen.clientCAFile`. В управляемом namespace выдайте узловому удостоверению Kubernetes право `get` на `jobs` группы `batch`. Guard сопоставляет контролирующую ссылку Pod с UID существующего Job, его защищённым шаблоном Prepare v1 и закреплённым RuntimeClass.

Владелец запрашивает `POST /v1/container-exec-terminal:read` по точному ключу CREATE текущей эпохи и сверяет UID Job. Запись становится доступна после подтверждения Start, наблюдения двух закреплённых exec и выхода init-группы. Журнал сохраняет её после очистки задач runtime. При ошибке сохранения терминального доказательства этот маршрут закрывается до смены эпохи.

## Включить наблюдение cgroup защищённого Job Pod

Добавьте в конфигурацию guard объект `jobPodCgroup`. Без этого объекта режим выключен. Укажите тот же RuntimeClass, что в `execObservation.runtimeClass`, и настройте `execObservation.terminalReaderUri` по предыдущему разделу. В `runtimeHandler` укажите точное значение поля `handler` объекта RuntimeClass. [Контракт Kubernetes RuntimeClass](https://github.com/kubernetes/kubernetes/blob/v1.34.13/staging/src/k8s.io/api/node/v1/types.go#L25-L47)

```json
{
  "jobPodCgroup": {
    "driver": "systemd",
    "runtimeClass": "iori-job",
    "runtimeHandler": "iori-job-runc"
  }
}
```

Используйте штатный sandbox controller `podsandbox` и runtime type `io.containerd.runc.v2` на выделенном handler. Явно задайте `SystemdCgroup = true` для `"driver": "systemd"` или `SystemdCgroup = false` для `"driver": "cgroupfs"`. Согласуйте выбранный драйвер с драйвером kubelet и общим значением, которое публикует CRI. Используйте иерархию kubelet `kubepods` с cgroup для каждого Pod. Guard должен видеть хостовые `/sys/fs/cgroup` и `/proc` из пространств имён runtime. Для профиля требуется cgroup v2 и поддержка `openat2`, идентификатора монтирования в `statx` и `pidfd`. [Настройки K3s containerd](https://github.com/k3s-io/k3s/blob/v1.34.13%2Bk3s1/pkg/agent/templates/templates.go#L216-L235) · [Общий драйвер CRI](https://github.com/k3s-io/containerd/blob/203605655a9ab5f95ef12485464f9b0ec78f634d/internal/cri/server/runtime_config_linux.go#L27-L63) · [Иерархия cgroup v2](https://docs.kernel.org/6.6/admin-guide/cgroup-v2.html#un-populated-notification)

Добавьте узловому Kubernetes-удостоверению `get` на `runtimeclasses` группы `node.k8s.io` через ClusterRole и ClusterRoleBinding. Ограничьте правило `resourceNames` точным именем из `jobPodCgroup.runtimeClass`. Guard использует уже настроенный доступ к Node, namespace, Pod и Job. Перед публикацией нового `scopeFile` guard проверяет UID Node и указанную пару RuntimeClass и handler по доверенному Kubernetes API. Через закрытый Unix-сокет он сверяет общий драйвер CRI, наличие выбранного handler и его фактическую настройку `SystemdCgroup`. При несоответствии запуск завершается ошибкой до открытия frontend. [Права Kubernetes RBAC](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources) · [Status закреплённого containerd](https://github.com/k3s-io/containerd/blob/203605655a9ab5f95ef12485464f9b0ec78f634d/internal/cri/server/status.go)

После успешного `RunPodSandbox` привязка требует живую задачу песочницы и сверку точного Pod, Job, ServiceAccount и `status.qosClass` из Kubernetes. Локальный читатель Guard `ReadJobPodCgroup` возвращает `empty` или `populated` для закреплённого поддерева после подтверждённого `StopPodSandbox`. Для чтения песочница должна оставаться доступной в CRI в состоянии `NOTREADY`. `RemovePodSandbox` освобождает привязку, после Stop она доступна до двух минут. Для запуска и остановки сохраняется результат нативного CRI. Снимок фиксирует состояние одного поддерева в момент чтения. Закрытие Job и долговременное доказательство требуют отдельного барьера.
