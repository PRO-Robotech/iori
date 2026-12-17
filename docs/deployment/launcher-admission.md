# Допуск запуска и доставки значений

Начиная с пакета v32 владелец площадки устанавливает webhook `iori-launch-admission` как отдельный Deployment и ServiceAccount, запуская образ `iori-controller` в режиме `admission`. Kubernetes вызывает его по mTLS. Для прямой доставки webhook добавляет init-контейнер по утверждённому профилю и проверяет итоговый Pod. Для лабораторного JWT login он нормализует монтирования после Vault Injector v1.7.6. До включения webhook ограничьте создание и изменение управляемых workload учётными записями внешнего контроллера и настройте независимый допуск D6. Он подтверждает происхождение Pod, активное назначение, профиль ревизии и точный шаблон запуска. [Прямая доставка](../product/production/vault-contract.md#прямая-доставка-значений-в-pod) · [Контракт workload](../product/production/vault-contract.md#план-запуска-процесса)

## Установить сервис

Подготовьте отдельный операторский namespace `IORI_NAMESPACE` и держите его вне списка управляемых namespace приложений. Опубликуйте образ из проверенного пакета. Подготовьте сертификат сервиса с DNS SAN `iori-launch-admission.<namespace>.svc`, закрытый ключ и CA для клиентских сертификатов kube-apiserver. Клиентский сертификат должен содержать единственный URI SAN, указанный в `callerUri`. Используйте выделенную цепочку доверия площадки. [Kubernetes admission и mTLS](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#authenticate-api-servers)

В `launch-admission.json` перечислите точные namespace по `accountId`. Для `carrierImage` возьмите целевой репозиторий и digest `iori-launch-init` из проверенного `release.json`. Для прямой установки оставьте `vaultAgentImage` пустым и передайте непустой `directApprovals`. В каждой записи укажите `namespace`, `serviceAccount`, `profileId`, `profileDigest`, `launchPlanDigest`, `assignmentGeneration`, `revision`, `configMap`, `materialDigest`, `subjectTokenAudience`, `applicationImage`, точный массив `applicationArgs`, `runtimeClassName`, числовые `runAsUser` и `runAsGroup` из утверждённого Pod template. Поколение и ревизия передаются десятичными строками. Если в смешанной установке у ServiceAccount есть прямой профиль, этот ServiceAccount использует прямую доставку во всех окружениях. ConfigMap с материалом создаёт провижионер. В нём хранятся параметры доставки и открытый материал доверия. Проекция токена монтируется только в контейнер доставки.

В лабораторной конфигурации ниже укажите проверенный digest образа Vault Agent и тот же образ в Injector. Единственный Kubernetes Secret, который может монтировать агент в этой схеме, содержит его материалы TLS. [Пример лабораторного Deployment](../product/production/vault-contract.md#пример-deployment-с-vault-agent-injector)

```json
{
  "version": 1,
  "listen": {
    "address": "0.0.0.0:8443",
    "certificateFile": "/var/run/iori/launch-admission/tls.crt",
    "keyFile": "/var/run/iori/launch-admission/tls.key",
    "clientCAFile": "/var/run/iori/launch-admission/apiserver-ca.crt"
  },
  "callerUri": "spiffe://cluster01.example/kube-apiserver/admission",
  "namespaces": ["acc0123456789abcdefg"],
  "carrierImage": "registry.example.com/platform/iori-launch-init@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "vaultAgentImage": "registry.example.com/platform/vault@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
}
```

```bash
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-controller:iori-controller" \
  "docker://$IORI_CONTROLLER_REPOSITORY:$IORI_REVISION"
kubectl -n "$IORI_NAMESPACE" create secret generic iori-launch-admission-material \
  --from-file=launch-admission.json --from-file=tls.crt \
  --from-file=tls.key --from-file=apiserver-ca.crt
python3 scripts/render-release-components.py launch-admission --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_CONTROLLER_REPOSITORY" > launch-admission-k8s.json
kubectl apply -f launch-admission-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-launch-admission --timeout=2m
```

При ротации сертификатов выпустите новый Secret и передайте его имя в `--secret` при повторном рендере. Новые реплики загружают материалы при старте. Держите обе реплики на доступных узлах и проверьте создание Pod во время замены одной реплики.

## Измерить время запуска Pod

При доставке через Iori контейнер `iori-launch-init` копирует программу запуска в `launcher-bin`. Контейнер `iori-delivery` проверяет план, получает разрешённый набор значений и публикует его в `/vault/secrets`. Основной контейнер подключает программу и подготовленные файлы только для чтения. Проверка образов при допуске Pod завершается до старта этих контейнеров.

В журнале `iori-delivery` найдите `Iori delivery completed`. Поле `prepare_ms` измеряет вызов сервиса вместе с передачей и проверкой ответа, `publish_ms` измеряет локальную запись результата. По тому же `trace` найдите `Iori workload Prepare completed` в журнале сервиса доставки. Метка получена из идентификатора попытки. В журнал не попадают токены, имена ключей или значения.

| Поле сервиса, мс | Что измеряется |
|---|---|
| `elapsed_ms` | Время обработки запроса до записи ответа |
| `token_review_ms` | Проверка двух токенов Pod |
| `resolve_ms` | Выбор установленного профиля и участников проверки |
| `opening_approval_ms` и `closing_approval_ms` | Две независимые проверки разрешения по актуальному состоянию |
| `token_exchange_ms` | Получение удостоверения в Kaname до начала второй проверки |
| `read_ms` | Чтение разрешённых значений |

Этапы сервиса входят в `prepare_ms`. Складывать их с временем клиента нельзя. При пустом списке значений проверки токенов и разрешения сохраняются, обмен и чтение пропускаются. Ноль также возможен у этапа короче миллисекунды. При отказе сервис пишет `Iori workload Prepare failed` с именем этапа и исходом.

## Обновить защищённые Job

Приостановите выпуск защищённых Job и дождитесь завершения уже запущенных экземпляров на прежнем комплекте сервисов. Разверните владельца доставки с подключённым журналом выдачи и проверьте доступность его подтверждения WAL. Обновите проверку нативных Job, обе точки допуска Pod и наблюдателя. Для нового утверждения закрепите проверенный digest нового образа launcher в renderer, настройках допуска и наблюдателя, затем заново сформируйте и утвердите Job PodTemplate. Новый шаблон включает аннотацию `iori.pro-robotech.io/job-prepare: v1` и имеет новый `ChangeDigest`. После обновления всех обслуживающих реплик проверьте пробный Job и возобновите выпуск.

Допуск Pod добавляет `--durable-job-prepare-v1` к точным аргументам `iori-delivery` утверждённого Job. Init публикует комплект только после того, как владелец доставки подтвердил сохранение записи для этой области и попытки. Job ждёт успешного прохождения init при несовпадении версий или недоступном подтверждении. Оба webhook должны оставаться в режиме `failurePolicy: Fail`. Для Deployment веб-сервисов и воркеров действуют прежние аргументы init и формат ответа Prepare.

## Зарегистрировать webhooks

Настройте на каждом kube-apiserver отдельное клиентское удостоверение для `iori-launch-admission.<namespace>.svc` в kubeconfig обоих admission plugins, `MutatingAdmissionWebhook` и `ValidatingAdmissionWebhook`. Подключите конфигурацию штатным `--admission-control-config-file`. В `IORI_ADMISSION_SERVER_CA` укажите локальный путь к PEM CA серверного сертификата webhook. [Настройка клиентского удостоверения kube-apiserver](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#authenticate-api-servers)

Следующая команда берёт перечень namespace из защищённого профиля и создаёт две конфигурации webhook. При пустом `vaultAgentImage` webhook проверяет все Pod в этих namespace. В смешанном профиле он выбирает Pod с launcher и одним из признаков доставки. Подбор учитывает проекцию `vault-auth`, аннотацию инъекции, аннотацию прямой доставки или первый аргумент `--value-file`. Валидатор также проверяет предыдущий Pod при обновлении. Имена объектов в примере относятся к одному профилю площадки. [Подбор и повторный вызов Kubernetes](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#matching-requests-matchconditions)

Пакет v27 поддерживает опциональный список `jobPodRegistrations` в прямом профиле с пустым `vaultAgentImage`. Укажите ровно одну запись на каждую утверждённую пару `namespace` и `jobName` из `directApprovals`. Для каждого Job укажите точные `creator` и `creatorUid` в его `job` и отдельный клиентский сертификат регистрации в `connection={origin,peerUri,tls}`. В `peerUri` закрепите удостоверение слушателя `reader` принимающего владельца Job. Валидатор объявляет `NoneOnDryRun`, охватывает все CREATE в выбранных namespace и ждёт подтверждения журнала перед Allow для живого CREATE утверждённого Job Pod. Мутатор объявляет `None`. Оба webhook сохраняют `failurePolicy: Fail`. Первый выпуск Job проводится после согласованной установки владельцев, проверки покрытия всеми API server и подтверждения активации через WAL. [Активация регистрации попыток Pod](job-effect-owner.md#включить-регистрацию-попыток-pod)

```bash
python3 - "$IORI_NAMESPACE" launch-admission.json "$IORI_ADMISSION_SERVER_CA" <<'PY' > launch-admission-webhooks.json
import base64
import json
import sys
from pathlib import Path

service_namespace, profile_path, ca_path = sys.argv[1:]
configuration = json.loads(Path(profile_path).read_text())
namespaces = configuration["namespaces"]
direct_only = not configuration.get("vaultAgentImage")
register_job_pods = bool(configuration.get("jobPodRegistrations"))
if register_job_pods and not direct_only:
    raise SystemExit("Job Pod registration requires a direct-only profile")
ca_bundle = base64.b64encode(Path(ca_path).read_bytes()).decode("ascii")
items = []
for mode in ("mutate", "validate"):
    mutating = mode == "mutate"
    operations = ["CREATE"] if mutating else ["CREATE", "UPDATE"]
    resources = ["pods"] if mutating else ["pods", "pods/ephemeralcontainers"]
    profile = (
        "{obj} != null && has({obj}.spec.initContainers) && "
        "{obj}.spec.initContainers.exists(c, c.name == 'iori-launch-init') && "
        "((has({obj}.spec.volumes) && {obj}.spec.volumes.exists(v, v.name == 'vault-auth')) || "
        "(has({obj}.metadata.annotations) && 'vault.hashicorp.com/agent-inject' in {obj}.metadata.annotations) || "
        "(has({obj}.metadata.annotations) && 'iori.pro-robotech.io/vault-delivery' in {obj}.metadata.annotations) || "
        "{obj}.spec.containers.exists(c, c.name == 'app' && has(c.args) && size(c.args) > 0 && c.args[0] == '--value-file'))"
    )
    match = profile.format(obj="object")
    if not mutating:
        match = f"({match}) || ({profile.format(obj='oldObject')})"
    webhook = {
        "name": f"{mode}.launcher.iori.example",
        "admissionReviewVersions": ["v1"],
        "sideEffects": "NoneOnDryRun" if register_job_pods and not mutating else "None",
        "failurePolicy": "Fail", "matchPolicy": "Exact", "timeoutSeconds": 3,
        "clientConfig": {
            "service": {"name": "iori-launch-admission", "namespace": service_namespace, "path": "/" + mode},
            "caBundle": ca_bundle,
        },
        "namespaceSelector": {"matchExpressions": [
            {"key": "kubernetes.io/metadata.name", "operator": "In", "values": namespaces},
        ]},
        "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": operations,
                   "resources": resources, "scope": "Namespaced"}],
    }
    if not direct_only:
        webhook["matchConditions"] = [{"name": "launcher-with-vault", "expression": match}]
    if mutating:
        webhook["reinvocationPolicy"] = "IfNeeded"
    items.append({
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "MutatingWebhookConfiguration" if mutating else "ValidatingWebhookConfiguration",
        "metadata": {"name": f"iori-launcher-{mode}"}, "webhooks": [webhook],
    })
print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
PY
kubectl apply -f launch-admission-webhooks.json
```

На пробном namespace выполните серверный dry-run, затем создайте Pod через штатного контроллера. В сохранённом Pod и CRI у `iori-launch-init` должен быть единственный том Pod `/out` с разрешённой записью. Приложение монтирует launcher и `/vault/secrets` только для чтения. В прямом профиле `iori-delivery` единственный получает проекцию JWT и монтирует `/vault/secrets` для записи. В лабораторном профиле эти монтирования принадлежат Vault Agent. Отдельно проверьте отказ при изменении digest материала, лишнем mount, подмене образа, добавлении контейнера отладки и недоступности webhook. В рабочем профиле оставьте `failurePolicy: Fail` для обеих точек. [Программа приёмки](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

Для проверки отпечатка настройте действующую политику аудита на уровень `Metadata` со стадией `ResponseComplete` для CREATE Pod в управляемых namespace. Для штатно запланированного Pod найдите в доверенном аудите событие успешного CREATE с `validate.launcher.iori.example/iori-structural-pod-shape-v1`. Вебхук возвращает отпечаток, API server добавляет префикс имени webhook. При dry-run отметка отсутствует. Владелец площадки сопоставляет её с независимым чтением точного UID и отдельно проверяет выбранный узел. Если в `objectRef` аудитора нет UID, неизменность UID проверяется в отпечатке независимо прочитанного объекта. [Аудит Kubernetes](https://github.com/kubernetes/kubernetes/blob/v1.34.13/staging/src/k8s.io/api/admission/v1/types.go#L127-L132) · [Привязка к сохранённому Pod](../product/production/platform-adapters.md#общая-точка-наблюдения-и-бюджет)

Наблюдатель передаёт запись из аутентифицированного аудита того же API server в `PodProvenanceReader.GetAdmittedFromAudit`. В конфигурации площадки закрепите точное имя validating webhook и аутентифицированного создателя Pod. UID Pod, UID ServiceAccount и прямую ссылку на контроллер берите из независимого наблюдения и утверждённого профиля. Адаптер сверяет тип события, успешный CREATE, автора и отпечаток с сохранённым Pod. При повторной попытке `generateName` сервер может сохранить первое значение общей отметки запроса. Обновлённый webhook также записывает `iori-pod-shape-v1-<podUID>` для каждой попытки. Читатель предпочитает отметку точного UID и поддерживает общую отметку для прежних установок. Выход содержит audit ID и время завершения CREATE. Подтверждение запуска и актуальность ограждения проверяются отдельно перед публикацией снимка. [Адаптер аудита](../../internal/kubeobserve/pod_create_audit.go)
