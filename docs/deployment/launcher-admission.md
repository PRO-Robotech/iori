# Допуск запуска с Vault Injector

Владелец площадки может установить из пакета v9 отдельный `iori-launch-admission`. Kubernetes вызывает его по mTLS. Webhook нормализует монтирования после Vault Injector v1.7.6 и проверяет итоговый Pod с одним приложением и двумя init-контейнерами. До включения webhook ограничьте создание и изменение управляемых workload учётными записями внешнего контроллера и настройте независимый допуск D6. Он проверяет происхождение Pod, активное назначение, профиль ревизии, образ приложения, Vault role и audience, адрес Vault и точный шаблон рендера, включая применённую конфигурацию Agent. [Контракт workload](../product/production/vault-contract.md#план-запуска-процесса)

## Установить сервис

Подготовьте отдельный операторский namespace `IORI_NAMESPACE` и держите его вне списка управляемых namespace приложений. Опубликуйте образ из проверенного пакета. Подготовьте сертификат сервиса с DNS SAN `iori-launch-admission.<namespace>.svc`, закрытый ключ и CA для клиентских сертификатов kube-apiserver. Клиентский сертификат должен содержать единственный URI SAN, указанный в `callerUri`. Используйте выделенную цепочку доверия площадки. [Kubernetes admission и mTLS](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#authenticate-api-servers)

В `launch-admission.json` перечислите точные namespace по `accountId`. Для `carrierImage` возьмите целевой репозиторий и digest `iori-launch-init` из проверенного `release.json`. Укажите проверенный digest исполняемого образа Vault Agent в `vaultAgentImage` и настройте тот же образ в Injector. Профиль площадки использует имена контейнеров и томов из примера Deployment. Ключи приложения поступают из Vault. Единственный Kubernetes Secret, который может монтировать данный профиль, содержит материалы TLS для Vault Agent. [Пример Deployment](../product/production/vault-contract.md#пример-deployment-с-vault-agent-injector)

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
  "oci:$IORI_BUNDLE/oci/iori-launch-admission:iori-launch-admission" \
  "docker://$IORI_ADMISSION_REPOSITORY:$IORI_REVISION"
kubectl -n "$IORI_NAMESPACE" create secret generic iori-launch-admission-material \
  --from-file=launch-admission.json --from-file=tls.crt \
  --from-file=tls.key --from-file=apiserver-ca.crt
python3 scripts/render-release-components.py launch-admission --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_ADMISSION_REPOSITORY" > launch-admission-k8s.json
kubectl apply -f launch-admission-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-launch-admission --timeout=2m
```

При ротации сертификатов выпустите новый Secret и передайте его имя в `--secret` при повторном рендере. Новые реплики загружают материалы при старте. Держите обе реплики на доступных узлах и проверьте создание Pod во время замены одной реплики.

## Зарегистрировать webhooks

Настройте на каждом kube-apiserver отдельное клиентское удостоверение для `iori-launch-admission.<namespace>.svc` в kubeconfig обоих admission plugins, `MutatingAdmissionWebhook` и `ValidatingAdmissionWebhook`. Подключите конфигурацию штатным `--admission-control-config-file`. В `IORI_ADMISSION_SERVER_CA` укажите локальный путь к PEM CA серверного сертификата webhook. [Настройка клиентского удостоверения kube-apiserver](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#authenticate-api-servers)

Следующая команда берёт перечень namespace из защищённого профиля и создаёт две конфигурации webhook. Ограничение по namespace использует встроенную метку имени. Подбор охватывает Pod с launcher и хотя бы одним из признаков привязки Vault. Это проекция `vault-auth`, ключ аннотации инъекции или `--value-file` на первой позиции аргументов launcher. Валидатор также проверяет предыдущий Pod при обновлении. Подбор при создании выполняется уже в первом проходе, до появления `agent-inject-status`. Имена объектов в примере относятся к одному профилю площадки. [Подбор и повторный вызов Kubernetes](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#matching-requests-matchconditions)

```bash
python3 - "$IORI_NAMESPACE" launch-admission.json "$IORI_ADMISSION_SERVER_CA" <<'PY' > launch-admission-webhooks.json
import base64
import json
import sys
from pathlib import Path

service_namespace, profile_path, ca_path = sys.argv[1:]
namespaces = json.loads(Path(profile_path).read_text())["namespaces"]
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
        "{obj}.spec.containers.exists(c, c.name == 'app' && has(c.args) && size(c.args) > 0 && c.args[0] == '--value-file'))"
    )
    match = profile.format(obj="object")
    if not mutating:
        match = f"({match}) || ({profile.format(obj='oldObject')})"
    webhook = {
        "name": f"{mode}.launcher.iori.example",
        "admissionReviewVersions": ["v1"], "sideEffects": "None",
        "failurePolicy": "Fail", "matchPolicy": "Exact", "timeoutSeconds": 3,
        "clientConfig": {
            "service": {"name": "iori-launch-admission", "namespace": service_namespace, "path": "/" + mode},
            "caBundle": ca_bundle,
        },
        "namespaceSelector": {"matchExpressions": [
            {"key": "kubernetes.io/metadata.name", "operator": "In", "values": namespaces},
        ]},
        "matchConditions": [{"name": "launcher-with-vault", "expression": match}],
        "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": operations,
                   "resources": resources, "scope": "Namespaced"}],
    }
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

На пробном namespace выполните серверный dry-run, затем создайте Pod через штатного контроллера. В сохранённом Pod и CRI у `iori-launch-init` должен быть единственный том Pod `/out` с разрешённой записью. Приложение монтирует launcher и `/vault/secrets` только для чтения. Vault Agent единственный пишет в `/vault/secrets` и получает проекцию JWT. Отдельно проверьте отклонение лишнего mount, изменённого образа при создании и обновлении, дополнительного контейнера отладки и отказ при недоступности webhook. В рабочем профиле оставьте `failurePolicy: Fail` для обеих точек. [Программа приёмки](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

Для проверки отпечатка настройте действующую политику аудита на уровень `Metadata` со стадией `ResponseComplete` для CREATE Pod в управляемых namespace. Для штатно запланированного Pod найдите в доверенном аудите событие успешного CREATE с `validate.launcher.iori.example/iori-structural-pod-shape-v1`. Вебхук возвращает отпечаток, API server добавляет префикс имени webhook. При dry-run отметка отсутствует. Владелец площадки сопоставляет её с независимым чтением точного UID и отдельно проверяет выбранный узел. Если в `objectRef` аудитора нет UID, неизменность UID проверяется в отпечатке независимо прочитанного объекта. [Аудит Kubernetes](https://github.com/kubernetes/kubernetes/blob/v1.34.13/staging/src/k8s.io/api/admission/v1/types.go#L127-L132) · [Привязка к сохранённому Pod](../product/production/platform-adapters.md#общая-точка-наблюдения-и-бюджет)

Наблюдатель передаёт запись из аутентифицированного аудита того же API server в `PodProvenanceReader.GetAdmittedFromAudit`. В конфигурации площадки закрепите точное имя validating webhook и аутентифицированного создателя Pod. UID Pod, UID ServiceAccount и прямую ссылку на контроллер берите из независимого наблюдения и утверждённого профиля. Адаптер сверяет тип события, успешный CREATE, автора и отпечаток с сохранённым Pod. При повторной попытке `generateName` сервер может сохранить первое значение общей отметки запроса. Обновлённый webhook также записывает `iori-pod-shape-v1-<podUID>` для каждой попытки. Читатель предпочитает отметку точного UID и поддерживает общую отметку для прежних установок. Выход содержит audit ID и время завершения CREATE. Подтверждение запуска и актуальность ограждения проверяются отдельно перед публикацией снимка. [Адаптер аудита](../../internal/kubeobserve/pod_create_audit.go)
