# Установка владельца Job

Пакет v26 содержит OCI-образ `iori-job-effect-owner` и три SQL-контракта журнала. Контроллер вызывает этот отдельный процесс для допуска, запуска и подтверждения исхода Job. Iori читает проверенный исход из журнала для `ReportStatus`. Один процесс обслуживает точную цель одного Environment, а общий admission обслуживает закреплённый namespace аккаунта. [Контракт D6](../product/production/platform-adapters.md#долговечная-запись-job)

## Подготовить хранение и удостоверения

1. Проверьте подписанный пакет и закрепите его ревизию и digest образа. Создайте выделенную PostgreSQL-базу UTF-8 и ограниченную `NOLOGIN`-роль `iori_job_ledger_runtime`. Выдайте её отдельному login службы. Администратор БД выдаёт этой роли `EXECUTE` на `pg_catalog.pg_control_system()`. Владелец схемы применяет из этого пакета `contracts/job-ledger.sql`, `contracts/job-outcomes.sql` и `contracts/job-fence-dispatch.sql` в указанном порядке. Подключите утверждённый primary и удалённую границу WAL. При обновлении с v25 остановите процессы владельца и webhook, примените `contracts/job-fence-dispatch.sql` и запустите оба процесса из одной редакции до открытия записи. Сохраняйте строки прежних запусков и UID.
2. Закрепите `clusterId` и живой UID namespace `accountId`. Настройте одному общему удостоверению автора Job чтение этого namespace по имени и `get,create` для Job в нём. Проверка admission ограничивает `create` точным резервом. Удостоверение независимого наблюдателя имеет только чтение этого namespace и Job. Укажите короткоживущие раздельно ротируемые файлы токенов. Автор статуса соответствует фактическому Job controller kube-apiserver.
3. Для control, readback и webhook настройте серверные сертификаты с DNS SAN соответствующего Service. У каждого входа свой точный URI SAN клиента. Исходящие соединения с Iori, владельцем WAL и владельцем фактов Job используют собственные mTLS-профили. Подключите действующий Kaname-токен исходного контроллера для аудитории приватного Iori. Храните выделенный seed Ed25519 рядом с закреплённым открытым ключом полного набора `proofs`.
4. В одном namespace используйте общий fail-closed webhook и один общий журнал физических имён для предшественников, преемников и остальных окружений аккаунта. Согласуйте у всех процессов этого namespace удостоверение автора Job, точные одинаковые `selectorLabels` и digest служебного образа. Только профиль webhook требует допуск `verifyRunTemplate` для всех точных резервов этого namespace. Право построения плана и подтверждения результата остаётся ограничено точной областью соответствующего процесса.

При запуске владелец сверяет столбцы допуска, права и содержимое триггеров. Открытие требует действующей политики и полного барьера. При смене политики владелец сверяет точный набор доказательств с квитанцией активации в `GetTarget`. Webhook требует записанный допуск для CREATE рабочего Job. Для незавершённых резервов владелец записывает единственный допуск к CREATE удерживающего Job вместе с закрытым gate и UUID для `Audit-ID`. Отправитель получает UUID после подтверждения WAL и передаёт его на одном CREATE. Прежние допуски сохраняют состояние, а их исход устанавливается через наблюдение удерживаемого имени.

## Настроить `config.json`

Пути к защищённым материалам в Kubernetes абсолютные под `/var/run/iori/job-effect-owner`. TLS-профиль клиента содержит `caFile`, `certificateFile` и `keyFile`. Профиль слушателя содержит `address`, `certificateFile`, `keyFile` и `clientCAFile`.

| Поле | Что заполнить |
|---|---|
| `version`, `timeout` | `1` и бюджет control, например `"10s"`. |
| `installationId`, `ownerId`, `targetId` | Закреплённые установка, владелец и точная цель `jobs` из утверждённого плана размещения. |
| `slot` | `accountId`, `projectId`, `applicationId`, `environmentId`, `clusterId`, `namespaceUid`, `selectorLabels`. ServiceAccount приложения совпадает с `applicationId`. |
| `control`, `controller` | Слушатель `:9443`. Контроллер задаёт `id`, `controlPeerUri`, `privateAudience`, `bearerFile` и `connection={origin,peerUri,tls}` для приватного Iori. |
| `reader` | Слушатель `:8443` и `peerUri` Iori. Зарегистрируйте Service как владельца readback точной цели `jobs` в профиле Iori. |
| `activeRunPeers` | Дополнительные точные SPIFFE URI для `POST /v1/read-back-active-job` на слушателе `reader`. Поле требует сборку `iori-job-effect-owner` с этим endpoint. Выдайте отдельные сертификаты владельцу защищённой доставки и маршруту Vault, которым нужен этот стык. `reader.clientCAFile` проверяет их цепочки. Пустой список отключает endpoint активного Job. |
| `podRegistration` | Профиль приватного `POST /v1/register-job-pod` на `reader`. Задайте `peerUri` выделенного клиента launcher, `activationId` активного покрытия и `admissionProfileDigest` установленного покрытия namespace. Владелец подтверждает запись покрытия через WAL при старте, читает удерживаемый Job отдельным Kubernetes read token и сверяет его с утверждённым планом. |
| `webhook` | Слушатель `:10443`, `peerUri` kube-apiserver и поля `writer` и `statusWriter` с точными Kubernetes `username` и выданным аутентификатором `uid` при его наличии. У остальных процессов в том же namespace применяется уже установленный webhook. |
| `kubernetes` | `origin`, `caFile`, `tokenFile` автора, `readTokenFile` читателя и `sentinelImage` по digest. |
| `authority` | `origin`, `peerUri`, `tls`, `path` сервиса утверждённого рендера и фактов исполнения. Для защищённого Job в сборке, которая поддерживает этот профиль, задайте `protectedLaunch: true` и подключите владельца плана, который обслуживает `readProtectedJobPlan` и `verifyProtectedRunTemplate` по mTLS с TLS 1.3. В одном защищённом namespace используйте одинаковый профиль для общего admission и владельцев Job. [Протокол владельца фактов](../product/production/platform-adapters.md#авторитет-плана-и-исхода-job) |
| `planAuthority` | Опциональный отдельный `ReadOwner` (`origin`, `peerUri`, `tls`) при `authority.protectedLaunch=true`. Job Start читает `/v1/protected-job-plan`. `authority` продолжает подтверждать исход исполнения. |
| `webhook.planAuthorities` | Точные маршруты общего namespace webhook к владельцам утверждённых планов. Укажите `projectId`, `applicationId`, `environmentId`, `ownerId`, `targetId`, `controllerId`, `componentId` и `connection` (`origin`, `peerUri`, `tls`). Установка и аккаунт берутся из конфига владельца. При использовании отдельного `planAuthority` на процессе с webhook перечислите все области с действующими резервами, включая поддерживаемые окружения и компоненты. Билет без точного маршрута получает отказ. |
| `proofs`, `signer` | Установочная аудитория и набор открытых ключей всех защищённых целей. `signer={issuer,keyId,seedFile}` совпадает с ключом для `jobs`, точного `targetId` и `fenced_at_owner`. |
| `transitionSigner` | Для подписи барьера смены политики укажите `issuer`, `keyId` и `seedFile` отдельного Ed25519-ключа из 32 байтов. Закрепите его публичный ключ за точной целью `jobs` и механизмом `fenced_at_owner` в `runtime.trustedBuildTransition.proofs` в Iori. |
| `transitionProofs` | Для открытия поколения, связанного со сменой политики, закрепите полный набор выделенных ключей физических целей. Аудитория совпадает с `proofs`. Ключи целей маршрута берутся из `proofs`. |
| `trustedImageRegistry` | Для запуска при `trusted-build` настройте `planAuthority`, `authority.protectedLaunch` и `transitionProofs`. Задайте `timeout`, `registries`, `profiles` и одну запись `environmentProfiles` для точного Environment. Профиль требует `platforms`, точные `trustedBuild={id,revision}` и `trustedBuildDigest`. Для OCI-владельца задайте `/v1/check-manifest`, его `peerUri` и отдельный клиентский mTLS. |
| `database`, `wal` | `database={dsnFile,caFile}` для TLS с проверкой имени. `wal={owner:{origin,peerUri,tls},timeout}` закрепляет владельца WAL. |

## Установить отдельного владельца защищённого плана

Используйте `iori-workload-plan-owner` из пакета v20 и примените `contracts/job-plans.sql` в выделенной PostgreSQL-базе. Администратор выдаёт `iori_job_plan_runtime` отдельному login, а этой `NOLOGIN`-роли даёт `EXECUTE` на `pg_catalog.pg_control_system()`. В `config.json` задайте `version`, `installationId`, `timeout`, раздельные `reader` и `publisher`, `database`, `wal` и блок `protectedJob`. Для существующих планов Deployment используйте отдельный процесс со штатной конфигурацией.

В `protectedJob` закрепите `ownerId`, `targetId`, `kubernetesVersion` (`v1.34.13+k3s1`), `readerUri` и `publisherUri`. Укажите `slot` с теми же адресом, кластером, namespace UID и метками, что у владельца Job, а также `componentId` и `serviceAccountUid`. Блок `render` закрепляет `podCreator`, `podCreatorUid` при наличии, `carrierImage` по дайджесту, `runtimeClassName`, `runAsUser` и `runAsGroup`. `controller` читает точный `GetTarget` по приватному mTLS и штатному токену Kaname. `registry` получает OCI-манифест и конфиг образа. `material` закрепляет неизменяемый ConfigMap и живые UID через HTTPS API Kubernetes с правом `GET /version`. Используйте однородную версию kube-apiserver и защищённый namespace с контролируемыми admission-мутациями. Итоговая форма Job должна совпасть с полным ожидаемым шаблоном.

Провижионер отправляет точный отпечаток декларации и профиль доставки в `POST /v1/publish-protected-job-plan` с операцией `publishProtectedJobPlan`. Владелец сам читает декларацию и материал, рендерит шаблон и подтверждает WAL. Совпадающий повтор возвращает тот же план. Изменение после утверждения требует нового сохранённого определения. Удостоверение публикации даёт право настройки профиля. Доступ к значениям выдаётся по текущему допуску исходного пользователя или Pod. [Контракт ролей и данных](../product/production/vault-contract.md#роли-и-удостоверения)

Для защищённой доставки добавьте в `protectedJob.deliveryReaderUris` отдельные клиентские SPIFFE URI владельца доставки и маршрута Vault. Их сертификаты допускает `reader.clientCAFile`. Они читают закрытый `/v1/read-protected-job-delivery` и используют отдельные удостоверения для `activeRunPeers`. При обновлении схемы повторно примените проверенный `contracts/job-plans.sql` владельцем схемы. Старые строки закрепляют прежний запуск и доступны для сверки Job. Для доставки требуется новая подтверждённая строка с неизменяемым профилем. [Настройка наблюдения Job](platform.md#защищённая-доставка-значений-в-workload)

Для `trusted-build` добавьте `protectedJob.trustedImageRegistry` с той же политикой и точным Environment. Выдайте владельцу плана отдельное клиентское удостоверение для OCI-владельца. Поднимите отдельный доверенный endpoint OCI для каждого вызывающего процесса. В конфигурациях Iori API, владельца Job и владельца плана закрепите их собственные endpoint и mTLS. На всех трёх сверяйте один и тот же утверждённый digest политики, репозиторий и набор платформ. Владелец Job проверяет происхождение выбранного манифеста и записывает эпоху политики, digest манифеста и срок доказательства вместе с резервом. Webhook сравнивает разрешённый манифест с фактическим PodTemplate, затем владелец плана независимо проверяет происхождение и действующую политику. Истёкший допуск требует разрешить исход прежнего резерва по штатному протоколу Job.

Сохраните защищённый маршрут до владельца плана при возврате к `base` под тем же поколением активации. Для новой команды webhook сверяет digest принятого барьера с `GetTarget`, неизменяемым резервом и открытым gate, подтверждённым WAL. Для чтения исходов сохранённых Job действуют прежние ключи и UID.

## Установить Service и webhook

Загрузите образ в доверенный реестр с сохранением digest. Подготовьте Secret с `config.json` и файлами материалов. Для первого процесса namespace добавьте `--with-webhook`. Если writer использует проекцию ServiceAccount, передайте пару `--service-account` и `--kubernetes-token-audience` и укажите `kubernetes.tokenFile` как `/var/run/iori/job-effect-owner/kubernetes-token`. Отдельный `readTokenFile` поставляет провижионер удостоверений.

```bash
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-job-effect-owner:iori-job-effect-owner" \
  "docker://$IORI_JOB_REPOSITORY:$IORI_REVISION"
python3 scripts/render-release-components.py job-effect-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_JOB_REPOSITORY" \
  --name "$IORI_JOB_OWNER" --secret "$IORI_JOB_MATERIAL" --with-webhook > job-effect-owner-k8s.json
kubectl apply -f job-effect-owner-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status "deployment/$IORI_JOB_OWNER" --timeout=2m
```

Настройте mTLS-клиента каждого kube-apiserver для `$IORI_JOB_OWNER-webhook.$IORI_NAMESPACE.svc` в `ValidatingAdmissionWebhook` через `--admission-control-config-file`. Сертификат клиента должен соответствовать `webhook.peerUri`. Зарегистрируйте `ValidatingWebhookConfiguration` до допуска любых Job. Используйте точное имя аккаунта в условиях запроса и предыдущего объекта. Это охватывает групповое удаление Job и запросы `namespace/finalize`. [Настройка удостоверения kube-apiserver](launcher-admission.md#зарегистрировать-webhooks)

```bash
python3 - "$IORI_NAMESPACE" "$IORI_JOB_OWNER" "$ACCOUNT_ID" "$IORI_JOB_WEBHOOK_CA" <<'PY' > job-admission-k8s.json
import base64
import json
import sys
from pathlib import Path

namespace, name, account, ca = sys.argv[1:]
account_literal = json.dumps(account)
print(json.dumps({
    "apiVersion": "admissionregistration.k8s.io/v1",
    "kind": "ValidatingWebhookConfiguration",
    "metadata": {"name": f"iori-job-{account}"},
    "webhooks": [{
        "name": f"{account}.jobs.iori.example",
        "admissionReviewVersions": ["v1"],
        "failurePolicy": "Fail", "sideEffects": "None", "matchPolicy": "Exact", "timeoutSeconds": 5,
        "clientConfig": {
            "service": {"name": f"{name}-webhook", "namespace": namespace, "port": 443, "path": "/v1/admission"},
            "caBundle": base64.b64encode(Path(ca).read_bytes()).decode("ascii"),
        },
        "matchConditions": [{"name": "pinned-account", "expression": (
            f"(request.resource.group == 'batch' && request.namespace == {account_literal}) || "
            f"(request.resource.group == '' && (request.name == {account_literal} || "
            f"(oldObject != null && oldObject.metadata.name == {account_literal})))"
        )}],
        "rules": [
            {"apiGroups": ["batch"], "apiVersions": ["v1"], "scope": "Namespaced",
             "operations": ["CREATE", "UPDATE", "DELETE"], "resources": ["jobs", "jobs/status"]},
            {"apiGroups": [""], "apiVersions": ["v1"], "scope": "Cluster",
             "operations": ["UPDATE", "DELETE"], "resources": ["namespaces", "namespaces/status", "namespaces/finalize"]},
        ],
    }],
}))
PY
kubectl apply -f job-admission-k8s.json
```

Подтвердите вызов webhook через kube-apiserver и отказ защищённого изменения или удаления. Привяжите контроллер к `$IORI_JOB_OWNER-controller:9443` и Iori к `$IORI_JOB_OWNER:8443`. При передаче поколения `settle` принимает текущую пару, `componentId`, `runKey` и `open: false` для закрытого преемника. При завершении в открытой паре используйте `open: true`. Доказательства Job получает владелец из своих источников. Сохранённый `executionEvidenceRef` передаётся в `ReportStatus`. [Парная приёмка](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

Для защищённой доставки `POST /v1/read-back-active-job` принимает через mTLS с TLS 1.3 ограниченный канонический JSON `version=1`. Запрос содержит свежий `requestId`, ожидаемые `ownerId`, `targetId`, `controllerId`, точную пару поколения и ревизии с дайджестом инвентаря, `key` с адресом ресурса и `runKey`, `definitionDigest`, `changeDigest`, координаты `slot` и UID Job. `changeDigest` берите из утверждённого канонического рендера до применения Kubernetes defaults. Владелец подтверждает тот же UID Job в Kubernetes и журнале с удалённым WAL и повторно проверяет действующий открытый допуск. Если Pod появился первым, владелец может подтвердить уже созданный Job и связать его UID с устойчивым резервом. Ответ `confirmed` возвращает тот же `requestId`. Проверка ограничена происхождением Job. Подключение проверки происхождения Pod и профиля доставки к брокеру и маршруту Vault проходит отдельно.
