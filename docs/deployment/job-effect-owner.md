# Установка владельца Job

Пакет v27 содержит OCI-образ `iori-job-effect-owner` и четыре SQL-контракта журнала. Контроллер вызывает этот отдельный процесс для допуска, запуска и подтверждения исхода Job. Iori читает проверенный исход из журнала для `ReportStatus`. Один процесс обслуживает точную цель одного Environment, а общий admission обслуживает закреплённый namespace аккаунта. [Контракт D6](../product/production/platform-adapters.md#долговечная-запись-job)

## Хранение Job в едином релизе Iori

В профиле Kind с `nativeJobs.enabled=true` чарт помещает SQL журналов в неизменяемые ConfigMap. При создании `iori-postgres` CNPG выполняет их в базе `iori`. Схемы разделены по владельцам без права входа. Миграции основной схемы Iori по-прежнему запускает init-контейнер API. Ручное создание ролей и отдельный Job для инициализации не требуются.

| Компонент | Логин PostgreSQL | Область |
| --- | --- | --- |
| `iori-controller` | `iori_job_ledger` | Запуски, попытки Pod и результаты |
| `iori-proxy` | `iori_job_plan` | Утверждённые планы Job |
| `iori-proxy` | `iori_job_issuance` | Квитанции выдачи в пределах разрешённых назначений |
| `iori-proxy` | `iori_job_activation` | Вызов функции регистрации проверенного профиля admission |

Каждый логин использует TLS-сертификат своего компонента и одну группу PostgreSQL. Пароли отключены. Правила CNPG проверяют одновременно метки Pod, имя из сертификата и логин. Внутри одного процесса эти логины разделяют права подключений, но один скомпрометированный процесс имеет доступ ко всем своим ролям.

Роль `iori_job_activation` вызывает `iori_job_ledger.activate_job_pod_admission_for_plan`. Она сверяет установку `iori-mvp`, кластер `iori-kind`, UID namespace аккаунта, контроллер, ревизию, компонент, ключ запуска и отпечаток определения с сохранённым планом. Вызывающий компонент предварительно проверяет действующую конфигурацию webhook. Для миграции требуется подписанное разрешение именно на эту регистрацию базы в Kaname и этот Job. PostgreSQL проверяет срок до активации и ещё раз после получения блокировки. Если срок истёк за время ожидания, транзакция откатывается. Точный повтор возвращает прежний ID. При расхождении профиля или UID владельца функция отказывает. Отозванный профиль повторно активировать нельзя. Вызывающей роли закрыты таблица активаций и внутренняя функция `activate_job_pod_admission`. Пока весь путь от проверки webhook до запуска не подтверждён на Kind, профиль выключен по умолчанию.

## Подготовить хранение и удостоверения отдельного владельца

1. Откройте подписанный архив штатной командой `open-release-archive.py` и закрепите его ревизию и digest образа. Создайте выделенную PostgreSQL-базу UTF-8 и ограниченную `NOLOGIN`-роль `iori_job_ledger_runtime`. Выдайте её отдельному login службы. Администратор БД выдаёт этой роли `EXECUTE` на `pg_catalog.pg_control_system()`. Владелец схемы применяет из проверенного `IORI_BUNDLE` последовательно `contracts/job-ledger.sql`, `contracts/job-outcomes.sql`, `contracts/job-fence-dispatch.sql` и `contracts/job-pod-attempts.sql`. Подключите утверждённый primary и удалённую границу WAL. При обновлении остановите процессы владельца и webhook, примените недостающие контракты в том же порядке и запустите процессы из одной редакции до открытия записи. Сохраняйте строки прежних запусков и UID. [Открытие подписанного архива](platform.md#собрать-и-проверить-пакет-компонентов)
2. Закрепите `clusterId` и живой UID namespace `accountId`. Настройте одному общему удостоверению автора Job чтение этого namespace по имени и `get,create` для Job в нём. Проверка admission ограничивает `create` точным резервом. Удостоверение независимого наблюдателя имеет только чтение этого namespace и Job. Укажите короткоживущие раздельно ротируемые файлы токенов. Автор статуса соответствует фактическому Job controller kube-apiserver.
3. Для control, readback и webhook настройте серверные сертификаты с DNS SAN соответствующего Service. У каждого входа свой точный URI SAN клиента. Исходящие соединения с Iori, владельцем WAL и владельцем фактов Job используют собственные mTLS-профили. Подключите действующий Kaname-токен исходного контроллера для аудитории приватного Iori. Храните выделенный seed Ed25519 рядом с закреплённым открытым ключом полного набора `proofs`.
4. В одном namespace используйте общий fail-closed webhook и один общий журнал физических имён для предшественников, преемников и остальных окружений аккаунта. Согласуйте у всех процессов этого namespace удостоверение автора Job, точные одинаковые `selectorLabels` и digest служебного образа. Только профиль webhook требует допуск `verifyRunTemplate` для всех точных резервов этого namespace. Право построения плана и подтверждения результата остаётся ограничено точной областью соответствующего процесса.

При запуске владелец сверяет столбцы допуска, права и содержимое триггеров. Открытие требует действующей политики и полного барьера. При смене политики владелец сверяет точный набор доказательств с квитанцией активации в `GetTarget`. Webhook требует записанный допуск для CREATE рабочего Job. Для незавершённых резервов владелец записывает единственный допуск к CREATE удерживающего Job вместе с закрытым gate и UUID для `Audit-ID`. Отправитель получает UUID после подтверждения WAL и передаёт его на одном CREATE. Прежние допуски сохраняют состояние, а их исход устанавливается через наблюдение удерживаемого имени.

## Включить регистрацию попыток Pod

Установка `contracts/job-pod-attempts.sql` создаёт схему журнала. Для включения регистрации нужен профиль `podRegistration` владельца Job, согласованный профиль `jobPodRegistrations` launcher и отдельная запись активации покрытия namespace. Владелец отказывает при запуске с `podRegistration`, если в базе отсутствует контракт, его структура или права расходятся с ожидаемыми либо активное покрытие не подтверждено удалённым WAL.

1. Приостановите выпуск защищённых Job для namespace и разрешите исход уже выданных резервов на прежнем профиле. Установите контракт версии v27 владельцем схемы в той же базе, где хранится журнал Job. После активации журнал связывает с покрытием только новые резервы в транзакции их создания. Сохраните ранее выданные резервы с их исходной историей.
2. Установите версии владельцев Job и launcher из одной проверенной редакции. Подготовьте `podRegistration` у каждой обслуживающей реплики владельца и полный список `jobPodRegistrations` в прямом профиле launcher. Для всех действующих kube-apiserver проверьте, что каждый CREATE Pod в защищённом namespace проходит итоговый validating webhook `failurePolicy: Fail`, включая проверку одинакового профиля на всех репликах webhook. Выпуск Job остаётся приостановленным, пока владельцы ожидают активацию. [Регистрация webhook launcher](launcher-admission.md#зарегистрировать-webhooks)
3. Владелец схемы добавляет в `iori_job_ledger.pod_admission_activations` новый `activation_id`, `installation_id`, `cluster_id`, `object_namespace`, живой `namespace_uid`, `profile_digest` утверждённого покрытия, а также точные `creator_name` и `creator_uid` нативного Job controller. Для namespace допускается одна активная запись. Укажите её `activation_id` и `profile_digest` в `podRegistration` для этого namespace. Проверьте подтверждение записи удалённым владельцем WAL, готовность всех владельцев Job и регистрацию попытки на пробном Job, затем возобновите выпуск.
4. Перед изменением покрытия приостановите выпуск и дождитесь разрешения исходов затронутых запусков. Владелец схемы выводит запись из действия, устанавливая `retired_at`, и подтверждает запись удалённым WAL до смены webhook. Для нового покрытия повторите проверку и используйте новый `activation_id`.

При включённом `podRegistration` результат Job проходит два подтверждения. Владелец фактов проверяет запуск, доставку и остановку эффектов. Владелец Job закрывает набор зарегистрированных попыток в PostgreSQL под текущим gate и сверяет единственного кандидата с точным Pod в Kubernetes. Для этой проверки дайте `readTokenFile` права `list` и `get` на Pod в namespace аккаунта. Привязка использует UID Job и Pod, `resourceVersion`, имя ServiceAccount и digest финальной формы CREATE. Текущая реализация принимает ровно одну зарегистрированную попытку с сохранённым терминальным Pod. При нескольких кандидатах или отсутствии соответствующего Pod исход остаётся неподтверждённым. Уже сохранённый исход читается по тому же `runKey` после уборки Kubernetes-ресурсов.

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
| `podRegistration` | Опциональный профиль приватного `POST /v1/register-job-pod` на `reader`, требует `authority.protectedLaunch=true`. Задайте `peerUri` выделенного клиента launcher, `activationId` активного покрытия и `admissionProfileDigest` установленного покрытия namespace. Владелец подтверждает запись покрытия через WAL при старте, читает удерживаемый Job отдельным Kubernetes read token и сверяет его с утверждённым планом. |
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

Этот внешний профиль владельца Job не входит в [базовую установку Kind](openbao-kind.md). Встроенный вебхук контроллера использует [серверный TLS с cert-manager](openbao-bootstrap-calls.md#как-kubernetes-вызывает-вебхук).

Для отдельного владельца Job настройте mTLS-клиента каждого kube-apiserver для `$IORI_JOB_OWNER-webhook.$IORI_NAMESPACE.svc` в `ValidatingAdmissionWebhook` через `--admission-control-config-file`. Сертификат клиента должен соответствовать `webhook.peerUri`. Зарегистрируйте `ValidatingWebhookConfiguration` до допуска любых Job. Используйте точное имя аккаунта в условиях запроса и предыдущего объекта. Это охватывает групповое удаление Job и запросы `namespace/finalize`. [Настройка удостоверения kube-apiserver](launcher-admission.md#зарегистрировать-webhooks)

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
