# Допуск подписанных образов Iori

[Политика](policy.yaml) проверяет конечные Pod для web, worker и Job в одном namespace. Она охватывает обычные контейнеры, init-контейнеры, включая native sidecar, и ephemeral-контейнеры. Допуск действует при `CREATE` и `UPDATE` Pod и при `UPDATE` подресурса `pods/ephemeralcontainers`. Два отдельных правила этих запросов оставляют проверку на уровне конечного Pod. Kyverno пропускает автогенерацию правил контроллеров для такой формы `matchConstraints`. Политика сверяет исходные ссылки Pod со всеми ссылками, извлечёнными Kyverno. Каждому образу нужны точная ссылка `registry/repository@sha256:…` и отдельная подпись `cosign sign`. В режиме `trusted-build` дополнительно проверяется подписанный SLSA Build Provenance v1. [Извлечение образов](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/cel/compiler/images.go#L15-L45) · [Матчинг подресурса](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/controllers/webhook/validating_test.go#L801-L887) · [Условия автогенерации](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/cel/autogen/support.go#L14-L28)

В поставляемой фикстуре namespace закреплён именем `iori-kyverno-fixture`, режим и карта `approved` пусты, а закрытая часть тестового ключа уничтожена. Любой подходящий Pod получает отказ до обращения к реестру. Селектор опирается на стандартную метку имени namespace. Iori использует канонический namespace аккаунта. При настройке для этого namespace соберите инвентарь всех ожидаемых образов, включая образы доставки и инъекций. [Границы namespace и ServiceAccount](../../docs/product/production/platform-adapters.md)

## Закреплённая версия

Kyverno `v1.20.0`, исходная редакция `f666af06e9bd310c7e730f1523c0430e90371a89`, Helm chart `3.10.0`, SHA-256 архива chart `55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301`. Эта линия поддерживает Kubernetes 1.34–1.37. CRD этой редакции обслуживает `policies.kyverno.io/v1`. OCI index для образов из chart сверены с хешем ответа реестра. [Выпуск](https://github.com/kyverno/kyverno/releases/tag/v1.20.0) · [Поддержка версий](https://kyverno.io/docs/installation/releases/) · [CRD](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/config/crds/policies.kyverno.io/policies.kyverno.io_imagevalidatingpolicies.yaml)

Для chart закрепите строку `v1.20.0@sha256:<index digest>` в поле `tag` каждого образа и сверьте итоговые ссылки через `helm template`.

| Образ | Поле chart для `tag` | SHA-256 OCI index |
| --- | --- | --- |
| `reg.kyverno.io/kyverno/kyverno` | `admissionController.container.image.tag` | `9de49c5416ea536f00a205527197ac048abdf32c5a75d633cd9afff8928f359d` |
| `reg.kyverno.io/kyverno/kyvernopre` | `admissionController.initContainer.image.tag` | `339067e083430e0c97007541bef9cfdbac89bee13f7228772c77ae8aead14b8b` |
| `reg.kyverno.io/kyverno/background-controller` | `backgroundController.image.tag` | `c72df38320a48fc9de10f9d23d087a117853bb08207b7f60f6d1e8457fb3ddb7` |
| `reg.kyverno.io/kyverno/cleanup-controller` | `cleanupController.image.tag` | `0f9ce0c203561c52499e871a987ff987371f57385fcafe7af1a01dfd6db1feee` |
| `reg.kyverno.io/kyverno/reports-controller` | `reportsController.image.tag` | `f54e3cc106fadb1a615d0ec11c42f741f51d3580a5f70dfbe7bd7ec58864ef03` |
| `reg.kyverno.io/kyverno/kyverno-cli` | `upgrade.legacyPolicyCheck.image.tag`, `crds.migration.image.tag` | `bd2b8b7c9d550ecf04e0bacaf351adce2f82ce67fd3f291075edcee7f8ab4ab4` |
| `ghcr.io/kyverno/readiness-checker` | `test.image.tag`, `webhooksCleanup.image.tag` | `6079a30d75fe7ba868a5a7e5dfa71ee92a3a8bae97adcea1c8cfb1009280ee6c` |

Для закрытой площадки заранее подготовьте образы контроллеров и Helm hooks. Проверка legacy-политик запускается при установке и обновлении, миграция CRD после обновления, а проверка готовности через `helm test`.

У каждого admission controller этого профиля задайте `--imageVerifyCacheEnabled=false`, чтобы недоступность реестра закрывала запрос и после недавней успешной проверки. В chart `3.10.0` флаг передаётся как `admissionController.container.extraArgs.imageVerifyCacheEnabled: "false"`. У готовой политики сверяйте фактический validating webhook. В нём должны быть нужный namespace, `CREATE/UPDATE pods`, `UPDATE pods/ephemeralcontainers` и `failurePolicy: Fail`. Проверьте, что namespace и политика охвачены конфигурацией Kyverno без исключений. Подписи проверяются в validating webhook, а Pod сохраняет исходную ссылку с digest. [Флаг кеша](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/cmd/internal/flag.go#L169-L172) · [Путь валидации](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/cel/policies/ivpol/engine/engine.go#L149-L162)

## Установка и обновление

До подключения namespace остановите запись workload в него, включая запись от контроллера. Установите Kyverno с post-renderer из проверенного комплекта Iori. Он снимает одно право admission ServiceAccount, `deletecollection` на `ValidatingWebhookConfiguration`. При остановке последней реплики запрос удаления группы конфигураций получает отказ, а сохранённый webhook с `failurePolicy: Fail` продолжает закрывать допуск. Права обновлять и удалять конфигурации по имени сохраняются. [Остановка Kyverno](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/webhooks/server.go#L344-L389)

Укажите `bundle_dir` с установленным и проверенным комплектом Iori, `kyverno_chart` с локальным архивом chart и `kyverno_values` с настройками площадки, доверенными материалами и закреплёнными образами. На машине установки нужны Helm 4.2.4 и `/usr/bin/python3` с PyYAML и LibYAML.

```bash
set -euo pipefail
printf '%s  %s\n' 55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301 "$kyverno_chart" |
  sha256sum --check
export HELM_DATA_HOME HELM_PLUGINS
HELM_DATA_HOME=$(mktemp -d)
HELM_PLUGINS="$HELM_DATA_HOME/plugins"
helm plugin install "$bundle_dir/deploy/kyverno-admission/post-renderer"
helm upgrade --install iori-kyverno "$kyverno_chart" \
  --namespace kyverno --create-namespace --values "$kyverno_values" \
  --set webhooksCleanup.enabled=false \
  --post-renderer iori-kyverno-harden-rbac \
  --post-renderer-args=--release=iori-kyverno --post-renderer-args=--namespace=kyverno \
  --wait
```

После сходимости агрегированных ClusterRole запросы от admission ServiceAccount должны дать `no` для `deletecollection` и `yes` для удаления по имени. Проверка требует возможности имперсонировать ServiceAccount с его штатными группами.

```bash
admission_identity=(
  --as=system:serviceaccount:kyverno:kyverno-admission-controller
  --as-group=system:authenticated --as-group=system:serviceaccounts
  --as-group=system:serviceaccounts:kyverno
)
webhooks=validatingwebhookconfigurations.admissionregistration.k8s.io
test "$(kubectl auth can-i deletecollection "$webhooks" "${admission_identity[@]}" || true)" = no
kubectl auth can-i delete "$webhooks/ivpol.validate.kyverno.svc-fail" "${admission_identity[@]}"
```

Включайте запись только после чтения фактической конфигурации webhook с `Fail`, селектором нужного namespace, правилами Pod и путём `/ivpol/validate/<имя политики>`. Подтвердите разрешённый и запрещённый запросы через kube-apiserver. В переходе с более ранней установки сверьте `ownerReferences` webhook до удаления её прежних ClusterRole. Для каждого следующего обновления используйте тот же порядок проверки. Пока namespace открыт для записи, разрешён откат на Helm-ревизию, где сохранены исправленный RBAC и действующий допуск.

## Снятие с эксплуатации

Штатная очистка в chart отключена в команде установки. В закреплённой версии pre-delete hook читает конфигурации validating webhook, но вызывает удаление другого типа ресурсов. Сначала передайте допуск замещающей политике или остановите workload writers и закройте им Kubernetes-запись. Затем удалите политики этого релиза и проверьте, какие конфигурации остались. Оператор с отдельным правом удаления снимает по имени лишь оставшиеся конфигурации этого релиза после сверки их UID и целевого сервиса. Проверьте, что после `helm uninstall` в кластере нет конфигураций со ссылкой на снятый сервис и что конфигурации других релизов сохранены. [Обработчик pre-delete](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/cmd/readiness-checker/main.go#L68-L84)

## Базовый профиль для namespace аккаунтов

Чарт Iori устанавливает один кластерный `ImageValidatingPolicy/iori-base-signed-images` при `imageAdmission.base.enabled=true`. Он охватывает текущие и будущие namespace с именем `acc[0-9a-hjkmnp-tv-z]{17}`. Kyverno передаёт условие по имени namespace в validating webhook. Политика проверяет точный SHA-256 digest и отдельную подпись `cosign sign` v3.1.6 у каждого образа в итоговом Pod, включая init, native sidecar и ephemeral. Проверка проходит при `CREATE` и `UPDATE` Pod, а также при `UPDATE` подресурса `pods/ephemeralcontainers`. [Регистрация условия в webhook](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/controllers/webhook/validating.go#L24-L78)

До запуска workload writers установите и настройте Kyverno по инструкции выше. Передайте доверенный PEM-ключ издателя, тот же JSON корня доверия, который использует сборщик, приватные HTTPS URL Rekor и TUF и JSON bootstrap root TUF. Чарт кодирует bootstrap root для `cosign.tuf.root.data`. Для приватного реестра задайте `imageAdmission.base.registrySecrets` списком имён существующих read-only Secrets в namespace Kyverno. Kyverno использует ключи Rekor и CT из утверждённой ветки TUF. Приватный CA, доступ к реестру и отключение кеша проверки задаются в релизе Kyverno. [Доверенные материалы площадки](#доверенные-материалы-и-реальные-образы)

Чистая установка Kind включает политику в основной релиз Iori. Для установки политики на отдельной площадке можно использовать тот же чарт как отдельный релиз. Пути `build_public_key`, `sigstore_trusted_root` и `tuf_bootstrap_root` указывают на публичные материалы площадки. Файл `base_values` содержит `imageAdmission.base.rekorURL`, `imageAdmission.base.tufMirror` и при необходимости `imageAdmission.base.registrySecrets`.

```bash
helm install iori-image-admission "$bundle_dir/deploy/iori" -n prt-iori --create-namespace --wait \
  -f "$base_values" --skip-crds --set postgresql.enabled=false,walAdmission.enabled=false \
  --set imageAdmission.base.enabled=true \
  --set-file "imageAdmission.base.publicKey=$build_public_key" \
  --set-file "imageAdmission.base.trustedRoot=$sigstore_trusted_root" \
  --set-file "imageAdmission.base.tufRoot=$tuf_bootstrap_root"
```

Перед открытием записи workload дождитесь готовности политики и проверьте созданный webhook. Сверьте `failurePolicy: Fail`, обе записи для Pod, условие `iori-account-namespace` и отсутствие исключений для защищаемых namespace. Проверьте допуск подписанных образов, отказ для тега, неподписанного образа и подписи другого digest, включая ephemeral, и допуск контрольного Pod вне области политики. После недоступности реестра или webhook проверьте отказ на защищаемом запросе. В базовом профиле доверие к digest следует из подписи издателя площадки, а точную привязку образа к назначению подтверждает Iori. Для `trusted-build` применяйте политику для закреплённого namespace с проверкой ожидаемого provenance образа. [Договоры D4/D6](../../docs/product/production/integration-contracts.md)

## Доверенные материалы и реальные образы

Владелец площадки задаёт `variables.profile` в самой кластерной политике для закреплённого namespace. Выберите CEL-строку `"base"` для базового допуска или `"trusted-build"` для окружения с обязательным подтверждением происхождения. Пустое и неизвестное значения закрывают запрос. Pod и его метки или аннотации не участвуют в выборе. Для каждой ссылки карта `approved` назначает точный утверждённый `attestor`. В `base` этой записи достаточно, а `trusted-build` дополнительно требует данные доказанной сборки.

1. Подтвердите через D4 разрешённый реестр, репозиторий, точный digest и целевую платформу. Для OCI index сохраните связь с платформенными manifest и отдельные доказательства, если их требует профиль D4. Первый сквозной прогон можно выполнить на закреплённом `linux/amd64` manifest.
2. На каждую точную ссылку подготовьте запись `approved` из проверенного профиля подписанта и сверьте хеш его открытого ключа. Для `trusted-build` также возьмите `sourceURI`, `builderID`, `buildType` и проверенный по хешу объект `externalParameters` из политики владельца OCI, а `sourceCommit` из доверенной аттестации этой сборки. Представление raw Ed25519 для `attestors[].cosign.key.data` использует тот же публичный ключ в PEM SubjectPublicKeyInfo. Для образов разных производителей выберите их отдельные утверждённые `attestors`. [Действующий профиль владельца OCI](../../docs/deployment/platform.md#владелец-метаданных-oci)
3. Проверьте, что приватный реестр отдаёт OCI 1.1 referrer с DSSE bundle `cosign sign` v3.1.6. Его Statement v1 содержит тип `https://sigstore.dev/cosign/sign/v1`. Для `trusted-build` второй bundle несёт Statement v1 с типом `https://slsa.dev/provenance/v1`. Скрипт публикации подписывает заранее подготовленный Statement через `cosign attest-blob --statement` и прикрепляет bundle к тому же digest через ORAS. Kyverno проверяет их раздельно. Для provenance имена и digest subject, параметры, единственный ожидаемый Git-источник и точный исходный commit сверяются после проверки подписи. Подписи и аттестации установочного архива Iori проверяются своим процессом. [Выход формата Cosign](https://github.com/sigstore/cosign/blob/v3.1.6/cmd/cosign/cli/sign/sign.go#L158-L228) · [Публикация trusted-build](../../docs/deployment/project-file.md#собрать-приложение-из-git) · [Чтение referrers](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/image/verifiers/ivpol/cosign/verifier.go#L128-L205) · [Проверка digest в bundle](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/image/verifiers/ivpol/cosign/verifier.go#L253-L302)
4. Согласуйте проверенный открытый ключ и Sigstore trusted root с административными `--signing-config` и `--trusted-root` сборщика. Передайте тот же утверждённый JSON в `cosign.trustedRoot.value`. Укажите также приватный `cosign.tuf.mirror` и его закреплённый bootstrap root в `cosign.tuf.root.data` или локальном `root.path`. Kyverno этой версии инициализирует TUF до применения inline trusted root. Оставьте оба флага пропуска проверки журнала и SCT в `false`. Задайте приватный `ctlog.url` и подтвердите ключи Rekor и CT из выбранной TUF-ветки или явно закрепите их в `ctlog.rekorPubKey` и `ctlog.ctLogPubKey`. Для Rekor v2 согласуйте подписываемый origin checkpoint с именем хоста из доверенного `baseUrl`. Порт службы укажите в URL, а в origin передайте имя хоста без порта. Для приватного TLS смонтируйте утверждённый CA bundle в каждый admission controller и задайте путь через `SSL_CERT_FILE`. Подтвердите отдельным холодным прогоном доступ с закрытым публичным egress. При закрытом реестре укажите имя существующего read-only registry Secret в namespace Kyverno через `spec.credentials.secrets`. Узел использует свой допуск к pull. [Порядок выбора trust в Kyverno](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/image/verifiers/ivpol/cosign/opts.go#L119-L159) · [Приватный TUF](https://github.com/kyverno/kyverno/blob/f666af06e9bd310c7e730f1523c0430e90371a89/pkg/image/verifiers/ivpol/cosign/opts.go#L359-L418) · [Доступ к реестру](https://kyverno.io/docs/policy-types/image-validating-policy/#credentials) · [Проверка origin Rekor v2](https://github.com/sigstore/sigstore-go/blob/v1.3.0/pkg/verify/tlog.go#L123-L139)

В `base` значение каждой записи `approved` имеет форму `{'attestor': 'build'}`. Для `trusted-build` значения полей записи должны иметь общий CEL-тип `dyn`, поскольку запись содержит и строки, и объект параметров. В смешанных списках и вложенных объектах `externalParameters` также оборачивайте значения в `dyn(...)`. Возьмите сами значения из утверждённой карты параметров без преобразования строк, чисел или булевых значений.

```yaml
- name: approved
  expression: >-
    {
      'registry.example.org/team/catalog@sha256:<64 lowercase hex>': {
        'attestor': dyn('build'),
        'sourceURI': dyn('git+https://git.example.org/team/catalog.git'),
        'builderID': dyn('https://ci.example.org/builders/catalog'),
        'buildType': dyn('https://ci.example.org/build-types/oci/v1'),
        'externalParameters': dyn({'target': dyn('linux/amd64'), 'useCache': dyn(false)}),
        'sourceCommit': dyn('<exact Git commit from verified provenance>')
      }
    }
```

На ревизии Iori `84088b2` в исходниках отсутствуют утверждённый namespace, инвентарь реальных referrers и доверенные ключи для такого допуска. Положительный прогон требует этих входов для образов приложения и доставки. [Доказательства установочного пакета](../../docs/deployment/platform.md)

## Матрица приёмки

Начните с `kubectl apply --dry-run=server -f approved-policy.yaml`. Исполняйте матрицу после подтверждения готовности политики и её webhook на выделенной проверочной площадке. Запросы отказа проводите через серверный dry-run. Для ephemeral используйте `kubectl patch pod … --subresource=ephemeralcontainers --dry-run=server` с подготовленным списком. Проверочной учётной записи нужны `get` и `patch` подресурса на имени контрольного Pod, чтобы запрос дошёл до admission. Для подтверждения готовности web и worker и исхода Job используйте штатный read-back реально созданных экземпляров.

| Запрос или состояние | Ожидаемое наблюдение |
| --- | --- |
| Закрытая фикстура, пропущенный или неизвестный режим | Отказ до проверки образа в реестре. |
| Deployment web, Deployment worker и штатный Job, все образы подтверждены | Admission принимает итоговые Pod. Отдельный read-back подтверждает нужные экземпляры. |
| Подтверждённый init, native sidecar или ephemeral-контейнер с точным digest | Admission принимает Pod или обновление подресурса. |
| Неподтверждённая замена обычного образа через `UPDATE pods` | Отказ на обновление. |
| Неподтверждённый образ в каждом из трёх списков контейнеров | Отказ, в том числе при `UPDATE pods/ephemeralcontainers`. |
| Тег, другой digest или другой репозиторий при том же digest | Отказ по точной ссылке. |
| Подписан точный digest с доверенным ключом, provenance отсутствует | Допуск в `base`, отказ в `trusted-build`. |
| Только provenance без отдельного `cosign sign` | Отказ в обоих режимах. |
| Непроверенный referrer с подходящими полями рядом с проверенным несовпадающим payload | `trusted-build` сверяет только проверенный payload и отклоняет запрос. |
| Чужой ключ, иной subject, источник, commit, сборщик, тип или параметры, дубликат ожидаемого источника | Отказ по соответствующему доказательству. |
| Чужой trust root или неподтверждённая запись журнала | Отказ политики при проверке доверия. |
| Обязательный реестр недоступен после успешного допуска того же digest | При отключённом кеше API отклоняет запись. Зафиксируйте отказ проверки подписи либо таймаут вызова именованного webhook. |
| Остановлена последняя admission-реплика или все её endpoint недоступны | Сохраняется тот же validating webhook с нужным селектором и `Fail`. Kubernetes отклоняет защищённые запросы. После восстановления вновь проходят разрешённые запросы и срабатывают запреты политики. |
| Admission прошёл, новый Pod не готов, трафик идёт на старый backend или Job ещё выполняется | D6 показывает соответствующий исход. Готовность новой ревизии требует фактического подтверждения. |

## Границы D4 и D6

D4 сохраняет проверку доступа, метаданных и выбранной платформы через `CheckManifest`. Для `trusted-build` владелец также подтверждает происхождение. Kyverno проверяет подпись ссылки в итоговом Pod на границе доверенных kube-apiserver, kubelet и runtime. Для `trusted-build` он сверяет её происхождение. Область этой политики — поля `image` контейнеров. Отдельные OCI-артефакты из `spec.volumes[].image` в неё не входят.

D6 сверяет нужную ревизию, текущее назначение, UID, состояние Pod и наблюдаемый образ. Для web он подтверждает активный маршрут к нужному backend. Для Job он связывает ход или терминальный исход с исходным Job UID и runKey. Ограждение старых записей, доверенная доставка и жёсткий runtime-guard сохраняют свои контракты. [Договоры D4/D6](../../docs/product/production/integration-contracts.md) · [Адаптеры площадки](../../docs/product/production/platform-adapters.md) · [Жёсткий runtime-guard](../../docs/deployment/runtime-guard.md)
