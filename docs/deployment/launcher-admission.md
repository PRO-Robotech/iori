# Допуск запуска и доставки значений

Пакет использует серверный TLS для webhook `iori-launch-admission`. Для прямой доставки webhook дополняет аргументы и монтирования единственного `iori-launch-init` по утверждённому профилю. Валидатор проверяет итоговый Pod. Для лабораторного JWT login он нормализует монтирования после Vault Injector v1.7.6. До включения webhook ограничьте создание и изменение управляемых workload учётными записями внешнего контроллера и настройте независимый допуск D6. Он подтверждает происхождение Pod, активное назначение, профиль ревизии и точный шаблон запуска. [Прямая доставка](../product/production/vault-contract.md#прямая-доставка-значений-в-pod) · [Контракт workload](../product/production/vault-contract.md#план-запуска-процесса)

В Kind webhook устанавливается в составе стандартной последовательности из 43 команд `helm install`. Отдельный профиль, пострендеринг и ручная установка webhook для Kind не требуются. Следующая процедура предназначена для внешней площадки. [Порядок установки Kind](openbao-kind.md)

## Развернуть на внешней площадке

Выделите операторский namespace вне списка управляемых namespace приложений. Опубликуйте образы `iori-controller` и `iori-launch-init` из проверенного пакета с сохранением digest. В кластере должны работать cert-manager и cainjector. Укажите готовый `Issuer` в операторском namespace или `ClusterIssuer`, который публикует CA в `ca.crt` Secret выпущенного сертификата. cert-manager выпускает сертификат с DNS SAN `iori-launch-admission.<namespace>.svc`, а cainjector заполняет `caBundle` обеих конфигураций по аннотации `cert-manager.io/inject-ca-from`. Клиентские сертификаты и настройки kube-apiserver для этого webhook не требуются. [Внедрение CA из Certificate](https://cert-manager.io/docs/concepts/ca-injector/#injecting-ca-data-from-a-certificate-resource)

В `launch-admission.json` перечислите точные namespace по `accountId`. Для `carrierImage` возьмите целевой репозиторий и digest `iori-launch-init` из проверенного `release.json`. Для прямой установки оставьте `vaultAgentImage` пустым и передайте непустой `directApprovals`. В каждой записи укажите `namespace`, `serviceAccount`, `profileId`, `profileDigest`, `launchPlanDigest`, `assignmentGeneration`, `revision`, `configMap`, `materialDigest`, `subjectTokenAudience`, `applicationImage`, точный массив `applicationArgs`, `runtimeClassName`, числовые `runAsUser` и `runAsGroup` из утверждённого Pod template. Поколение и ревизия передаются десятичными строками. Если в смешанной установке у ServiceAccount есть прямой профиль, этот ServiceAccount использует прямую доставку во всех окружениях. ConfigMap с материалом создаёт провижионер. В нём хранятся параметры доставки и открытый материал доверия. В защищённом профиле также закрепите `federationTokenAudience` и `vaultAudience`. Две проекции одного ServiceAccount монтируются только в `iori-launch-init`.

В лабораторной конфигурации ниже укажите проверенный digest образа Vault Agent и тот же образ в Injector. Единственный Kubernetes Secret, который может монтировать агент в этой схеме, содержит его материалы TLS. [Пример лабораторного Deployment](../product/production/vault-contract.md#пример-deployment-с-vault-agent-injector)

```json
{
  "version": 1,
  "listen": {
    "address": "0.0.0.0:8443",
    "certificateFile": "/var/run/iori/launch-admission-tls/tls.crt",
    "keyFile": "/var/run/iori/launch-admission-tls/tls.key"
  },
  "namespaces": ["acc0123456789abcdefg"],
  "carrierImage": "registry.example.com/platform/iori-launch-init@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "vaultAgentImage": "registry.example.com/platform/vault@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
}
```

Передайте `launch-admission.json` в renderer и настройте доверенную доставку профиля из OpenBao в Kubernetes Secret конфигурации площадки. При включённой регистрации Job Pod доверенный контроллер доставки добавляет из OpenBao отдельные исходящие mTLS-материалы, на которые ссылается `connection.tls`. Deployment монтирует Secret конфигурации целиком в `/var/run/iori/launch-admission`. Из Secret `tls-iori-launch-admission-server`, выпущенного cert-manager, Deployment монтирует только `tls.crt` и `tls.key` в отдельный каталог. Вебхук читает обновлённую пару при новом TLS-соединении.

Для `--api-server-cidr` передайте адрес источника соединений от API server, который видит CNI у webhook. Разрешены только `/32` для IPv4 и `/128` для IPv6. Повторите флаг для каждого точного адреса при нескольких API server. CNI должен обеспечивать изоляцию входящего трафика к Pod с учётом SNAT и правил узла. Другие NetworkPolicy из того же namespace не должны расширять доступ к webhook. [NetworkPolicy Kubernetes](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

```bash
python3 scripts/render-release-components.py launch-admission --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_CONTROLLER_REPOSITORY" \
  --secret "$IORI_ADMISSION_CONFIG_SECRET" --admission-config launch-admission.json \
  --issuer "$IORI_ADMISSION_ISSUER" --api-server-cidr "$IORI_API_SERVER_CIDR" > launch-admission-k8s.json
```

Для `ClusterIssuer` добавьте `--issuer-kind ClusterIssuer`. Включите сгенерированные ресурсы в штатный процесс развёртывания площадки. Сначала разверните NetworkPolicy, Certificate, ServiceAccount, Deployment и Service. После готовности Certificate и реплик включите обе конфигурации webhook и дождитесь заполнения `caBundle` в каждой до возобновления операций в управляемых namespace.

## Измерить время запуска Pod

Для прямой доставки аннотация `iori.pro-robotech.io/vault-delivery=kaname-jwt` выбирает утверждённый профиль. После проверки образа запускается один `iori-launch-init`. Он устанавливает обёртку в `launcher-bin`, сверяет дайджест плана и запрашивает значения через `POST /v1/prepare`. Сервис доставки проверяет обе проекции ServiceAccount в Kubernetes. Когда есть привязки, он обменивает федеративную проекцию в Kaname через `POST /iam/v1/token` и проверяет права на каждое чтение. Если установка прервалась после копирования, при повторе init сверяет бинарный файл и снова запрашивает допуск.

Init атомарно публикует готовый комплект в ограниченный том `emptyDir` с `medium: Memory`. В основном контейнере `/opt/iori-launch-bin/iori-launch` читает разрешённые версии, формирует окружение и через `exec` запускает исходную команду с её аргументами. При перезапуске контейнера внутри того же Pod обёртка повторно читает этот комплект. Для новой выдачи создаётся новый Pod. Проекции JWT недоступны процессу приложения.

В журнале `iori-launch-init` найдите `Iori delivery completed`. Поле `prepare_ms` измеряет вызов сервиса вместе с передачей и проверкой ответа, `publish_ms` измеряет локальную запись результата. По тому же `trace` найдите `Iori workload Prepare completed` в журнале сервиса доставки. Метка получена из идентификатора попытки. В журнал не попадают токены, имена ключей или значения.

| Поле сервиса, мс | Что измеряется |
|---|---|
| `elapsed_ms` | Время обработки запроса до записи ответа |
| `token_review_ms` | Проверка двух токенов Pod |
| `resolve_ms` | Выбор установленного профиля и участников проверки |
| `opening_approval_ms` и `closing_approval_ms` | Две независимые проверки разрешения по актуальному состоянию |
| `token_exchange_ms` | Получение удостоверения в Kaname до начала второй проверки |
| `read_ms` | Чтение разрешённых значений |

Этапы сервиса входят в `prepare_ms`. Складывать их с временем клиента нельзя. При пустом списке значений проверки токенов и разрешения сохраняются, обмен и чтение пропускаются. Ноль также возможен у этапа короче миллисекунды. При отказе сервис пишет `Iori workload Prepare failed` с именем этапа и исходом.

### Отделить ожидание допуска от времени init

Замерьте отдельно интервалы от создания или обновления Deployment до появления нового Pod, от начала до завершения `iori-launch-init` и от завершения init до `Ready`. Условие `FailedCreate` у ReplicaSet с текстом `direct Deployment workload delivery requires an approved launch` возникает до запуска init. Сопоставьте время события с записью `direct Deployment approval failed` в журнале `iori-controller`. В ней есть длительность `elapsed_ms` и стадия `stage`.

| Стадия | Что проверял контроллер |
|---|---|
| `resolver_unavailable`, `target_read`, `target_selection` | Доступность проверяющего компонента, текущее назначение, регистрацию ServiceAccount и координаты ревизии |
| `renderer_setup`, `approval_render` | Подготовку и построение утверждённой конфигурации запуска |
| `fence_pending` | Первый снимок WAL для открытого допуска ещё содержит незавершённую команду изменения Deployment |
| `fence_read`, `fence_recheck` | Исходное или повторное чтение состояния Deployment и его подтверждения WAL |
| `plan_read`, `plan_verify`, `material_verify` | Сохранённый план, профиль и точное содержимое материалов запуска |
| `selection_recheck` | Совпадение назначения и регистрации при заключительной сверке |

Повторный запрос ReplicaSet проходит полный допуск. Время ожидания до создания Pod не входит в `prepare_ms`. При пустых привязках нулевые `token_exchange_ms` и `read_ms` ожидаемы. При нескольких репликах с одинаковыми привязками сравните обе квитанции Kaname по [инструкции CLI](cli.md#доступ-приложения-к-одному-secret-или-config).

## Перейти на один init-контейнер

На чистой установке используйте один комплект для renderer, обоих webhook, CRI, наблюдателя и образа launcher. В шаблоне до admission остаётся `/iori-launch --install`. После мутации валидатор требует ровно один init и проверяет полный набор аргументов и томов. Старые Pod с двумя init эту проверку не пройдут. При переходе с прежней версии завершите активные Job и пересоздайте Pod приложений штатным контроллером с заново утверждённым планом. Обновление только образа в старом шаблоне недостаточно.

## Обновить защищённые Job

Приостановите выпуск защищённых Job и дождитесь завершения уже запущенных экземпляров на прежнем комплекте сервисов. Разверните владельца доставки с подключённым журналом выдачи и проверьте доступность его подтверждения WAL. Обновите проверку нативных Job, обе точки допуска Pod и наблюдателя. Для нового утверждения закрепите проверенный digest нового образа launcher в renderer, настройках допуска и наблюдателя, затем заново сформируйте и утвердите Job PodTemplate. Новый шаблон включает аннотацию `iori.pro-robotech.io/job-prepare: v1` и имеет новый `ChangeDigest`. После обновления всех обслуживающих реплик проверьте пробный Job и возобновите выпуск.

Допуск Pod добавляет `--durable-job-prepare-v1` к команде `/iori-launch --install --prepare-values /run/iori/delivery/delivery.json sha256:<digest>` утверждённого Job. Init публикует комплект только после того, как владелец доставки подтвердил сохранение записи для этой области и попытки. При несовпадении версий или недоступном подтверждении приложение не запускается. Оба webhook должны оставаться в режиме `failurePolicy: Fail`. Для Deployment флаг `--durable-job-prepare-v1` запрещён.

## Зарегистрировать webhooks

Renderer берёт перечень namespace из профиля. При пустом `vaultAgentImage` webhook проверяет все Pod в этих namespace. В смешанном профиле он выбирает Pod с launcher и одним из признаков доставки. Подбор учитывает проекцию `vault-auth`, аннотацию инъекции, аннотацию прямой доставки или первый аргумент `--value-file`. При обновлении условию валидатора может соответствовать как новый, так и предыдущий Pod. Мутатор с `reinvocationPolicy: IfNeeded` обслуживает CREATE Pod, валидатор обслуживает CREATE и UPDATE Pod и UPDATE `pods/ephemeralcontainers`. [Подбор и повторный вызов Kubernetes](https://v1-34.docs.kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#matching-requests-matchconditions)

Пакет v27 поддерживает опциональный список `jobPodRegistrations` в прямом профиле с пустым `vaultAgentImage`. Укажите ровно одну запись на каждую утверждённую пару `namespace` и `jobName` из `directApprovals`. Для каждого Job укажите точные `creator` и `creatorUid` в его `job` и отдельный клиентский сертификат регистрации в `connection={origin,peerUri,tls}`. В `peerUri` закрепите удостоверение слушателя `reader` принимающего владельца Job. Валидатор объявляет `NoneOnDryRun`, охватывает все CREATE в выбранных namespace и ждёт подтверждения журнала перед Allow для живого CREATE утверждённого Job Pod. Мутатор объявляет `None`. Оба webhook сохраняют `failurePolicy: Fail`. Первый выпуск Job проводится после согласованной установки владельцев, проверки покрытия всеми API server и подтверждения активации через WAL. [Активация регистрации попыток Pod](job-effect-owner.md#включить-регистрацию-попыток-pod)

На пробном namespace выполните серверный dry-run, затем создайте Pod через штатного контроллера. Для прямой доставки в сохранённом Pod и в CRI проверьте один init-контейнер `iori-launch-init` с `/out` и `/vault/secrets` для записи и `/run/iori/delivery` для чтения. Приложение монтирует только `/opt/iori-launch-bin` и `/vault/secrets` для чтения. В лабораторном профиле с Vault Agent установщику доступен только `/out`, проекцию JWT и запись в `/vault/secrets` получает агент. Отдельно проверьте отказ при изменении digest материала, лишнем mount, подмене образа, добавлении контейнера отладки и недоступности webhook. В рабочем профиле оставьте `failurePolicy: Fail` для обеих точек. [Программа приёмки](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

Для проверки отпечатка настройте действующую политику аудита на уровень `Metadata` со стадией `ResponseComplete` для CREATE Pod в управляемых namespace. Для штатно запланированного Pod найдите в доверенном аудите событие успешного CREATE с `validate.launcher.iori.example/iori-structural-pod-shape-v1`. Вебхук возвращает отпечаток, API server добавляет префикс имени webhook. При dry-run отметка отсутствует. Владелец площадки сопоставляет её с независимым чтением точного UID и отдельно проверяет выбранный узел. Если в `objectRef` аудитора нет UID, неизменность UID проверяется в отпечатке независимо прочитанного объекта. [Аудит Kubernetes](https://github.com/kubernetes/kubernetes/blob/v1.34.13/staging/src/k8s.io/api/admission/v1/types.go#L127-L132) · [Привязка к сохранённому Pod](../product/production/platform-adapters.md#общая-точка-наблюдения-и-бюджет)

Наблюдатель передаёт запись из аутентифицированного аудита того же API server в `PodProvenanceReader.GetAdmittedFromAudit`. В конфигурации площадки закрепите точное имя validating webhook и аутентифицированного создателя Pod. UID Pod, UID ServiceAccount и прямую ссылку на контроллер берите из независимого наблюдения и утверждённого профиля. Адаптер сверяет тип события, успешный CREATE, автора и отпечаток с сохранённым Pod. При повторной попытке `generateName` сервер может сохранить первое значение общей отметки запроса. Обновлённый webhook также записывает `iori-pod-shape-v1-<podUID>` для каждой попытки. Читатель предпочитает отметку точного UID и поддерживает общую отметку для прежних установок. Выход содержит audit ID и время завершения CREATE. Подтверждение запуска и актуальность ограждения проверяются отдельно перед публикацией снимка. [Адаптер аудита](../../internal/kubeobserve/pod_create_audit.go)
