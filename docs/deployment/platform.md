# Подготовка и развёртывание платформы Iori

Эта инструкция для владельца установки. На чистом Kind начните с закреплённой последовательности Helm. Профиль разворачивает `iori-api`, `iori-controller`, `iori-acl-controller`, `iori-proxy`, `iori-admin` и один CNPG Cluster Iori. Миграция и обработчики OAuth-входа находятся в Pod API, регистрацию пользователя обслуживает Kaname. Допуск production требует подтверждённых D1–D6, E1–E4 и применимых O01–O08 на том же кандидате. [Установка на чистый Kind](openbao-kind.md) · [Состав production v1](../product/production/implementation.md#7-целевая-поставка-iori)

Приведённые настройки JWT login и Kubernetes login для Vault воспроизводят лабораторную установку. В production клиент получает штатный OAuth JWT Kaname. Защищённый маршрут проверяет текущее право и доказательство операции, а затем предъявляет тот же JWT Vault. Закрепите и проверьте выбранный профиль прямого доступа в D5 и D6 до допуска установки. [Контракт Vault](../product/production/vault-contract.md#роли-и-удостоверения) · [Текущая готовность](../product/production/readiness.md)

## 1. Собрать и проверить контракт локально

Откройте корень репозитория в Bash. Нужны Go 1.26.12, Python 3, `mktemp`, `cmp` и `sha256sum`. Скрипт берёт proto Kaname из версии Go-модуля в `go.mod` и проверяет исходные байты ZIP в свежем кэше по `go.sum`. Используйте доверенный Go-прокси вашей площадки. [Версии Go-модулей](../../go.mod) · [Скрипт сборки](../../scripts/build-proto.sh)

Для воспроизводимой сборки v77 используйте [сохранённое дерево Kaname](../../.github/inputs/kaname-f564026b-source.tar). Коммит `f564026b` недоступен через публичный Go proxy. [Подготовка модуля](../../.github/scripts/prepare-kaname-module.sh) требует Git, GNU tar и Info-ZIP `zip`. Она сверяет архив, commit, дерево и обе суммы `go.sum`. Только этот модуль читается из временного файлового прокси. Обычные настройки Go остаются без изменений. В CI этот шаг выполняется отдельно в каждом задании до сборки. При работе с отдельным checkout коммита `044eca45` запускайте скрипт из ветки поставки, оставив рабочим каталогом корень исходников Iori.

```bash
(
  set -euo pipefail
  bash .github/scripts/prepare-kaname-module.sh
  iori_contract_tmp=$(mktemp -d)
  GOWORK=off go list -mod=readonly -m github.com/PRO-Robotech/corelib github.com/PRO-Robotech/kaname
  GOWORK=off go test -mod=readonly ./internal/cmd/protocontract
  ./scripts/build-proto.sh "$iori_contract_tmp/iori-a.pb" "$iori_contract_tmp/kaname-registration-a.pb"
  ./scripts/build-proto.sh "$iori_contract_tmp/iori-b.pb" "$iori_contract_tmp/kaname-registration-b.pb"
  for contract in iori kaname-registration; do
    test -s "$iori_contract_tmp/$contract-a.pb"
    cmp -- "$iori_contract_tmp/$contract-a.pb" "$iori_contract_tmp/$contract-b.pb"
    sha256sum "$iori_contract_tmp/$contract-a.pb" "$iori_contract_tmp/$contract-b.pb"
  done
)
```

Ожидайте `corelib v1.16.3`, Kaname `v0.0.0-20261215183205-f564026b1a97` для пакета Iori формата `61`, успешную проверку `protocontract` и совпадение каждой пары дескрипторов. Дескриптор Iori объединяет свои `.proto`, используемые контракты Kaname и общие дескрипторы corelib. Отдельный `kaname-registration` закрепляет контракт чтения регистрации для установки. В актуальном исходном дереве сверяйте **36 RPC Iori, 31 публичную HTTP-привязку, 5 приватных gRPC и 17 мутаций с результатом Operation**. Пять HTTP-запросов к метрикам и журналам идут сверх этих привязок. Общие `corelib.operation.OperationService.Get` и `Cancel` учитываются отдельно. [Владение protobuf](../product/production/README.md#владение-protobuf-и-сборка) · [OpenAPI v1](../product/production/openapi-v1.yaml)

Дескриптор поставки включает `google.rpc.Status` и типы подробностей ошибки, включая `google.rpc.ErrorInfo` и `google.rpc.BadRequest`. Клиенты, которые читают набор дескрипторов во время выполнения, могут декодировать причину отказа и указания по повтору из `grpc-status-details-bin`.

### Локальная проверка DL01

Укажите каталог с серверными бинарниками PostgreSQL 18. Запустите скрипты в корне Iori от обычного пользователя. `test-dl01.sh` создаёт временный кластер с приватным Unix-сокетом, применяет миграцию и удаляет кластер после прогона. Запросы проходят по HTTPS через штатный HTTP-обработчик. Авторитеты Kaname, метаданных OCI и подтверждения WAL в этом прогоне предоставляет тестовая фикстура.

```bash
./scripts/generate-api.sh --check
PG_BINDIR=/usr/lib/postgresql/18/bin ./scripts/test-dl01.sh
```

Прогон проверяет сохранённую ревизию, повтор квитанции, конкурирующие записи, смену правил нормализации и отказ на внешних привязках раннего среза. [Сценарии приёмки](../product/production/quality.md#допуск-квитанции-и-восстановление-записи)

Для проверки регистрации ролей заказа PostgreSQL, допуска WAL и ротации выполните отдельный прогон. Нужны `openssl`, Python 3, сервер PostgreSQL 18 и `pg_basebackup` той же основной версии. Если `pg_basebackup` находится в другом каталоге, задайте `PG_CLIENT_BINDIR`.

```bash
PG_BINDIR=/usr/lib/postgresql/18/bin ./scripts/test-dl01.sh --database-orders
```

В этом режиме временный PostgreSQL открывает дополнительный порт на `127.0.0.1`. TCP-подключения разрешены только по клиентскому сертификату к тестовой базе регистрации. Временный CA и ключи создаются в закрытом каталоге прогона и удаляются вместе с ним. Убедитесь, что в журнале для `CNPG_group_certificate_authentication` и `native_certificate_and_retirement` указан `PASS`. Проверки охватывают вход под выделенными ролями, отказ при подмене сертификата, отзыв доступа и создание новой роли. Для проверки отставания WAL поднимается физическая реплика. Приёмка установки в Kind и переключение реального кластера CNPG выполняются отдельно.

Проверки резервирования W2 запускаются на отдельной временной базе. Они охватывают HTTPS-вызовы создания, повторы квитанций, границы квот, обновление данных DL01 и откат миграций.

```bash
PG_BINDIR=/usr/lib/postgresql/18/bin ./scripts/test-dl01.sh '^TestW2(Reservations|StoreMigrationAndReservationBoundaries)$'
```

Проверки подтверждения регистрации и каталога запускаются на самостоятельных временных базах. Регистрационные снимки и сроки JWS в этих сценариях задаёт тестовый авторитет.

```bash
export PG_BINDIR=/usr/lib/postgresql/18/bin
./scripts/test-dl01.sh '^TestW2ConfirmRegistration$'
./scripts/test-dl01.sh '^TestW2StoreConfirmationBoundaries$'
./scripts/test-dl01.sh '^TestW2Catalog$'
```

Чтение истории и аудита проверяется по точным правам Kaname, границам пагинации и подтверждённым записям PostgreSQL. Сценарий хранилища W2 также проверяет добавление ID аудита к уже существующим квитанциям и обратную миграцию.

```bash
PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race ./scripts/test-dl01.sh '^TestW3HistoryAndAudit$'
```

Декларации W3 и неизменяемые ключи Job проверяются через HTTPS и PostgreSQL. Сценарий охватывает web, worker и Job, проверки точных метаданных привязок, сравнение старых квитанций и запрет повторного использования замещённого `runKey`.

```bash
PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race ./scripts/test-dl01.sh \
  '^Test(W3SpecDeclarations|W3StoreJobRuns)$'
```

Намерения Secret и Config проверяются с временным PostgreSQL и HTTPS-ответами управляемого Vault. Сценарий проводит запрос через публичный API и штатный клиент KV v2. После потери ответа на `CAS=0` новый запрос восстанавливает квитанцию по `subkeys`, а чтение значений проходит отдельный допуск и аудит.

```bash
PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race ./scripts/test-dl01.sh \
  '^Test(W3VaultHTTPS|W3StoreVaultIntent)$'
```

Чтобы проверить тот же обработчик через исполняемый CLI, соберите бинарь из проверяемой редакции и передайте его абсолютный путь. Сценарий проверяет потерю ответа после коммита, два способа восстановления квитанции, точное раскрытие версии в защищённый файл и удаление Secret.

```bash
cli_test_dir=$(mktemp -d)
GOWORK=off go build -buildvcs=false -mod=readonly -trimpath -o "$cli_test_dir/iori" ./cmd/iori
IORI_CLI_BIN="$cli_test_dir/iori" PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race \
  ./scripts/test-dl01.sh '^TestW3VaultHTTPS$'
```

Локальный сценарий W5 проводит назначенного контроллера через приватный gRPC с mTLS, публикует `ReportStatus` и проверяет статус той же ревизии через HTTPS. Он проверяет восстановление квитанции, свежесть наблюдения и снятие маршрута под действующим ограждением. В сценарии используются реальный PostgreSQL и управляемые авторитеты владельцев эффектов.

```bash
PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race ./scripts/test-dl01.sh \
  '^Test(W5StatusLifecycle|W4Assignments|W4StoreAssignmentBoundaries|RouteRetirementStore)$'
```

Отдельный сценарий читает доказательство workload по mTLS у управляемого владельца через штатный D6-клиент и проверяет результат штатным `ReportStatus` с PostgreSQL. Он сверяет точную цель, отказ на нарушенной области и результате и восстановление принятой квитанции после остановки владельца.

```bash
GOWORK=off go test -race -mod=readonly -count=1 ./internal/effectreadback
PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race ./scripts/test-dl01.sh '^TestD6OwnerReadBack$'
```

Транспортный цикл проверяется на трёх TCP-слушателях. Отдельный PostgreSQL-прогон проверяет допуск primary, чтение журнала миграций с runtime-ролью и отсутствие готовности подтверждать мутации без удалённого сброса WAL.

```bash
GOWORK=off go test -race -mod=readonly -count=20 ./internal/apiserver
PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race ./scripts/test-dl01.sh '^TestW2StoreMigrationAndReservationBoundaries$'
PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race ./scripts/test-dl01.sh '^TestAPIRuntime$'
GOWORK=off go test -race -mod=readonly -count=1 ./internal/apiconfig ./internal/walauthority
```

## 2. Зафиксировать кандидата и подготовить зависимости

Для установки соберите паспорт одного кандидата. В него входят ревизия исходников, SHA-256 дескриптора и OpenAPI, digest образов Iori, мигратора, контроллера и используемых клиентов, подписанное происхождение сборки и SBOM, версия схемы, точные версии и конфигурации внешних сервисов. Пакет поставки должен содержать инсталляционный артефакт и команду установки, которую проверил его владелец. Закрепите исполняемые версии провижионера и компонентов доставки в Pod. Параметры площадки и доверия фиксируйте в паспорте по безопасным локаторам, без самих закрытых ключей и токенов. [Артефакты выпуска и совместимость](../product/production/implementation.md#4-обновление-приватное-наблюдение-и-поставка-образов)

В Kaname примените доставленный посев идентичности регистрации, настройте допуск писателя к точным Account и опубликуйте каталог Iori отдельным Plan/Apply. В паспорт внесите отпечатки обоих манифестов, полученную ревизию модели и доказанные области допуска. [Порядок подготовки Kaname](../../deploy/kaname/README.md#подготовить-писателя-регистрации)

### Собрать и проверить пакет компонентов

Из успешного прогона CI на `main` или pull request из того же репозитория скачайте `iori-components-linux-amd64-<SHA>-attempt-<N>` в разделе **Artifacts**. В браузере GitHub отдаёт ZIP с одним файлом `.tar.gz`. Команда `gh run download <RUN_ID> --repo PRO-Robotech/iori -n <ARTIFACT_NAME>` извлекает этот файл. Возьмите полный SHA Git и SHA-256 файла `.tar.gz` из сводки того же прогона. Для pull request это SHA проверенного GitHub merge commit. Архив CI подтверждает побайтовое совпадение двух сборок. Для установки также нужны подписанные материалы и утверждённая политика выпуска, описанные ниже.

На Linux с Go `1.26.12` возьмите полный SHA исходной ревизии из записи сборки и откройте checkout этой ревизии. Нужны Git, Bash, GNU coreutils, tar и Python 3.11 или новее, а также доступ к тем же закреплённым зависимостям, что и при сборке контракта. Сборщик берёт файлы из Git-объекта. В пакете v32 три исполняемых файла для Linux amd64 (`bin/iori`, `bin/iori-launch`, `bin/iori-runtime-guard`) и OCI layout для `iori-api` с режимом миграций, общего `iori-adapter`, `iori-controller` с отдельным режимом допуска, портала, установщика launcher и владельцев эффектов. Пакет также содержит OCI-образ `iori-vault-projection-owner` и SQL-контракт `contracts/vault-projection-journal.sql`. Полный инвентарь перечислен в `release.json`. Укажите ещё не существующий каталог назначения. [Сборка контракта](#1-собрать-и-проверить-контракт-локально) · [Установка узлового CRI guard](runtime-guard.md) · [Чтение состояния Kubernetes](kubernetes-readback.md) · [Установка допуска](launcher-admission.md)

```bash
./scripts/build-release-components.sh "$IORI_REVISION" "$IORI_BUNDLE"
python3 scripts/verify-release-components.py "$IORI_BUNDLE" --revision "$IORI_REVISION"
```

В `release.json` записаны ревизия, digest образов, SHA-256 исполняемых файлов и материалов сборки. `SHA256SUMS` охватывает файлы пакета. Перед использованием пакета с внешнего носителя сверьте подписанное происхождение из доверенного канала выпуска и исходный SHA. Проверка содержимого сверяет байты с паспортом, включая OCI-граф каждого образа. Инвентарь Go-модулей помогает собрать SBOM полного кандидата.

Для установки из архива возьмите из доверенного канала полный `IORI_REVISION`, `IORI_ARCHIVE_SHA256` и утверждённую `IORI_RELEASE_POLICY`. Укажите локальный архив в `IORI_ARCHIVE`, новый каталог назначения в `IORI_BUNDLE` и отдельный каталог подписанных материалов в `IORI_EVIDENCE`. Родитель `IORI_BUNDLE` должен уже существовать и находиться на локальной Linux-файловой системе с поддержкой `renameat2(RENAME_NOREPLACE)`, например ext4. Путь `COSIGN` должен указывать на проверенный бинарник. Запустите команду от обычного пользователя из доверенного checkout указанной ревизии.

```bash
python3 scripts/open-release-archive.py "$IORI_ARCHIVE" "$IORI_BUNDLE" \
  --revision "$IORI_REVISION" --archive-sha256 "$IORI_ARCHIVE_SHA256" \
  --evidence "$IORI_EVIDENCE" --policy "$IORI_RELEASE_POLICY" --cosign "$COSIGN"
```

Команда проверяет SHA-256 собственной копии архива до распаковки и проверяет подписанную опись, происхождение и состав компонентов в закрытом временном каталоге. Проверенный пакет появляется на месте `IORI_BUNDLE` одним переименованием. Имеющийся каталог назначения защищён от перезаписи.

Начиная с v24 пакет содержит чарты Envoy Gateway и демонстрационной базы CloudNativePG по путям `deploy/envoy-gateway` и `deploy/database-example`, а также `docs/deployment/project-file.md`. Паспорт `release.json` перечисляет каждый файл в `siteAssets`. После проверки подписи указывайте Helm пути к чартам внутри `IORI_BUNDLE` и передавайте значения площадки отдельным файлом. Для пакетов v23 и более ранних форматов берите чарты из checkout точного `IORI_REVISION`. Такой checkout также нужен для сборки образа демонстрационного издателя привязки и для связанных примеров приложения. [Чарт Envoy Gateway](../../deploy/envoy-gateway/README.md) · [Чарт CloudNativePG](../../deploy/database-example/README.md) · [Декларация приложения](project-file.md)

Пакет v33 закрепляет манифесты и скрипт запуска сборочного Job в `deploy/project-build`. Установите клиент из проверенного `IORI_BUNDLE` в namespace с `enforce=restricted`. Площадка отдельно предоставляет образ клиента с закреплённым digest, PVC для исходников и результата и BuildKit с mTLS. [Установка сборочного клиента](../../deploy/project-build/README.md)

Пакет v25 добавляет OCI `iori-controller` для активации защищённого назначения с политикой `base`. Его SBOM и SLSA Build Provenance относятся к digest собственного OCI-манифеста. [Установка контроллера](#установить-контроллер-базового-назначения)

Пакет v26 включает `contracts/job-fence-dispatch.sql`. Контракт фиксирует точный `Audit-ID` одноразового запроса Job fence в той же записи PostgreSQL, которая выдаёт право отправки. [Установка и обновление владельца Job](job-effect-owner.md)

Пакет v27 добавляет `contracts/job-pod-attempts.sql`. `release.json` и `SHA256SUMS` закрепляют точные байты SQL в подписанной описи выпуска. Новый контракт входит в пакет с тем же набором исполняемых компонентов. Регистрация попыток Pod включается после согласованной установки webhook и подтверждения активации через WAL. [Активация регистрации попыток Pod](job-effect-owner.md#включить-регистрацию-попыток-pod)

Пакет v28 включает чарт `deploy/observability`, пострендерер Envoy, примеры значений и проверки стенда. Опись выпуска закрепляет их пути, контрольные суммы и режимы запуска. Для установки используйте чарт из открытого подписанного пакета и примените каталог Kaname из того же пакета. [Установка наблюдаемости](../../deploy/observability/README.md) · [Чтение ingress логов](../product/production/ingress-logs.md)

Начиная с v4 пакеты включают `contracts/kaname-installation.iam.yaml` для начальной доставки и `contracts/kaname-catalog.iam.yaml` для Plan/Apply. Начиная с v5 они включают `contracts/workload-readback.sql` для отдельной базы истории workload, с v7 — `bin/iori-launch`, с v8 — OCI `iori-launch-init`. Проверяющий сверяет байты внутри init-образа с `bin/iori-launch` и точку входа с `/iori-launch --install`. Пакет v9 добавляет OCI `iori-launch-admission`, v10 добавляет OCI `iori-workload-plan-owner` и `contracts/workload-plans.sql`. Для ранее собранного пакета без манифестов Kaname возьмите их из точной исходной редакции и проверьте по паспорту установки. [Манифесты Kaname](../../deploy/kaname/README.md) · [Установка webhook launcher](launcher-admission.md)

Пакет формата 49 включает два шаблона чарта Iori для нативной доставки в Pod и guard OpenBao внутри одного `iori-proxy`. `release.json` перечисляет оба файла в `siteAssets`, а проверяющий требует их точные пути, контрольные суммы и режимы. Для установки используйте чарт `deploy/iori` из проверенного пакета. [Профиль нативной доставки](../../deploy/iori/README.md#нативная-доставка-значений-в-pod)

### Проверить подписанные материалы выпуска

Для проверенных пакетов начиная с v2 храните отдельный каталог доказательств. Сканер собирает SPDX 2.3 для каждого исполняемого файла и образа. Доверенная среда сборки выпускает SLSA Build Provenance для каждого из этих компонентов. Для OCI subject — SHA-256 байтов манифеста из пакета, для двоичного компонента — SHA-256 исполняемого файла. Используйте имя компонента из `release.json` и один subject в каждом in-toto Statement v1. [SLSA Build Provenance](https://slsa.dev/spec/v1.2/build-provenance)

Сборщик формирует `buildDefinition` и `runDetails` по фактической CI-сборке. В `resolvedDependencies` фиксируется исходный репозиторий с `digest.gitCommit`. Для Linux/amd64 используйте Syft `v1.57.2` и Cosign `v3.1.6` с проверенными контрольными суммами. Проверяющему также нужен OpenSSL для разбора открытых ключей. В `IORI_SIGNING_CONFIG` задайте утверждённый файл сервисов подписи. Для профиля `private` создайте файл без удалённых сервисов командой `"$COSIGN" signing-config create --out "$IORI_SIGNING_CONFIG"`. [Выпуск Syft](https://github.com/anchore/syft/releases/tag/v1.57.2) · [Выпуск Cosign](https://github.com/sigstore/cosign/releases/tag/v3.1.6)

Повторите команду для каждого имени компонента в `IORI_COMPONENT`. `IORI_SUBJECT_FILE` указывает на исполняемый файл в `bin/` или файл OCI manifest из `oci/<компонент>/blobs/sha256/` по digest из паспорта. В `IORI_STATEMENT` передайте готовый Statement для этого файла. `IORI_BUILD_SIGNER` и `IORI_RELEASE_SIGNER` — ссылки на разные ключи в доверенном контуре.

```bash
mkdir -p "$IORI_EVIDENCE/provenance"
"$COSIGN" attest-blob --yes --key "$IORI_BUILD_SIGNER" --signing-config "$IORI_SIGNING_CONFIG" \
  --statement "$IORI_STATEMENT" --bundle "$IORI_EVIDENCE/provenance/$IORI_COMPONENT.sigstore.json" \
  "$IORI_SUBJECT_FILE"
```

```bash
python3 scripts/build-release-sbom.py "$IORI_BUNDLE" --revision "$IORI_REVISION" \
  --syft "$SYFT" --output "$IORI_EVIDENCE/sbom"
python3 scripts/release-evidence.py prepare "$IORI_BUNDLE" "$IORI_EVIDENCE" \
  --revision "$IORI_REVISION" --cosign "$COSIGN" --policy "$IORI_RELEASE_POLICY"
```

Владелец выпуска подписывает проверенный `release-evidence.json` своим отдельным ключом и сохраняет подпись в `release.sigstore.json`. Этот индекс связывает паспорт, контрольные суммы пакета и SPDX и attestations каждого компонента. При развёртывании возьмите ожидаемый SHA и политику из доверенного канала. До публикации образов или использования CLI проверьте неизменяемые локальные копии. [Подпись и проверка Cosign](https://github.com/sigstore/cosign/blob/v3.1.6/doc/cosign_verify-blob.md)

```bash
"$COSIGN" sign-blob --yes --key "$IORI_RELEASE_SIGNER" --signing-config "$IORI_SIGNING_CONFIG" \
  --bundle "$IORI_EVIDENCE/release.sigstore.json" "$IORI_EVIDENCE/release-evidence.json"
python3 scripts/release-evidence.py verify "$IORI_BUNDLE" "$IORI_EVIDENCE" \
  --revision "$IORI_REVISION" --cosign "$COSIGN" --policy "$IORI_RELEASE_POLICY"
```

Политика `version: 1` задаёт точные `sourceUri`, `builderId`, `buildType`, объект `externalParameters`, абсолютные пути к двум различным открытым ключам в `buildKeyFile` и `releaseKeyFile`. Режим `signatureLog: "required"` использует закреплённый `trustedRootFile` и проверяет свидетельства журнала. Режим `"private"` предназначен для установки с отдельными утверждёнными ключами и собственным учётом подписей. В этом режиме проверка работает с локально закреплёнными ключами без журнала Sigstore. Ключи подписи остаются в отдельных контурах сборщика и владельца выпуска. [Проверка blob-attestation](https://github.com/sigstore/cosign/blob/v3.1.6/doc/cosign_verify-blob-attestation.md)

### Подготовить образы и объекты установки

Скопируйте образы из проверенных OCI layout в свои репозитории с сохранением digest. Учётной записи загрузки нужны права push в целевые репозитории. Узлам Kubernetes нужны права pull. `$IORI_PORTAL_REPOSITORY` и `$IORI_API_REPOSITORY` содержат `registry/path` целевого образа. Init-контейнер API использует тот же образ по digest и выполняет команду `migrate`.

До допуска пользовательских нагрузок установите и проверьте политику подписи образов для namespace приложений. Базовый профиль проверяет подпись точного digest. Профиль `trusted-build` дополнительно проверяет происхождение сборки. Манифест политики и инструменты подписанной публикации входят в проверенный пакет. [Установка Kyverno и проверка политики](../../deploy/kyverno-admission/README.md)

```bash
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-portal:iori-portal" \
  "docker://$IORI_PORTAL_REPOSITORY:$IORI_REVISION"
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-api:iori-api" \
  "docker://$IORI_API_REPOSITORY:$IORI_REVISION"

python3 scripts/render-release-components.py portal --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_PORTAL_REPOSITORY" > portal-k8s.json
```

Для init-контейнера площадки задайте `$IORI_LAUNCHER_REPOSITORY` и опубликуйте OCI `iori-launch-init`. В Pod template укажите полученный образ по digest компонента `iori-launch-init` из проверенного паспорта. [Прямая доставка в Pod](../product/production/vault-contract.md#прямая-доставка-значений-в-pod) · [Лабораторный пример с Vault Agent Injector](../product/production/vault-contract.md#пример-deployment-с-vault-agent-injector)

```bash
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-launch-init:iori-launch-init" \
  "docker://$IORI_LAUNCHER_REPOSITORY:$IORI_REVISION"
```

Подготовьте namespace и секреты установки до применения объектов. Для приватного реестра передайте рендереру `--pull-secret` с именем Secret типа `kubernetes.io/dockerconfigjson` в том же namespace. Для миграции создайте Secret `iori-migrate-material` с DSN отдельной административной PostgreSQL-роли в ключе `dsn` и доверенным CA в `ca.crt`. Bootstrap схемы требует права управления владельцами объектов и выдачи доступа к `pg_control_system()`. Используйте `sslmode=verify-full` и DNS-имя PostgreSQL из SAN серверного сертификата. Миграционный Secret монтируется в init-контейнер `iori-migrate`. Основной контейнер `iori-api` получает отдельный Secret с runtime DSN.

Для портала создайте Secret `iori-portal-material`. Поместите конфигурацию приложения в ключ `portal.json` этого Secret. В конфигурации задайте адрес `0.0.0.0:8443` и абсолютные пути к плоским файлам в `/var/run/iori/portal`. Например, ключи Secret `tls.crt`, `tls.key`, `oauth-client-secret`, `kaname-public-ca.pem`, `kaname-signing.pub`, `inspection.crt`, `inspection.key` и `kaname-internal-ca.pem` соответствуют одноимённым файлам. Дополнительные PEM-пины указывайте в массиве `kaname.keys`. Храните материалы в защищённом контуре площадки. [Пример конфигурации портала](#портал-браузерного-входа)

```bash
(
  set -e
  kubectl apply -f portal-k8s.json
  kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-portal --timeout=2m
)
```

Миграции выполняются при запуске каждого нового Pod API. PostgreSQL сериализует их транзакционной блокировкой. Повторный запуск сверяет уже применённые версии и контрольные суммы. При ошибке `kubectl logs deployment/iori-api -c iori-migrate` показывает журнал init-контейнера, а Pod остаётся неготовым до успешного прогона. [Порядок установки API](api.md#манифест-kubernetes) Внешний L4 вход направляет TLS на Service портала. Проверьте сертификат и `Host`, а затем проведите вход из CLI через действующий Kaname. Для ротации файлов доверия и ключей выполните rollout портала. Перед допуском полного кандидата добавьте образы API и внешнего контроллера, подписанное происхождение и SBOM, затем выполните разделы 3–5 на одном стенде.

Версионированная конфигурация транспорта и базы использует `version: 1`, `installationId`, три адреса `public`, `private`, `ops` и `shutdownTimeout`. Укажите абсолютные файловые пути к серверным цепочкам и ключам, CA клиентских сертификатов контроллера, `database.dsnFile` и `database.caFile`. Настройте DSN с `sslmode=verify-full` на каждом адресе. Пул проверяет роль PostgreSQL и исключает узлы в recovery при подключении. Доказательство допуска primary приходит отдельным запросом к операционному владельцу. [Операционный интерфейс допуска](../product/production/postgresql-authority.md)

Задайте непересекающиеся профили токенов Kaname для публичного входа и контроллера. Сборка API закрепляет обе аудитории и отклоняет один токен, содержащий их одновременно. Приватный вход дополнительно сверяет URI сертификата с установленной парой субъекта и клиента для Account.

| Раздел конфигурации | Настройки |
|---|---|
| `runtime` | `kanameIssuer`, `publicKaname`, `privateKaname` и `controllerProfilesFile`. Для каждого входа укажите `introspectionUrl`, `iamAddress`, `audience`, `timeout`, `tls` и `serviceAccountClients` в виде `ID ключа → ID сервисного аккаунта Kaname`. Для входа пользователя на публичной стороне задайте `portalClientId`. |
| `runtime.registration` | `catalogRevision`, `modelRevision`, `modelDigest`, аудитория свидетельств регистрации и список `provisioners` с `subjectId`, `clientId`, `name`. Укажите активный `modelRevision` Kaname как положительную десятичную строку без ведущих нулей. Для каждого ключа задайте `scopes` с точными видами ресурса, Account, Project и профилем провижионера либо `liveProject` с `provisionerProfile` и `kinds`. |
| `runtime.assignmentProof` | Аудитория свидетельств барьера и ключи с точными областями `kind`, `targetId`, `mechanism`. В обоих списках `keys` укажите `issuer`, `keyId` и `publicKey`. `publicKey` содержит 32 исходных байта открытого Ed25519-ключа в base64url без padding. |
| `platform.wal` | `owner` с `origin`, точным `peerUri` и `tls`. Настраиваемый `timeout` по умолчанию равен `2s`. |
| `platform.registry` | `registries` по имени OCI-реестра, каждая запись с `id`, `endpoint` (`/v1/check-manifest`), `tls` и закреплённым `peerUri` владельца. Укажите `timeout` и `profiles` с платформами и, где требуется, `trustedBuild` (`id`, `revision`). Целевой профиль задаётся через `defaultProfileId` или точное сопоставление в `environmentProfiles` по четырём ID и `profileId`. |
| `platform.evidence` | `owners` по ID с `origin`, точным `peerUri` и `tls`. Свяжите их с эффектами в `targets` (`kind`, `targetId`, `ownerId`). Для `workloads` и `routes` можно добавить `retirementOwnerId`, если завершение снятия подтверждает отдельный владелец по тому же `targetId`. При необходимости задайте `timeout` и `parallelOwners`. |
| `platform.placement` | `owner` с `origin`, точным `peerUri` и `tls` для `/v1/resolve-read-targets` и `/v1/plan-assignment`. Укажите отдельный peer относительно `platform.evidence.owners`. `timeout` по умолчанию равен `2s` и ограничен `3s` и оставшимся общим временем API. [Контракт планирования](../product/production/platform-adapters.md#планирование-назначения) · [Контракт размещения](../product/production/platform-adapters.md#размещение-селекторов) |
| `platform.references` | Независимые каталоги `routes` и `databases`. Для каждого задайте `owner` (`origin`, `peerUri`, `tls`) с необязательным `timeout` или `emptyCatalog: true` для установки без опубликованных привязок этого вида. По умолчанию проверка владельца с перепроверкой исходного актора ограничена тремя секундами. [Протокол метаданных D5](../product/production/platform-adapters.md#d5-проверка-версии-маршрута-и-привязки-бд) |
| `platform.vault` | Для production укажите `authMode=protected-oauth` и закрепите HTTPS `origin` авторитетного Vault, `namespace`, `kvMount`, `profileDigest` и отдельный защищённый маршрут. `timeout` по умолчанию равен `3s` и ограничен этим потолком. JWT login и стендовый `kaname-jwt` описаны в профиле API. [Профиль прямого доступа](api.md#прямой-профиль-vault) |

Каждый `tls` содержит абсолютные пути `certificateFile`, `keyFile` и `caFile`. Используйте отдельные удостоверения с полномочиями соответствующего владельца. Сборка запуска создаёт клиентов маршрутов, БД и Vault из конфигурации установки. Публичный API проверяет основное удостоверение, а защищённый профиль Vault связывает с ним удостоверение выделенной аудитории. Подпись операции использует подтверждённое состояние того же WAL-репозитория PostgreSQL, что и обработчики API. Планирование и размещение используют один закреплённый профиль. Настройте для каждой планируемой цели владельца read-back и доверенный ключ барьера с той же парой `kind,targetId`. Для Vault настройте точную регистрацию, подтверждение проекции, защищённый маршрут и обычную OAuth-выдачу Kaname. [Сборка запуска](../../internal/apiconfig/start.go)

Ключ `liveProject` можно установить до создания клиентского Project. Профиль этого ключа связывается ровно с одной парой `subjectId` и `clientId` из `provisioners`. При подтверждении Iori сверяет подписанные Account, Project, ресурс, предков, версию и каталог с сохранённым резервом. Затем он получает точную регистрацию через нативный `runtime.kanameAuthorities` и повторно проверяет полномочие провижионера в Kaname. Саму выдачу и регистрацию ресурса выполняют их владельцы. [Подтверждение регистрации](../../internal/service/confirmation.go)

На первом запуске без опубликованных привязок явно задайте `emptyCatalog: true` для соответствующих каталогов. Проверка декларации без таких ссылок продолжит работу. Ссылка на маршрут или БД из пустого каталога отклоняется с `DEPENDENCY_UNAVAILABLE`. Для настоящих привязок подключите их владельца и проведите живую приёмку. Указанное в декларации требование создать БД проходит отдельную проверку предложения и права `v_requestdatabase`.

Для отдельного канала проверки точечного отзыва задайте `runtime.publicKaname.sessionRevocation` с `address` в формате `host:port` и собственным `tls`. На этот адрес Iori направляет только `InternalSessionRevocationsService.IsRevoked`. По `iamAddress` продолжают идти проверки прав. Профиль базового соединения используется для `IsRevoked` при конфигурации без отдельного канала. При ошибке отдельного канала запрос завершается с `DEPENDENCY_UNAVAILABLE`.

В `platform.vault.metadataKey` укажите `issuer`, `keyId` и абсолютный `seedFile` с 32 сырыми байтами Ed25519 seed. Файл seed доступен для чтения только процессу. В `roleKey` укажите `issuer`, `keyId` и `publicKey` владельца read-back как 32 исходных байта Ed25519 в base64url без padding. В `roleOwner.owner` укажите `origin`, `peerUri` и `tls` для закрытого `/v1/read-back-projection` в прямом профиле или лабораторного `/v1/read-back-role`. `roleOwner.timeout` по умолчанию равен `3s` и ограничен оставшимся сроком делегирования. В стендовых профилях `grant` закрепляет RSA-ключ издателя. Для доказательств операции, проекции, регистрации и барьера назначения нужны разные ключи подписи. [Конфигурация профилей](api.md#прямой-профиль-vault)

Возьмите `profileDigest` из утверждённого профиля фактического Vault. Перед установкой сверьте origin, namespace, KV mount, issuer и audience выдачи и конфигурацию Vault Identity. Лабораторная установка также закрепляет auth mount и его accessor. Пустой `namespace` задаёт корневой namespace. Для JWT login сроки токена Vault задаются целыми секундами и должны соблюдать `1 ≤ tokenTtlSeconds ≤ tokenExplicitMaxTtlSeconds ≤ 5`. В production `caller` совпадает со SPIFFE URI клиента read-back, в лабораторном профиле используется SPIFFE URI клиента обмена. [Контракт выпуска и read-back](../product/production/kaname-adapter.md#d5-штатная-выдача-oauth-и-проверки-iam)

Направляйте `platform.vault.origin` только на активный узел авторитетного первичного кластера Vault. Балансировщик должен ограничивать набор узлов этой топологией. Для проверки узла используйте `HEAD /v1/sys/health` в корневом namespace с `standbyok=false` и `perfstandbyok=false`. Проверка принимает штатный `200` активного узла. В Enterprise сверяйте также режим репликации и принадлежность узла первичному кластеру. Маршрут охватывает все KV-вызовы и, для лабораторного профиля, JWT login. Проверяйте отсутствие кеширования, повторной отправки запроса и ответа с резервного узла.

При приёмке переключите активный узел между выдачей JWT Kaname и прямым чтением. На лабораторном профиле проверьте переключение между JWT login и чтением. Отдельно проверьте переключение между потерей ответа на `CAS=0` и проверкой маркера `subkeys`. Сверьте отсутствие подтверждённого результата в период неопределённости и одну сохранённую версию с исходной квитанцией после восстановления. Для read-back владельца роли подтвердите тот же первичный кластер. [Статусы Vault](https://developer.hashicorp.com/vault/api-docs/system/health) · [Маршрутизация в Vault HA](https://developer.hashicorp.com/vault/docs/concepts/ha)

В `controllerProfilesFile` хранится отдельный защищённый JSON с `version: 1`, тем же `installationId` и `profiles`. Каждая запись содержит точный `peerUri` из URI SAN, `subjectId` вида `service_account:<ID>`, `clientId` и `accountId`. При каждом допуске gRPC Iori перечитывает текущий файл. Чтобы отозвать профиль, опубликуйте новое поколение проекции или атомарно замените файл на каждой реплике. Отсутствие записи в действительном файле отзывает допуск, а недоступный или недостоверный снимок закрывает его целиком. [Чтение профилей](../../internal/apiconfig/controller_profiles.go)

В `preconditionKeys`, `cursorKeys` и `vaultDigestKeys` задайте текущую версию и пути к файлам с исходными байтами ключей. Сохраняйте предыдущие версии на время жизни предпосылок, курсоров и квитанций. Закрытые обычные файлы монтируйте с правами `0400` или `0600` владельцу процесса. Для Kubernetes Secret загрузчик также поддерживает плоскую read-only проекцию и файлы с ограниченным чтением через заданный `fsGroup`. Смена содержимого применяется при новом запуске реплики. [Форма конфигурации](../../internal/apiconfig/config.go)

| Этап и владелец | Действие оператора | Свидетельство для допуска production |
|---|---|---|
| Канонический Project и IAM · Kaname, портал, провижионер | Настройте issuer, ключи, клиенты и redirect URI, актуальную проверку состояния токена/учётных данных, браузерную церемонию и ACR. Опубликуйте каталог Iori через `CatalogPublicationService.PlanPublication` и `ApplyPublication`. Определите нативный Kaname Account/Project и дайте узкие права. Отдельный провижионер регистрирует App/Env с точным родительством и подтверждает регистрацию в Iori. Для Secret/Config он регистрирует точные ID после Create, Iori проверяет их авторитетным D2. | Оба плеча живой проверки различают допустимое удостоверение, отзыв, отсутствие права и недоступность источника. Подтверждены `CheckRegistration`, актуальный каталог и эффективные права на точных объектах. [D1/D2](../product/production/integration-contracts.md) |
| Прямой доступ к Vault · владелец интеграции Iori и оператор Vault | Настройте обычную выдачу JWT Kaname под исходным субъектом для зарегистрированной аудитории. Владелец интеграции подтверждает привязки Vault Identity и применённую ACL. Защищённый маршрут связывает этот JWT с отдельным доказательством на точный объект, путь, версию и действие. Для подтверждения записи нужен отдельный допуск `subkeys`. | D5 доказывает отсутствие login и `auth.client_token`, отказ для чужого пути и версии, ограничение CAS, возврат отказа для ещё действующего JWT после отзыва и закрытие при отставании проекции. [Контракт Vault](../product/production/vault-contract.md) · [B09](../product/production/quality.md#vault-и-выдача-приложению-b01b09) |
| Доступ OCI и внешние привязки · реестр, вычислительная площадка, владельцы маршрутов и БД | Настройте read-only `CheckManifest` для точного Environment и поддерживаемых платформ. Начальный профиль — `linux/amd64` до назначения контроллера. Реестр подтверждает digest manifest или нужные дочерние manifest index. Установите отдельный runtime-допуск для pull. Включите авторитетные проверки версии, ключа и области привязок `secret`, `config`, `database` и маршрутов. | На одном артефакте независимо доказаны предварительная проверка и реальный pull. Авторитетно отсутствующая версия или ключ дают предметный отказ. Недоступная обязательная проверка даёт временный отказ. [D4/D5](../product/production/integration-contracts.md) |
| PostgreSQL, WAL и архив · SRE / владелец базы | Настройте авторитетный primary, `fsync`, `full_page_writes`, `synchronous_commit=on` и ровно назначенный синхронный поток в другой регион. Обеспечьте операционный кворум допуска primary, отслеживание номера конфигурации, `system identifier` и timeline, проверку `flush_lsn` для аутентифицированного потока и независимое ограждение прежнего писателя. Подготовьте неизменяемые резервные копии, архив WAL, восстановление ключей и отдельное восстановление Vault. | На той же физической сессии фиксируется граница WAL после снимка или `COMMIT`. Нужный удалённый standby подтвердил её, конфигурация primary действительна. При неизвестной линии WAL, отставшей копии или невозможности оградить прежнего писателя защищённый успех закрыт. Пройдены O01/O02 и B08. Целевой RPO 0 для подтверждённых результатов при потере одного узла, зоны или региона проверяется на выбранной схеме. [HA и восстановление](../product/production/implementation.md#3-доступность-резервирование-и-возврат-записи) |

### Владелец допуска WAL

Сначала подготовьте считываемый ключ допуска в etcd, узкие SQL-проекции и сертификаты PostgreSQL. Начиная с пакета v31, оба инфраструктурных владельца используют один образ `iori-wal-owner`. Оператор публикует его в `IORI_WAL_OWNER_REPOSITORY` с сохранением digest, а рендерер запускает PostgreSQL-режим командой `iori-wal-owner postgres-wal` в Deployment и ServiceAccount `iori-wal-owner`. Защищённый Secret `iori-wal-owner-material` содержит `wal-owner.json`, CA, ключи и файлы DSN. В профиле задайте адрес `0.0.0.0:8443` и абсолютные пути под `/var/run/iori/wal-owner`. Сертификат listener покрывает DNS-имя Service и закреплённый URI. [Профиль владельца, SQL и etcd](../product/production/postgresql-authority.md#установка-владельца-wal)

```bash
python3 scripts/verify-release-components.py "$IORI_BUNDLE" --revision "$IORI_REVISION"
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-wal-owner:iori-wal-owner" \
  "docker://$IORI_WAL_OWNER_REPOSITORY:$IORI_REVISION"
python3 scripts/render-release-components.py wal-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_WAL_OWNER_REPOSITORY" > wal-owner-k8s.json
kubectl apply -f wal-owner-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-wal-owner --timeout=2m
```

В `platform.wal.owner` задайте origin внутреннего Service, закреплённый URI и отдельный клиентский профиль Iori. После запуска проверьте подтверждение защищённой операции с её WAL-границей. Готовность Pod подтверждает запуск listener. Операционная приёмка проверяет доступ к кворуму и обеим сторонам физической репликации.

По умолчанию рендерер размещает две реплики владельца на разных узлах и выполняет rolling update без планового отключения доступной реплики. PodDisruptionBudget сохраняет одну доступную реплику при добровольных нарушениях. Для одновузловой изолированной пробы передайте рендереру `--replicas 1`. Для эксплуатации закрепите одинаковый профиль доверия у всех реплик и включите разнесение площадки в проверку отказа узла.

### Владелец допуска истории регистрации Kaname

Команда `iori-wal-owner kaname-history` запускает отдельный процесс владельца истории в Deployment и ServiceAccount `iori-kaname-history-owner`. Оба ServiceAccount отключают автоматическое монтирование токена. Владелец обслуживает `POST /v1/kaname/iori-history/confirm` по mTLS 1.3 и подписывает подтверждение точной записи из etcd. Для запуска подготовьте отдельный ключ допуска с правами чтения, сертификат Kaname с точным SPIFFE URI и независимый ключ подписи Ed25519. [Профиль, запись и процедура перевода допуска](../product/production/postgresql-authority.md#допуск-истории-регистрации-kaname)

Создайте отдельный версионированный Secret с файлами `config.json`, `tls.crt`, `tls.key`, `kaname-client-ca.pem`, `etcd-ca.pem`, `etcd-reader.crt`, `etcd-reader.key` и `signing.key`. Укажите в `config.json` адрес `0.0.0.0:8443` и абсолютные пути к этим файлам под `/var/run/iori/kaname-history-owner`. Сертификат listener покрывает DNS-имя Service, выбранное для `authn.ioriHistory.origin` в Kaname. Укажите уже опубликованный репозиторий общего образа в `IORI_WAL_OWNER_REPOSITORY`, имя отдельного Secret в `IORI_KANAME_HISTORY_OWNER_SECRET` и селектор вызывающих Pod Kaname формата `NAMESPACE:LABEL=VALUE` в `KANAME_HISTORY_CALLER_PEER`.

```bash
python3 scripts/render-release-components.py kaname-history-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_WAL_OWNER_REPOSITORY" \
  --secret "$IORI_KANAME_HISTORY_OWNER_SECRET" --peer "$KANAME_HISTORY_CALLER_PEER" > kaname-history-owner-k8s.json
kubectl apply -f kaname-history-owner-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-kaname-history-owner --timeout=2m
```

Рендерер закрепляет digest образа, создаёт внутренний Service на 443 и разрешает вход на listener для заданных Pod Kaname. TCP-готовность Pod подтверждает доступность listener. Проверку истории выполняйте вызовом `CheckRegistration` из штатного профиля Kaname после независимой публикации допуска. Сверьте положительный результат на точной первичной БД и закрытый отказ при остановленном кворуме, закрытом допуске или отставании относительно границы WAL. [Договор D2](../product/production/integration-contracts.md#d1d2-kaname-доверенный-край-и-регистрация)

### Владелец метаданных OCI

Для чтения фактического Deployment предусмотрен режим `iori-adapter kubernetes` с отдельной установкой. [Конфигурация Kubernetes readback](kubernetes-readback.md)

Для базового профиля D4 оператор реестра может запустить `iori-adapter registry`. Сервис отвечает на входящий `/v1/check-manifest` по mTLS. Он сверяет URI сертификата Iori, `installationId`, `registryId`, точные Environment, профиль платформ и разрешённые пути репозиториев. Upstream задаётся одним доверенным HTTPS origin. Сервис запрашивает у него манифесты и связанные image config по SHA-256. За загрузку слоёв и допуск к запуску отвечает отдельный runtime-профиль. [Договор D4](../product/production/platform-adapters.md#d4-checkmanifest-и-runtime)

Для Kubernetes опубликуйте проверенный образ `iori-adapter` в `IORI_ADAPTER_REPOSITORY` с сохранением digest. Тот же образ используется для режимов OpenBao и выдачи значений, каждый в собственном Deployment и ServiceAccount с отдельным Secret. Создайте Secret `iori-registry-owner-material` с ключом `oci-owner.json` и плоскими PEM-файлами, ключом и при необходимости файлом пароля upstream. В `oci-owner.json` задайте адрес `0.0.0.0:8443` и абсолютные пути к файлам под `/var/run/iori/registry-owner`. Сертификат сервера должен покрывать DNS-имя Service, по которому подключается Iori, и точный URI, закреплённый в профиле клиента. Рендерер создаёт Deployment и внутренний Service.

```bash
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-adapter:iori-adapter" \
  "docker://$IORI_ADAPTER_REPOSITORY:$IORI_REVISION"
python3 scripts/render-release-components.py registry-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_ADAPTER_REPOSITORY" > registry-owner-k8s.json
kubectl apply -f registry-owner-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-registry-owner --timeout=2m
```

Базовый upstream раздаёт OCI manifest, index и image config напрямую с настроенного HTTPS origin. Для Basic-аутентификации укажите `username` и `passwordFile` учётной записи чтения точных репозиториев. Публичный upstream допускает отсутствие этих двух полей. Для отдельной токен-выдачи или redirect к хранилищу оператор предоставляет доверенный endpoint метаданных. `timeout` ограничивает запрос целиком и задаётся положительным значением до `5s`. Для установки вне Kubernetes соберите бинарь из закреплённой редакции и поместите конфигурацию в доверенный каталог.

```bash
GOWORK=off CGO_ENABLED=0 go build -buildvcs=false -mod=readonly -trimpath \
  -o iori-adapter ./cmd/iori-adapter
./iori-adapter registry --config /etc/iori/oci-owner.json
```

```json
{
  "version": 1,
  "listen": {
    "address": "0.0.0.0:8443",
    "certificateFile": "/etc/iori/owner.pem",
    "keyFile": "/run/iori/owner.key",
    "clientCAFile": "/etc/iori/iori-client-ca.pem"
  },
  "installationId": "iori-production",
  "registryId": "artifacts",
  "callerUri": "spiffe://platform.example/iori/api",
  "timeout": "3s",
  "upstream": {
    "origin": "https://registry.example.org",
    "caFile": "/etc/iori/registry-ca.pem",
    "username": "iori-metadata-reader",
    "passwordFile": "/run/iori/registry-password"
  },
  "profiles": {"linux-amd64": {"platforms": ["linux/amd64"]}},
  "scopes": [{
    "environment": {
      "accountId": "acc-1",
      "projectId": "prj-1",
      "applicationId": "iap-1",
      "environmentId": "ien-1",
      "profileId": "linux-amd64"
    },
    "repositories": ["team/catalog"]
  }]
}
```

В `platform.registry.registries` привяжите `registry.example.org` к этому `registryId` и HTTPS endpoint владельца. Каждый OCI-хост имеет свой `registryId`. Оператор сверяет, что host в декларации и upstream владельца ведут к одному реестру. В обязательном `peerUri` укажите единственный точный URI SAN серверного сертификата. Соединение проверяет имя сервера, утверждённый CA, этот URI и запрос клиентского сертификата. Сверьте целевой профиль Environment в обеих конфигурациях. Для профиля `trustedBuild` укажите одинаковые `id` и `revision` в профиле API и в профиле владельца. В `oci-owner.json` определите соответствующий элемент `trustedBuildPolicies`. Пример элемента.

```json
{
  "policyId": "catalog-builds",
  "policyRevision": "p1",
  "sourceUri": "git+https://git.example.org/team/catalog.git",
  "builderId": "https://ci.example.org/builders/catalog",
  "buildType": "https://ci.example.org/build-types/oci/v1",
  "keyId": "catalog-ci-v1",
  "publicKeyFile": "/var/run/iori/registry-owner/catalog-ci-v1.pub",
  "publicKeySha256": "<sha256 hex файла ключа>",
  "externalParametersFile": "/var/run/iori/registry-owner/catalog-parameters.json",
  "externalParametersSha256": "<sha256 hex файла параметров>",
  "usableFor": "3s",
  "requirePlatformAttestations": true,
  "attestationDir": "/var/run/iori/registry-owner"
}
```

`publicKeyFile` содержит 32 исходных байта Ed25519. В `externalParametersFile` укажите точный разрешённый JSON-объект параметров сборки. Для пустого набора используйте `{}`. Возьмите строчные SHA-256 исходных байтов обоих файлов, например через `sha256sum`, и поместите их в поля политики. В каталог доказательств доставьте конверт DSSE с подписью, одним subject `registry.example.org/team/catalog`, digest артефакта, SLSA Provenance v1 и одной записью утверждённого Git-источника с `gitCommit`. Имя файла состоит из строчного SHA-256 UTF-8 строки `registry.example.org/team/catalog@sha256:<digest>` и суффикса `.dsse.json`. Для подписанного index при `requirePlatformAttestations: true` доставьте такие же отдельные файлы по digest выбранных платформенных manifest. Смонтируйте источник для `iori-registry-owner` в режиме чтения. Для большого набора используйте отдельный защищённый read-only том по пути `attestationDir`.

Владелец каждый раз проверяет подпись, источник, параметры и digest. Доказанное несовпадение закрывает образ, недоступный файл закрывает попытку временным отказом. Закрепляйте ключ, параметры и профиль установки за одной редакцией политики во всех экземплярах. При смене любого из этих входов выпустите новую редакцию политики и согласуйте её с допуском внешнего исполнителя. Внешний исполнитель должен завершить или оградить эффекты предыдущей редакции до активации новой. [Модель защищённого допуска OCI](../product/production/release-design.md#защищённый-допуск-oci-образа)

До активации `trusted-build` подтвердите для этого Environment, что владельцы Deployment и Job сверяют действующую пару политики, номер её активации и свежее подтверждение происхождения точного digest в точке допуска эффекта. Упакованные владельцы проверяют поколение назначения и ревизию декларации. Переход каталога OCI сам по себе не закрывает их ограждения. Отдельно проведите приёмку владельца с задержанной командой старой политики. При возврате к той же паре политики подтвердите новый номер активации. [Проверка смены политики](../product/production/release-design.md#приёмка-и-порядок-внедрения)

Перед сменой политики закройте у владельцев допуски старой эпохи и подтвердите завершение или ограждение уже принятых команд. При неизвестном исходе держите эффект закрытым до подтверждения. После CAS откройте допуск только после сверки политики владельцами. Для первой активации на существующем Environment разберите ранее допущенные команды базового профиля тем же способом.

Миграция `20261208010000` связывает смену политики с новым поколением действующего назначения. Прямая правка колонок каталога блокируется. У защищённых Environment, перенесённых с прежней схемы, состояние допуска в `GetTarget` равно `closed`, пока барьер владельцев не подтвердит опубликованную политику.

При включённой проверке владельцев оператор с ролью `iori_owner` фиксирует намерение под блокировкой точного Environment. Передайте действующие пару, digest и поколение политики, текущее активное поколение назначения и ревизию декларации. Для первой активации из base пара и digest пусты, поколение политики равно `0`. Для целевого base передайте пустые пару и digest.

```sql
SELECT iori.stage_trusted_build_transition(
    :'account_id', :'project_id', :'application_id', :'environment_id',
    :'old_policy_id', :'old_policy_revision', :'old_policy_digest', :'old_generation'::bigint,
    :'assignment_generation'::bigint, :'desired_revision'::bigint,
    :'policy_id', :'policy_revision', :'policy_digest'
);
```

Намерение приостанавливает новые `ReplaceSpec` до завершения перехода. Точный повтор принятой операции использует сохранённую квитанцию и текущие права. Вызовите штатный `AssignController` с тем же контроллером и текущим поколением назначения. Переход закрепляет новое назначение и его полный план. `ReportAssignmentBarrier` публикует политику вместе с активацией назначения и квитанцией после проверки доказательств владельцев.

Для установки защищённых переходов `runtime.trustedBuildTransition.reportDatabase` задаёт отдельные DSN и CA для приватного пула отчётов. Логин этого пула получает обычную роль runtime и членство `iori_barrier_verifier`. Остальные пулы используют основную конфигурацию и отдельный логин. При подключении и после переключения PostgreSQL проверяются роли и та же база данных. В `runtime.trustedBuildTransition.proofs` закрепите отдельные Ed25519-ключи по каждой фактической цели Deployment и Job и тот же audience барьера, что в `runtime.assignmentProof`. Ключи обычного барьера остаются для Route и других целей.

Для смены политики координатор собирает полный барьер. Deployment и Job подтверждают физическое закрытие с доказательством v2 для точного намерения. Route и остальные цели используют обычное доказательство v1. После `ReportAssignmentBarrier` приватный `GetTarget` возвращает принятую квитанцию, дайджест набора доказательств и самый ранний срок подписи. Перед открытием владельцы повторно сверяют эти данные, подписи и свой закрытый журнал. Если срок истёк до открытия, запросите следующее поколение назначения с уже действующей политикой и соберите свежий барьер. Включайте защищённые переходы на площадке после нативной приёмки всех владельцев на том же пакете. [Протокол CheckManifest](../product/production/platform-adapters.md#d4-checkmanifest-и-runtime)

Миграция `20261208040000` закрепляет опубликованный digest политики при коммите декларации. После активации проверьте, что используемый профиль OCI-владельца имеет тот же digest. Для новых записей защищённого Environment нужен API с этим контрактом. Совместимое обновление и возврат прежнего API проверяются отдельно на профиле без опубликованного digest.

Переходите на новую схему журнала Deployment с закрытым допуском. Сначала остановите выдачу новых команд старым писателям и сохраните журнал незавершённых команд. Установите версии контрактов Deployment и Job из того же пакета, что и новый API. Продолжите подтверждение или ограждение незавершённых команд на новых владельцах с исходными идентификаторами. Для базового профиля откройте gate штатным барьером после подтверждения `base` в `GetTarget`. Сохранённый допуск остаётся частью открытого gate до закрытия. Завершение команды новым писателем сохраняет этот допуск. Старый писатель получает отказ при попытке записать терминальный результат в открытый gate с таким допуском.

### Журнал попыток защищённого маршрута Vault

Для всех реплик маршрута одной установки закрепите одну логическую базу PostgreSQL. Администратор базы создаёт группу `iori_vault_route_runtime` без LOGIN, выдаёт её выделенному логину маршрута и устанавливает схему от отдельного владельца. Логин маршрута получает `EXECUTE` на `pg_catalog.pg_control_system()` для проверки идентичности primary. Его права в схеме журнала ограничены вызовом `consume_attempt`. Схема хранит только установку, ID попытки и подписанный срок. [SQL журнала](../../deploy/postgresql/20261207010000_vault_route_attempts.sql)

Для чистого Kind этот шаг выполняет CNPG во время `helm install iori-postgres`. Передайте `postgresql.vaultRouteAttemptSQL` из проверенного пакета. CNPG создаёт схему в базе `iori` под `iori_vault_route_owner` и управляет выделенным логином `iori_vault_route`. Чарт передаёт маршруту публичный DSN и удостоверение `tls-iori-proxy-to-postgres-client` от cert-manager. CNPG разрешает этому удостоверению вход под логином маршрута из Pod `iori-proxy`. [Последовательность установки Kind](../../deploy/kind-mvp/prerequisites/README.md)

Маршрут получает подтверждение коммита и WAL на назначенной физической реплике до обращения к Vault. При переключении используйте только primary с подтверждённым префиксом журнала. Для очистки отдельный владелец базы вызывает `iori_vault_route.prune_attempts(max_rows)` с размером пачки от 1 до 10 000. Функция сохраняет монотонную границу очистки в той же транзакции, что и удаление просроченных записей. [Контракт допуска к Vault](../product/production/vault-contract.md#роли-и-удостоверения)

### Защищённый маршрут Vault

`iori-adapter openbao-user --config /var/run/iori/vault-route/config.json` запускает отдельный mTLS-слушатель. Используйте один JSON `version=1` с абсолютными путями к материалам. `listen` задаёт адрес, сертификат, ключ и CA клиентов. `callerUri` закрепляет SPIFFE URI сертификата клиента `platform.vault.protected.route.owner` в Iori. Для установки в Kubernetes укажите `:8443` и смонтируйте материалы в `/var/run/iori/vault-route`. [Схема конфигурации маршрута](../../internal/apiconfig/vault_route.go)

При установке Kind используйте `vaultRoute.enabled` в основном Helm-релизе Iori с журналом из начального запуска CNPG. Чарт привязывает слушатель, DSN, CA, секрет HMAC и точные сетевые направления. [Параметры Helm маршрута](../../deploy/iori/README.md#защищённый-маршрут-openbao)

| Раздел | Что закрепить |
|---|---|
| `installationId`, `timeout`, `kanameIssuer`, `kaname` | Ту же установку, issuer и Vault-аудиторию, что у API. Выдайте отдельные материалы доступа к штатным IAM и OAuth-методам Kaname. Бюджет маршрута ограничен тремя секундами. |
| `vault` | Точные `origin`, `namespace`, `kvMount`, `profileDigest` и `caFile` авторитетного Vault. |
| `proof` | `audience` и открытый `key` доказательства Iori, те же `clientBindings`, `bodyKeyId` и ключ в защищённом `bodyKeyFile`. |
| `projection` | Отдельные mTLS-настройки read-back в `owner`, `audience` владельца ответа и его открытый `key`. Каждый допуск сверяется с текущей проекцией для точной области. |
| `database`, `wal` | Логин и CA общей базы журнала и отдельный mTLS-владелец подтверждения WAL. |

Создайте отдельный версионированный Secret для материалов маршрута. Укажите проверенный release-манифест, репозиторий образа и точный селектор Iori API.

```bash
python3 scripts/render-release-components.py vault-route \
  --release "$IORI_BUNDLE/release.json" --namespace "$IORI_NAMESPACE" \
  --image-repository "$IORI_ADAPTER_REPOSITORY" \
  --secret "$IORI_VAULT_ROUTE_SECRET" --peer "$IORI_NAMESPACE:app.kubernetes.io/name=iori-api" \
  > "$IORI_VAULT_ROUTE_MANIFEST"
kubectl apply -f "$IORI_VAULT_ROUTE_MANIFEST"
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-vault-route
```

Разрешите прикладной трафик к Vault только от маршрута. Допуск к его входу закрепите за Iori API и проверьте отказ с чужим клиентским сертификатом. Приёмка также проверяет попытку обращения непосредственно к KV, потерю WAL после погашения, повтор доказательства на другой реплике и отказ сразу после отзыва права в Kaname. [Сценарии D5](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

### Защищённая доставка значений в workload

В [нативном профиле Kind](openbao-kind.md) для Deployment владелец доставки и Guard работают в одном релизе и обновляются вместе. На маршруте с `nativeObservation` они обмениваются двумя подписями в одном запросе HTTP/1.1 с mTLS. Владелец посылает `POST` на путь точной версии с исходным JWT Kaname и подписанным описанием чтения. Первая подпись имеет тип `iori-vault-workload-observation+jwt` с операцией `observe`. Подпись операции `read` имеет отдельный тип `iori-vault-workload-operation+jwt`. Guard сверяет Pod, ServiceAccount, план запуска, права и установленные границы доступа. Открытие запроса ограничено сроком первой подписи и тремя секундами. После открытия наблюдателю отведено до 15 секунд. Клиент ждёт промежуточный ответ до 18 секунд с начала обмена, на весь обмен отведена 21 секунда. Действуют и более ранние сроки JWT и родительского запроса. Подготовка доставки целиком ограничена 45 секундами. Положительное решение сохраняется только на время этого запроса.

После проверки Guard возвращает промежуточный ответ `103` с одноразовым UUID в `Iori-Workload-Challenge`. Владелец подписывает тот же запрос с этим UUID и свежим сроком, затем завершает тело `application/jose`. Guard повторно проверяет исходный JWT, подпись, Pod, согласованную область, версию и упорядоченный список ключей по данным этого запроса. Только после регистрации одноразовой попытки через общий журнал и WALAdmission Guard может выполнить один `GET` в OpenBao. На завершение обмена и чтение отведено до трёх секунд с момента отправки UUID. Срок также ограничен временем действия JWT, проверенной регистрацией Kaname и родительским запросом. Если до выдачи UUID Guard явно вернул HTTP 503, владелец может один раз заново подписать запрос наблюдения в рамках того же обмена OAuth. При отказе в доступе, потере ответа или после выдачи UUID повтора нет. Новых сертификатов для этого обмена нет. Прямые маршруты с фиксированным наблюдателем и Job используют прежний протокол.

Образ `iori-adapter` запускает `workload-delivery` для HTTPS-запросов launcher и `openbao-workload` для отдельной mTLS-службы доступа к OpenBao. Оба режима получают свой файл через `--config`. Слушатели используют TLS 1.3. Launcher предъявляет владельцу доставки две проекции токена конкретного Pod. Маршрут принимает сертификат владельца доставки и отдельное доказательство на каждое чтение. В Kaname зарегистрируйте штатную федеративную идентичность ServiceAccount и аудиторию ресурса. Источник применённой ACL обслуживает отдельный mTLS-протокол проекции. [Контракт доставки](../product/production/vault-contract.md#прямая-доставка-значений-в-pod)

| Настройки | Что закрепить |
|---|---|
| Обе службы | `version=1`, `installationId`, `listen.address=:8443`, `timeout` до `3s`, `kanameIssuer` и `kaname`. Пара `kaname.serviceAccountClients` совпадает с `observation.clientId` и `observation.serviceAccountId`. Используйте отдельные TLS-удостоверения служб. |
| `observation` | `workloadOwnerId`, `targetId`, `slot` с точными Account, Project, Application, Environment и UID Deployment, Namespace и ServiceAccount. В `controller` используйте удостоверение чтения `GetTarget`. `planOwner`, `profileOwner`, `fenceOwner` и `projectionOwner` используют отдельные клиентские сертификаты. `profileOwner` читает утверждённый план с проверкой живого материала ConfigMap. `material` закрепляет digest CA и origin владельца доставки, issuer и идентичность workload. |
| Владелец доставки | `kanameTokenCaFile`, `tokenReview.issuer` и отдельный `tokenReview.credentialFile` с `create` для `tokenreviews`. `profileId`, `profileDigest` и `observationVault` связывают службу с планом и Vault. Каждая запись `routes` задаёт точный `kvMount`, mTLS `guard`, `proofAudience` и отдельный Ed25519 `signer`. [Схема владельца доставки](../../internal/apiconfig/workload_delivery_owner_linux.go) |
| Маршрут workload | `callerUri` закрепляет SPIFFE URI клиента из `routes[].guard`. `vault` закрепляет точные origin, namespace, mount, CA и digest профиля. В `proof` укажите `profileId`, `audience` и открытый `key`, соответствующий `signer` владельца доставки. `database` и `wal` используют авторитетный общий журнал попыток установки. [Схема маршрута workload](../../internal/apiconfig/vault_workload_route_linux.go) |

Дайте наблюдателям `list` и `get` для Pod в закреплённом Namespace, `get` для Namespace, ServiceAccount, ReplicaSet и Deployment. Читатель материала использует отдельное удостоверение с `get` для закреплённого ConfigMap и объектов идентичности. В `audit.path` укажите активный файл доверенного Metadata-аудита CREATE Pod под `/var/run/iori/pod-audit`. Владелец аудита сохраняет записи CREATE активных Pod и готовит обычный файл `root:65532` с правами `0440` или `0640` в защищённом каталоге, доступном для прохода UID `65532`. При размещении служб на разных узлах используйте общий PVC с `ReadOnlyMany` или `ReadWriteMany` либо раздельные доверенные реплики одного журнала. Службы монтируют свои claims только для чтения.

```bash
python3 scripts/render-release-components.py vault-workload-route \
  --release "$IORI_BUNDLE/release.json" --namespace "$IORI_NAMESPACE" \
  --image-repository "$IORI_ADAPTER_REPOSITORY" \
  --secret "$IORI_WORKLOAD_ROUTE_SECRET" --audit-claim "$IORI_WORKLOAD_ROUTE_AUDIT_CLAIM" \
  --peer "$IORI_NAMESPACE:app.kubernetes.io/instance=iori-workload-delivery-owner" \
  > "$IORI_WORKLOAD_ROUTE_MANIFEST"
python3 scripts/render-release-components.py workload-delivery-owner \
  --release "$IORI_BUNDLE/release.json" --namespace "$IORI_NAMESPACE" \
  --image-repository "$IORI_ADAPTER_REPOSITORY" \
  --secret "$IORI_WORKLOAD_DELIVERY_SECRET" --audit-claim "$IORI_WORKLOAD_DELIVERY_AUDIT_CLAIM" \
  --peer "$IORI_WORKLOAD_PEER" > "$IORI_WORKLOAD_DELIVERY_MANIFEST"
kubectl apply -f "$IORI_WORKLOAD_ROUTE_MANIFEST" -f "$IORI_WORKLOAD_DELIVERY_MANIFEST"
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-vault-workload-route
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-workload-delivery-owner
```

Привяжите HTTPS origin и CA владельца доставки в материал утверждённого плана. Для нескольких KV mounts установите маршрут с собственным endpoint на каждый mount. Владелец ACL подтверждает одну ожидаемую пару ревизии и digest плана для каждого разрешённого endpoint отдельно. Сквозная проверка фиксирует нативный Pod, чтение точных версий и отказ другой ревизии, Vault endpoint и отозванному субъекту. [Условия D6](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

Для защищённого Job настройте обе службы на `observation.job` с `ownerId`, `controllerId`, `activeRunOwner` и `podCreatorUid`, если идентификатор выставляет аутентификатор Kubernetes. `observation.targetId` указывает на цель `jobs`. В `slot` закрепите адрес, `componentId`, `clusterId`, UID namespace и ServiceAccount и метки Pod. В `planOwner` укажите закрытого владельца утверждённого Job-плана. В `render` закрепите `carrierImage`, `runtimeClassName`, `runAsUser`, `runAsGroup` и `readOnlyRootFilesystem=true`. Профиль Job принимает установленную область `job` и общие `kubernetes`, `audit`, `material` и `projectionOwner`. `workloadOwnerId`, `controller`, `registry`, `profileOwner`, `fenceOwner`, параметры Deployment и маршрута оставьте пустыми. [Установка владельца плана Job](job-effect-owner.md#установить-отдельного-владельца-защищённого-плана)

Наблюдателю Job выдайте `get` для Pod, Namespace и ServiceAccount. Настройте `audit.podCreator` на фактического создателя Job Pod и привяжите источник Metadata CREATE. Дайте каждому процессу собственные сертификаты для трёх mTLS-стыков утверждённого плана, активного Job и проекции ACL. Владелец активного Job самостоятельно читает и подтверждает удерживаемый `batch/v1 Job`. Проверьте отказ Pod того же ServiceAccount с другим владельцем, соседний `runKey`, смену UID Job и отзыв ACL во время подтверждения запуска. При приёмке измерьте доставку полного комплекта из 32 привязок с учётом TokenReview, OAuth, проверки ACL и WAL. Бюджет подготовки составляет 15 секунд, попытка отдельного чтения ограничена тремя секундами.

#### Журнал выдачи для защищённых Job

Установленный профиль `observation.job` требует журнала выдачи. Добавьте в конфигурацию `iori-workload-delivery-owner` блок `jobIssuance`. В `jobIssuance.database` укажите отдельные `dsnFile` и `caFile`. DSN использует отдельный логин и TLS с `sslmode=verify-full`. В `jobIssuance.wal` задайте `timeout` до `3s` и `owner` с `origin`, `peerUri` и `tls` (`certificateFile`, `keyFile`, `caFile`). Зарегистрируйте отдельный клиентский сертификат службы в настроенном владельце WAL. Владелец защищённого Job отклоняет конфигурацию без `jobIssuance`. Для Deployment этот блок отсутствует.

В базе журнала под администратором создайте группу `iori_job_issuance_runtime` с `NOLOGIN` и выдайте ей `EXECUTE` на `pg_catalog.pg_control_system()`. Из проверенного пакета v25 примените `contracts/job-issuance.sql` от имени выделенного владельца схемы. Владельцу нужен `CREATE` на базе для установки и повторного применения контракта. Если выдача была временной, отзовите её после применения. Для каждой точной области заведите отдельный наследующий LOGIN и добавьте его в группу. Владельцем схемы запишите в `iori_job_issuance.writer_slots` OID и имя логина из `pg_catalog.pg_roles` в столбцы `writer_role` и `writer_name` и заполните `installation_id`, `account_id`, `project_id`, `application_id`, `environment_id` и `component_id`. Разные области могут использовать одну базу. RLS проверяет аутентифицированный LOGIN и разрешает ему читать и добавлять записи своей области. Управлять отображением логина может владелец схемы. При ротации сначала зарегистрируйте новый логин и обновите DSN. Затем удалите старую привязку, отзовите старый доступ и завершите прежние подключения, включая открытые транзакции. Prepare ждёт подтверждения позиции WAL назначенной репликой в пределах общего бюджета 15 секунд. [SQL-контракт журнала](../../deploy/postgresql/20261213010000_job_issuance.sql)

Запись содержит `AttemptID` из Prepare, точную установку, адрес и профиль, пару назначения, Job и Pod с UID и ссылку на событие CREATE из аудита. Канонические метаданные привязок отсортированы по имени файла. Для каждого файла сохранены тип, физическая версия и SHA-256 от метаданных Vault namespace, пути и ключа. Запись появляется после всех ограждённых чтений, в том числе для утверждённого пустого набора. Значения, хеши значений и учётные данные в журнал не попадают. Для повтора той же попытки требуется свежая авторизация и повторное чтение. Точный повтор сохраняет исходные метаданные и время записи, изменение исходных координат или привязок отклоняется.

Журнал подтверждает только выдачу владельцем Prepare. Подтверждение получения ответа Pod, передачи данных процессу и терминального результата требуют отдельного связывания с аттестованным событием среды исполнения. Подключение такого источника и чтение журнала владельцем терминального результата остаются отдельной работой.

### Владелец подтверждения роли Vault

Этот компонент обслуживает лабораторный JWT login. Production API использует внешнего владельца проекции на отдельном mTLS-стыке. [Прямой профиль](api.md#прямой-профиль-vault)

`iori-vault-role-owner` принимает `/v1/read-back-role` по mTLS. Он вычисляет роль и ACL из координат запроса и сверяет существующую пару в Vault. Настройте исходящий HTTPS origin именно на авторитетный активный Vault и закрепите CA, namespace и JWT mount. Для отдельного кластера Vault Community укажите пустой `namespace`. Материалы установки должны связать `profileDigest` с подтверждённым кластером, mount accessor, issuer/JWKS, KV mount и изоляцией Identity. Эти статические свойства проверяются при установке. [Контракт владельца](../product/production/vault-adapter.md#интерфейс-владельца-роли-vault)

Выдайте отдельное Vault-удостоверение с `read` на `auth/<jwt-mount>/role/iori-r1-*` и `sys/policies/acl/iori-p1-*` в согласованной области установки. Уберите default policy. Профиль полномочий удостоверения ограничивается двумя путями метаданных. Поместите токен и отдельный 32-байтовый seed Ed25519 в защищённые файлы. Для `projects` перечислите точные пары Account и Project Kaname. Укажите URI сертификата клиента в `callerUri`, URI клиента отдельного стендового издателя в `exchangeCaller` и отдельные аудитории в `exchangeAudience` и `vault.audience`. Публичный ключ владельца закрепите в настройке Iori `platform.vault.roleKey` и у стендового издателя. [ACL API Vault](https://developer.hashicorp.com/vault/api-docs/system/policies#read-acl-policy)

```json
{
  "version": 1,
  "listen": {
    "address": "0.0.0.0:8443",
    "certificateFile": "/var/run/iori/vault-role-owner/server.pem",
    "keyFile": "/var/run/iori/vault-role-owner/server.key",
    "clientCAFile": "/var/run/iori/vault-role-owner/iori-client-ca.pem"
  },
  "installationId": "iori-vault-lab",
  "callerUri": "spiffe://platform.example.org/iori/vault-role-reader",
  "exchangeCaller": "spiffe://platform.example.org/iori/vault-exchange-client",
  "exchangeAudience": "urn:iori:vault-lab:exchange",
  "projects": [{"accountId": "acc-example", "projectId": "prj-example"}],
  "signingKey": {
    "issuer": "iori-vault-role-owner",
    "keyId": "role-1",
    "seedFile": "/var/run/iori/vault-role-owner/role.seed"
  },
  "timeout": "2s",
  "vault": {
    "origin": "https://vault-active.example.org",
    "namespace": "iori",
    "jwtMount": "jwt-iori",
    "kvMount": "kv-iori",
    "caFile": "/var/run/iori/vault-role-owner/vault-ca.pem",
    "readTokenFile": "/var/run/iori/vault-role-owner/role-reader.token",
    "profileDigest": "<sha256:отпечаток установленного профиля>",
    "audience": "vault:iori-login",
    "tokenTtlSeconds": 5,
    "tokenExplicitMaxTtlSeconds": 5
  }
}
```

Создайте Secret `iori-vault-role-owner-material` с перечисленными файлами и `vault-role-owner.json`. Опубликуйте образ из проверенного пакета с сохранением digest и установите внутренний Service.

```bash
python3 scripts/render-release-components.py vault-role-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_VAULT_ROLE_OWNER_REPOSITORY" > vault-role-owner-k8s.json
kubectl apply -f vault-role-owner-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-vault-role-owner --timeout=2m
```

Отсутствующую пару готовит отдельный уполномоченный провижионер. После её чтения можно повторить исходное намерение Iori с тем же ключом. Для новой попытки владелец подтверждает роль, а стендовый издатель выпускает свежий JWT для входа в Vault. [Лабораторный JWT login](../product/production/vault-adapter.md#лабораторный-jwt-login) · [Контракт восстановления](../product/production/vault-adapter.md#границы-времени-и-восстановление)

### Владелец истории workload D6

Разверните `iori-workload-readback` с отдельной базой владельца площадки. Оператор базы создаёт группу `iori_workload_readback_runtime` с `NOLOGIN` и узкую login-роль сервиса в этой группе. Примените `contracts/workload-readback.sql` из проверенного пакета от владельца схемы. Для чтения идентификатора PostgreSQL оператор выполняет `GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system() TO iori_workload_readback_runtime` в этой же базе. Для очистки владелец схемы выполняет `SELECT iori_workload_readback.prune_expired_snapshots(1000)`. Хранилище удерживает факты как минимум 128 секунд и сохраняет границу очистки. [Протокол публикации](../product/production/platform-adapters.md#публикация-снимка-workload)

Поместите `config.json` и защищённые файлы для путей из него в `iori-workload-readback-material`. `reader` и `publisher` имеют поля `listen` (`address`, `certificateFile`, `keyFile`, `clientCAFile`) и `callerUri`. В `reader` укажите удостоверение Iori и порт `8443`, в `publisher` — отдельное удостоверение доверенного наблюдателя и порт `9443`. В `scopes` перечислите точные объекты `{accountId,projectId,targetIds}`. Задайте `version=1`, `installationId`, `timeout`, `database.dsnFile` и `database.caFile`. В DSN укажите авторитетный PostgreSQL primary с `sslmode=verify-full`. Используйте абсолютные пути под `/var/run/iori/workload-readback`.

В обязательном блоке `wal` задайте `owner.origin`, `owner.peerUri`, `owner.tls` и `timeout` по схеме `platform.wal`. Подключите отдельный профиль WAL-владельца с текущим допуском и аутентифицированной удалённой копией базы истории. Укажите тот же `installationId` и выдайте владельцу точное клиентское удостоверение workload-сервиса. Уложите оба вызова владельца и SQL в общий бюджет запроса. После восстановления или смены primary откройте новый допуск после ограждения прежнего primary и сверки полноты истории в окне чтения. [Договор допуска PostgreSQL](../product/production/postgresql-authority.md)

```bash
python3 scripts/render-release-components.py workload-readback --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_WORKLOAD_READBACK_REPOSITORY" > workload-readback-k8s.json
kubectl apply -f workload-readback-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-workload-readback --timeout=2m
```

Для проверки истории `instances` привяжите `workloads/targetId` в каталоге Iori к Service `iori-workload-readback` на `8443`. Service `iori-workload-readback-publisher` на `9443` принимает только наблюдателя.

Для прямого профиля добавьте `profileAuthorities` в `config.json` пакетного `iori-workload-readback`. Каждая запись закрепляет `targetId`, `clusterId`, отдельный mTLS `planOwner` и блок `kubernetes` с `origin`, `caFile`, `readTokenFile`. В `directProjection` задайте `origin`, `namespace` и `ioriKvMount` по фактическому защищённому маршруту KV, а в `directProjection.owner` укажите отдельный mTLS origin, `peerUri` и `tls` владельца проекции. Установите владельца с поддержкой `POST /v1/read-back-workload-projection` и разрешите исходящему удостоверению только чтение своей области. Поле `vault` для прямого профиля опустите. Reader сверяет актуальные UID Kubernetes и открытое ограждение до и после подтверждения проекции. [Контракт владельца проекции](../product/production/platform-adapters.md#чтение-прямой-проекции-прав-workload)

Для лабораторной приёмки используйте `vault` в записи `profileAuthorities`. Каждый элемент закрепляет точный `targetId` и `clusterId`, `planOwner` с `origin`, `peerUri`, `tls`, `kubernetes` с `origin`, `caFile`, `readTokenFile` и `vault` с `origin`, `namespace`, `kubernetesMount`, `kvMounts`, `ioriKvMount`, `maxTokenTtl`, `caFile`, `readTokenFile`. Поле `namespace` в блоке `vault` означает пространство имён Vault. `ioriKvMount` должен совпасть с `platform.vault.kvMount` установки Iori и входить в `kvMounts`. Укажите `kubernetesMount` относительно `auth/`. В утверждённом плане `vaultAuthMount` должен совпадать с `auth/<kubernetesMount>`. `maxTokenTtl` задаётся длительностью с целыми секундами, например `5m`.

Для роли задайте `token_type=service`, `token_period=0` и `0 < token_ttl <= token_explicit_max_ttl <= maxTokenTtl`. Поле `token_max_ttl` может быть нулём. Положительное значение должно укладываться между `token_ttl` и `maxTokenTtl`. Mount должен сохранять возможность выпуска service-токена. [Параметры Vault Kubernetes Auth](https://developer.hashicorp.com/vault/api-docs/auth/kubernetes#create-update-role)

Внешний `planOwner` должен отдавать точный утверждённый `workload_plan` и текущий `fence` через `/v1/readback`. Выдайте исходящему mTLS-удостоверению владельца профилей только эти чтения в установленной области. Используйте отдельный SPIFFE URI от Iori и наблюдателя. В `platform.evidence` закрепите Service `iori-workload-readback` и клиентскую пару чтения Iori. Его вход выдаёт `instances` и `workload_profile` с метаданными. Физические пути, имена ключей и файлов доступны в `workload_plan` у внешнего владельца по выделенным удостоверениям.

Для пакетного `iori-workload-plan-owner` включите `orderedProfileRead: true` в соответствующей записи `profileAuthorities`. Упорядоченный запрос включает `profile-fence` и `profile-plan` для одной цели. Владелец наблюдает открытое ограждение перед чтением плана и повторно после проверки его материала. Читатель отдельно сверяет ограждение после проверки живой идентичности и проекции. Для внешнего владельца значение по умолчанию `false` сохраняет отдельные запросы. Включайте опцию у внешнего владельца, если его `/v1/readback` проверяет тот же `inventoryDigest`, возвращает строки в порядке запроса и передаёт обе строки в пределах общего лимита 4 МиБ. [Контракт подтверждения профиля](../product/production/platform-adapters.md#формат-закрытого-интерфейса)

Kubernetes-читателю дайте точечный `get` на Namespace аккаунта и ServiceAccount приложения. Для ServiceAccount используйте имя приложения в Role конкретного Namespace. Предоставьте `readTokenFile` через защищённый том. В поставляемом Deployment автоматическое монтирование токена выключено. Для чтения из того же кластера укажите выделенный ServiceAccount и явную проекцию токена с аудиторией Kubernetes API. Токен перечитывается при каждой проверке. Удостоверению Vault выдайте `read` на `sys/mounts/auth/<kubernetesMount>`, `auth/<kubernetesMount>/role/<role>` и `sys/policies/acl/<policy>` для установленных объектов. Обновление учётных данных Vault и mTLS требует перезапуска процесса. Все файлы и TLS-адреса указывает оператор установки. [Договор подтверждения экземпляров](../product/production/platform-adapters.md#формат-закрытого-интерфейса) · [Чтение метаданных auth mount](https://developer.hashicorp.com/vault/api-docs/system/auth#read-auth-method-configuration)

Проверка `rollout status` подтверждает запуск слушателей. Для проверки готовности истории опубликуйте известный снимок в изолированной области и прочитайте его с удостоверением Iori. При закрытом допуске WAL уже запущенный сервис отдаёт недоступность и восстанавливает подтверждение после открытия нового допуска.

### Владелец утверждённых планов workload D6

Для `iori-workload-plan-owner` подготовьте отдельную базу PostgreSQL в UTF-8, группу `iori_workload_plan_runtime` с `NOLOGIN` и узкую login-роль в этой группе. Владелец схемы применяет `contracts/workload-plans.sql`. Оператор выдаёт группе `EXECUTE` на `pg_catalog.pg_control_system()` в этой базе. Приложение проверяет роль при каждом подключении. Для подтверждения записи и чтения, включая подтверждённое отсутствие, укажите авторитетный primary и владельца удалённой границы WAL.

Положите `config.json` и защищённые файлы в `iori-workload-plan-owner-material`. Используйте абсолютные пути под `/var/run/iori/workload-plan-owner`. Задайте `version=1`, `installationId`, `timeout` до `3s`, `database` с `dsnFile` и `caFile`, `wal` по схеме `platform.wal`. `reader` и `publisher` содержат `address`, `certificateFile`, `keyFile` и `clientCAFile` для портов `8443` и `9443` соответственно. В `readers` и `provisioners` перечислите отдельные `peerUri` и `scopes` из `{accountId,projectId,targetIds}`. Область читателя охватывает назначенные ему планы и их закрытые поля `render[]`.

В `fenceOwners` закрепите для каждого `targetId` адрес и mTLS действующего владельца ограждения (`origin`, `peerUri`, `tls`). Удостоверение этого исходящего чтения отличается от всех клиентских удостоверений сервиса планов. Владелец ограждения подтверждает точный защищённый инвентарь для активных `g/r` и выпускает свежие наблюдения из журнала эффектов. В `profileAuthorities[].planOwner` сервиса чтения истории укажите `iori-workload-plan-owner` с отдельной парой для чтения.

Для прямой доставки добавьте `directMaterials.<targetId>` с `clusterId`, `kubernetes.origin`, `kubernetes.caFile`, `kubernetes.readTokenFile`, а также `ioriKvMount`, `kanameOrigin`, `vaultOrigin`, `vaultNamespace`, `issuer` и `keyId`. Для `kanameCaDigest`, `vaultCaDigest` и `signingKeyDigest` закрепите SHA-256 доверенных файлов в формате `sha256:<hex>`. Возьмите эти пины из конфигурации площадки. В `subjects` закрепите канонический субъект Kaname формата `service_account:<id>` по ключу `accountId/applicationId`. Для каждого прямого target обязателен соответствующий `fenceOwners.<targetId>`.

Дайте выделенному Kubernetes-читателю `get` на Namespace аккаунта, ServiceAccount приложения и запланированные ConfigMap по точным ресурсным именам. Namespace проверяется через кластерный API. Для ServiceAccount и ConfigMap используйте `Role` в namespace аккаунта. Выделенное удостоверение читателя не даёт допуска к Vault или записи в Kubernetes. Разрешите egress владельца планов к закреплённому API кластера. Перед включением прямого допуска обновите установленные approval и выдавайте их по подтверждённым планам владельца. Перед откатом владельца планов на редакцию без `directMaterials` закройте публикацию и допуск новых прямых Pod до восстановления этой проверки. [Проверка материала](../product/production/vault-contract.md#прямая-доставка-значений-в-pod)

```bash
python3 scripts/render-release-components.py workload-plan-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_WORKLOAD_PLAN_OWNER_REPOSITORY" > workload-plan-owner-k8s.json
kubectl apply -f workload-plan-owner-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-workload-plan-owner --timeout=2m
```

Провижионер публикует утверждённый план через `iori-workload-plan-owner-publisher`. Для проверки установки повторите ту же публикацию после потери ответа, прочитайте план через `iori-workload-plan-owner` и сверьте исходные `snapshotId` и `measuredAt`. При закрытии ограждения чтение и подтверждение публикации прекращаются. [Протокол утверждения плана](../product/production/platform-adapters.md#публикация-утверждённого-плана-workload)

При переходе на проверку физической версии KV v2 остановите выпуск Pod по старым профилям. Подтвердите незавершённые публикации точным повтором у прежнего владельца планов и дождитесь штатного вывода Pod и завершения финализаторов под прежним admission. Обновите владельца планов, рендер, admission и launcher согласованным набором. Возобновите назначения с утверждённым `vaultKvVersion` для каждой привязки. Утверждённые ранее планы сохраняют исходные байты. Для профилей с пустым `render` дополнительное поле не требуется.

#### Подписанное чтение Deployment Plan

В `scopedObservation` владельца планов задайте `slot`, точный `target` и `opening` из записи API для этого слота. В `layout` укажите три номера шагов `before`, `material`, `after`. Первый и последний принадлежат одному Effect Owner. `material` зависит от `before`, а `after` от `material`. Положите отдельный 32-байтовый seed в `receipt.seedFile`. Его открытый ключ, `receipt.ownerUri` и `receipt.keyId` совпадают с настройками шага `material`. В `guardPeerUri` укажите отдельный mTLS URI Guard для соединения с Plan. Запись `readers` допускает этот URI к точным аккаунту, проекту и физической цели.

В `effectOwnerId` укажите `ownerId` физического владельца. `effect` закрепляет его reader-вход, а `coordinator` — приватный mTLS-вход Iori. У каждого соединения свой клиентский TLS-профиль. В Effect Owner добавьте URI клиента Plan в `scopedObservation.callers` только для шагов `before` и `after`. В API `runtime.scopedObservation.slots[].plan` укажите URI клиента Plan из `coordinator.tls` в `peerUri`, его SHA-256 от DER SubjectPublicKeyInfo в `peerKeySha256` и URI подписанта шага в `ownerUri`. Этот профиль допускает только к `POST /internal/v1/workload-observation/plan/claim`.

В `proof` укажите `profileId`, `profileDigest`, `audience` и открытый ключ подписанта доставки. Закрепите те же `vaultOrigin`, `vaultNamespace`, `kvMount`, `vaultAudience` и `kanameIssuer`, что в профиле проверяемой workload-операции. В конфигурации Vault Guard заполните `scopedObservation.plan.owner` адресом и выделенной TLS-парой Plan reader. В `scopedObservation.plan.layout` скопируйте номера трёх шагов. Guard передаёт исходное подписанное доказательство и три открытия в `POST /v1/scoped-workload-plan-observation`. Plan возвращает подтверждённый план и квитанции после второго чтения ограждения. Подмена окна, несовпадение ограждения и неопределённый readback закрывают этот запрос.

Iori резервирует шаг Plan только после того, как etcd в одной транзакции сверит точную резервацию первого Effect и запись об успешной проверке IAM. Повтор запроса не резервирует этот шаг заново.

#### Подписанное чтение Kubernetes Profile

Компонент `iori-workload-profile-owner` читает идентичность workload под отдельным Kubernetes ServiceAccount. Выдайте ему `get` на Namespace с именем `accountId` и на ServiceAccount с именем `applicationId` внутри этого Namespace. Компонент сверяет UID Namespace, UID ServiceAccount и повторно UID Namespace. Для доступа к Kubernetes достаточно отдельного проецируемого токена этого ServiceAccount.

В конфигурации Profile версии `1` укажите те же `installationId`, `slot`, `target`, `opening`, `effectOwnerId` и публичный профиль `proof`, что в Plan. Перенесите из Plan настройки `vaultOrigin`, `vaultNamespace`, `kvMount`, `vaultAudience` и `kanameIssuer`. В `layout.after` укажите заключительный Effect шага Plan, в `layout.profile` укажите непосредственно зависящий от него шаг Profile. В `receipt` закрепите URI, ID ключа и отдельный seed подписанта Profile. Укажите HTTPS Kubernetes, его CA и файл проецируемого токена в `kubernetes.{origin,caFile,readTokenFile}`.

`reader` задаёт TLS-вход Profile. Закрепите отдельный клиентский сертификат Guard по `guardPeerUri` и SHA-256 от DER SubjectPublicKeyInfo в `guardPeerKeySha256`. В `coordinator` укажите приватный адрес Iori и клиентскую TLS-пару Profile, а в `claimPeerKeySha256` её SHA-256 от DER SubjectPublicKeyInfo. Скопируйте URI клиента Profile, его пин и URI подписанта Profile в `runtime.scopedObservation.slots[].profileClaim.{peerUri,peerKeySha256,ownerUri}` API. Этот сертификат допускает вызов только `POST /internal/v1/workload-observation/profile/claim`.

В Guard укажите `scopedObservation.profile.owner` с адресом Profile и TLS-парой Guard→Profile и укажите `scopedObservation.profile.step` из `layout.profile`. Guard передаёт в Profile исходное подписанное доказательство, два адресных открытия и квитанцию заключительного Effect. Profile начинает чтение после сверки принятой записи Effect. Подтверждённое несовпадение UID закрывает операцию отказом. Ошибка чтения Kubernetes делает проверку недоступной.

Пакет v22 рендерит установку командой `workload-profile-owner` в `render-release-components.py`. Передайте Secret с материалами, имя готового ServiceAccount, Kubernetes audience и сетевой источник Guard через `--secret`, `--service-account`, `--kubernetes-token-audience` и `--peer`.

В Secret задайте `config.json`, `tls.crt`, `tls.key`, `guard-ca.crt`, `coordinator-ca.crt`, `coordinator-client.crt`, `coordinator-client.key`, `kubernetes-ca.crt` и `receipt.seed`. В конфигурации ссылайтесь на эти файлы под `/var/run/iori/workload-profile-owner`. Kubernetes проецирует токен ServiceAccount в `/var/run/iori/workload-profile-owner/kubernetes-token`.

### Внешний исполнитель Deployment D6

Подготовьте отдельную базу PostgreSQL с авторизованным primary, синхронной копией и владельцем границы WAL. Примените `contracts/workload-fence.sql` из проверенного пакета. Создайте login-роль в группе `iori_workload_fence_runtime` и выдайте группе `EXECUTE` на `pg_catalog.pg_control_system()` в этой базе. Исполнитель проверяет права, индексы, ссылки и триггеры при подключении.

Заранее создайте Deployment с нулём реплик в Namespace с именем `accountId`. Закрепите UID Namespace, Deployment и ServiceAccount с именем `applicationId`. Метки селектора должны присутствовать в `metadata.labels` Deployment и в `spec.template.metadata.labels`. Начальные аннотации Deployment — `iori.pro-robotech.io/workload-gate=bootstrap` и `iori.pro-robotech.io/workload-command=none`. Отдельной учётной записи исполнителя выдайте `get` на точный Namespace и ServiceAccount и `get`/`patch` на точное имя Deployment. Граница площадки защищает управляемые поля, удаление объекта и отдельные пути записи вроде `/scale`.

Положите `config.json` и файлы материалов в Secret `iori-workload-effect-owner-material`. Все пути укажите абсолютными под `/var/run/iori/workload-effect-owner`. В конфигурации заполните следующие группы полей.

| Поля | Установка |
|---|---|
| `version`, `installationId`, `ownerId`, `targetId`, `timeout` | Версия `1`, точная область площадки и общий бюджет до `15s`. |
| `reader`, `control`, `readers` | Слушатели `8443` и `9443` с отдельными сертификатами и доверенным клиентским CA. В `readers` перечислите `peerUri` и `scopes` как у владельца планов. |
| `controller` | `id` канонического сервисного аккаунта Kaname, `controlPeerUri` доверенного координатора, `connection={origin,peerUri,tls}` на приватный gRPC Iori, `privateAudience` и `bearerFile`. Поставщик обновляет этот файл короткоживущим токеном именно указанного аккаунта. |
| `slot` | `accountId`, `projectId`, `applicationId`, `environmentId`, `componentId`, `clusterId`, `namespaceUid`, `serviceAccountUid`, `deploymentName`, `deploymentUid`, `selectorLabels`. |
| `kubernetes`, `render` | Первому задайте `origin`, `caFile`, `tokenFile`. Второму задайте образы по digest в `carrierImage` и `vaultAgentImage`, `vaultAddress`, `runAsUser`, `runAsGroup`. При необходимости добавьте `vaultTlsSecret`, `vaultTlsCaFile` и `runtimeClassName`. |
| `planOwner`, `registry` | У `planOwner` отдельный mTLS-профиль `origin`, `peerUri`, `tls`. Для чтения метаданных образа у `registry` задайте `origin`, `caFile` и при необходимости пару `username`/`passwordFile`, ограниченную нужными репозиториями. |
| `proofs`, `signer` | `proofs={audience,keys}` по тому же формату и с той же аудиторией, что `runtime.assignmentProof` Iori. `signer={issuer,keyId,seedFile}` с отдельным 32-байтовым Ed25519 seed. Публичный ключ должен быть закреплён за `workloads`, точным `targetId` и `fenced_at_owner`. |
| `trustedRegistry` | Для выпуска Deployment в режиме trusted-build установите профиль проверки манифестов в том же формате, что `platform.registry` Iori. Закрепите mTLS-владельца, профиль окружения, ID, ревизию и digest политики. Обычное чтение OCI-конфигурации остаётся в `registry`. |
| `transitionSigner` | Для барьера смены политики trusted-build задайте `issuer`, `keyId` и `seedFile` отдельного Ed25519-ключа на 32 байта. Его публичный ключ закрепите в `runtime.trustedBuildTransition.proofs` Iori за этим `workloads`, `targetId` и `fenced_at_owner`. |
| `database`, `wal` | Доверенные `dsnFile` и `caFile`, параметры владельца WAL по схеме `platform.wal`. |

Запрос `attest` выбирает версию подписи по свежему `GetTarget`. Ожидающая смена политики требует точного `TrustedBuildState.transition`, подтверждённого WAL состояния `installed` и чтения того же Deployment по UID и версии ресурса. Для `pending_barrier` со статусом политики `closed` без `transition` подпись v1 выдаётся, только если авторитетный Iori явно вернул `transitionOpen=false`. Это сохраняет обычный барьер переназначения для мигрированной политики без digest. Обновите владельцев Deployment и Job до включения выдачи поля в приватном API Iori.

Для опубликованного перехода физическое открытие использует полный смешанный барьер, принятый Iori для той же пары поколения и ревизии. Новая запись шаблона trusted-build требует собственной актуальной OCI-аттестации для заявленного образа и нативного манифеста из утверждённого шаблона. Срок подписи открытия относится к переходу в состояние `open`. Kubernetes проверяет Pod, повторно созданный из уже утверждённого шаблона, через штатный защищённый admission. Проверка при записи Deployment выпускает новый допуск только для этой записи.

Контракт `contracts/workload-fence.sql` и образ владельца Deployment обновляйте совместно. Сначала остановите процессы старой редакции, установите SQL из того же пакета и затем запустите новый образ. Проверка запуска сверяет точное тело триггера. Перед возвратом к прежнему SQL завершите все незакрытые защищённые резервы и физически закройте допуск новым владельцем. История защищённых команд остаётся в журнале. Проверка результата таких команд и повторное открытие по trusted-build требуют поддерживающей их редакции.

```bash
python3 scripts/render-release-components.py workload-effect-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --image-repository "$IORI_WORKLOAD_EFFECT_OWNER_REPOSITORY" > workload-effect-owner-k8s.json
kubectl apply -f workload-effect-owner-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status deployment/iori-workload-effect-owner --timeout=2m
```

При работе в том же кластере можно передать рендереру `--service-account` и `--kubernetes-token-audience`. Тогда `kubernetes.tokenFile` указывает на `/var/run/iori/workload-effect-owner/kubernetes-token`. Рендерер не выдаёт RBAC. В `fenceOwners` владельца планов закрепите Service `iori-workload-effect-owner:8443`. Координатор управляет `iori-workload-effect-owner-controller:9443` через `/v1/control`.

Для `measure-retirement` передайте в `kubernetes.retirementReadTokenFile` путь к отдельному удостоверению с правами `list` на `pods` и `apps/replicasets` в Namespace аккаунта. Политика площадки должна сохранять исключительность селектора слота и обязательные метки на его ReplicaSet и Pod. Читатель отправляет этот селектор со всеми запросами списка. Если отдельное удостоверение отсутствует, владелец возвращает `503` на запрос подтверждения вывода.

Координатор читает цель в Iori, закрывает старое ограждение, собирает подписанные наблюдения на общем времени, передаёт их в `ReportAssignmentBarrier` при смене назначения и перечитывает `GetTarget`. После перехода в `active` он передаёт полный комплект владельцу и подтверждает физическое открытие. Затем провижионер публикует утверждённый план, координатор получает отпечаток рендера и передаёт команду. Этот профиль исполняет `worker` и `web` без управляемого маршрута в заранее подготовленном слоте `linux/amd64`. Маршрутизируемому `web` нужна двухслотовая смена трафика, а Job — собственный журнал. [Протокол исполнителя](../product/production/platform-adapters.md#управление-внешним-исполнителем-deployment)

Внешний координатор на Go импортирует `github.com/PRO-Robotech/iori/pkg/controllerclient`. `OpenReader` даёт `ListTargets` и `GetTarget`, а `OpenReporter` открывает отдельное соединение для `ReportAssignmentBarrier` и `ReportStatus`. Задайте для каждого соединения точный HTTPS origin приватного gRPC, SPIFFE URI сервера, корневой CA, клиентский сертификат, идентификаторы контроллера и Account, private audience и ограниченный таймаут. `Credential` получает действующий исходный bearer этого контроллера от Kaname при вызове. Координатор сам выбирает время чтения, сохраняет тело отчёта вместе с idempotency key перед отправкой и повторяет эту пару после потери ответа. Клиент сверяет координаты квитанции, включая поколение, а для статуса также ревизию и sequence. Соединения установленных владельцев эффектов сохраняют доступ только к `GetTarget`. [Клиент контроллера](../../pkg/controllerclient/client.go)

При смене сервисного аккаунта контроллера разверните новый экземпляр с отдельным Secret и его `controller`-профилем. Через `--name` задайте этому экземпляру отдельные Service. Сохраните адрес слота, идентичность владельца, назначение подписанта и общий журнал PostgreSQL. Переключите координатор и исходящие вызовы `fenceOwners` на профиль преемника в ходе закрытого перехода. Преемник завершает незаконченный `closing`, затем устанавливает ограждение своего поколения. До открытия по новому барьеру чтение активного fence прежнего поколения закрывается.

### Установить контроллер базового назначения

`iori-controller` читает назначение по приватному gRPC Iori и подтверждает открытие полной группы ограждений у владельцев для политики `base`. Вызовы владельцев используют `POST /v2/control` с точным `installationId`, `controllerId`, адресом Environment и `kind/targetId`. После открытия ограждений контроллер может применять обычные Deployment, запускать Job и первично публиковать HTTPS-пул через явно назначенных владельцев. Последующие переключения HTTPS-пула, trusted-build и подтверждение готовности приложения используют отдельные протоколы площадки. [Клиенты и область контроллера](../../internal/apiconfig/assignment_controller.go) · [Протокол владельца](../../internal/ownercontrol/protocol.go)

В namespace контроллера подготовьте Secret с `config.json` и плоским набором указанных в нём файлов. Контроллер читает их из `/var/run/iori/controller`. Укажите точные адреса и закреплённые удостоверения установленного Iori и каждого владельца.

| Поля `config.json` | Что указать |
|---|---|
| `version`, `installationId`, `pollInterval`, `timeout`, `stateDirectory` | Версия `1`, ID установки, интервал от `1s` до `1m`, положительный таймаут до `30s` и путь `/var/lib/iori-controller`. |
| `iori` | Точные `controllerId`, `accountId`, `privateAudience`, абсолютный `bearerFile` и `connection` с `origin`, `peerUri` и `tls` с полями `caFile`, `certificateFile` и `keyFile`. |
| `proofs` | `audience` и `keys` с открытыми ключами Ed25519 в формате `runtime.assignmentProof`. Установите точные области `kind/targetId/fenced_at_owner` по составу ограждений. |
| `environments` | Для каждого окружения укажите `address` с `accountId`, `projectId`, `applicationId`, `environmentId` и всех `owners` с `kind`, `targetId` и `control` в формате `iori.connection`. Выделите каждому владельцу отдельные origin и серверное и клиентское SPIFFE-удостоверения. |

Для обычного Deployment укажите у соответствующего владельца `kind: workloads` и `workloadComponentId` из утверждённой спецификации. Владелец сверяет этот компонент с установленным профилем до рендера и применения. Укажите его ровно у одного владельца в Environment. Контроллер перечитывает открытые ограждения и точную ревизию при каждом проходе. Он сохраняет параметры команды до отправки и при повторе использует ту же команду. Для workload, которым управляет HTTPS-роллаут, оставьте это поле пустым.

Если подтверждение Deployment потерялось и незавершённая команда удерживает проверку ограждения, контроллер снова подтверждает ту же ревизию в Iori и передаёт владельцу сохранённую команду через `recover`. Владелец завершает только существующую запись журнала по наблюдаемому состоянию Kubernetes. Неопределённый результат удерживает проверку закрытой. Перед продолжением контроллер перечитывает всю группу владельцев. Обновляйте контроллер и владельца workloads совместно для этого протокола.

Для Job укажите `jobComponentId` у одного владельца `kind: jobs` с устойчивым журналом запусков. Контроллер сверяет компонент и ключ запуска с точной ревизией, затем вызывает `start` и `settle` у закреплённого владельца после открытия всех ограждений. При повторе используется тот же `runKey`. Терминальный исход сохраняет первоначальные поколение и ревизию исполнения. Настройте этот компонент при подготовке enrollment. Для смены привязки предусмотрите отдельный защищённый state directory нового экземпляра, назначение в `pending_barrier` и тот же устойчивый журнал владельца Job. Сохраните прежнее состояние до подтверждения перехода.

Выдайте контроллеру `reportstatus` на точный Environment. Для нового поколения он создаёт курсор отчётов до активации барьера и хранит его в том же защищённом каталоге. Подтверждённый исход Job попадает в отчёт для всей декларации. Соседние компоненты без собственных наблюдений передаются как `pending`. Квитанция сообщает о принятом отчёте, а `Ready` определяется независимым чтением Iori. При потере ответа контроллер повторяет сохранённый отчёт. Если в активном поколении утрачен журнал, проведите авторизованный переход через новое `pending_barrier`, чтобы начать новую последовательность отчётов. [Выдачи контроллера](../../deploy/kaname/README.md)

Обновляйте `bearerFile` короткоживущим токеном того же контроллера Kaname с теми же `controllerId`, Account и private audience. Клиенты перечитывают файл при запросах. Для неизменяемого Secret укажите новую версию через `--secret` и сохраните тот же PVC. Разрешите egress к приватному Iori, управляющим портам владельцев и DNS при использовании имён. В правилах этих сервисов укажите namespace контроллера и метку `app=iori-controller`.

До установки подготовьте отдельный PVC в том же namespace. Его файловая система должна сохранять UID, GID и права файлов, поддерживать эксклюзивный `flock`, атомарный `rename` и `fsync` файла и каталога. Создайте каталог `journal` на томе с владельцем `65532:65532` и режимом `0700`. Для kubelet, который сам применяет `fsGroup`, подготовьте корень тома с GID `65532` и режимом `2770`, чтобы `OnRootMismatch` сохранил права журнала. Если CSI применяет группу тома сам, проверьте права в смонтированном томе на первом старте и после повторного монтирования. Deployment монтирует непосредственно `journal` через `subPath`. Сохраняйте PVC при замене Pod в рамках того же назначения. [Управление правами тома Kubernetes](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#configure-volume-permission-and-ownership-change-policy-for-pods) · [Проверка журнала](../../internal/assignmentcontroller/journal_unix.go)

```bash
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-controller:iori-controller" \
  "docker://$IORI_CONTROLLER_REPOSITORY:$IORI_RELEASE_TAG"
python3 scripts/render-release-components.py controller --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_CONTROLLER_NAMESPACE" --image-repository "$IORI_CONTROLLER_REPOSITORY" \
  --secret "$IORI_CONTROLLER_SECRET" --state-claim "$IORI_CONTROLLER_STATE_CLAIM" \
  > iori-controller-k8s.json
kubectl apply -f iori-controller-k8s.json
```

Рендерер создаёт один Deployment с `Recreate`, исходящими соединениями и заданным Secret. Журнал остаётся на PVC и удерживает блокировку на время работы процесса. Для приёмки снимите состояние назначения в Iori и подтверждения открытого ограждения у владельцев до и после замены Pod с тем же PVC. Используйте `read-open` для маршрута и Deployment и `read_open` для Job.

Если готовый Pod остался в состоянии `stale` в Iori, проверьте доступность владельца истории workload и подтверждение WAL. Контроллер сначала повторяет запрос из защищённого журнала. При `UNAVAILABLE` исходные байты и ключ остаются в журнале. Если владелец подтвердил истечение срока снимка и API отклонил доказательство либо вернул уже принятую квитанцию устаревшего отчёта, контроллер сохраняет номер и время попытки. Затем он снова читает активное назначение и в том же проходе открывает новый замер. Следующий отчёт получает новый ключ, больший номер и более позднее `observedAt`. Для готовности действует прежний срок в 120 секунд. Контроллер сверяет свежесть после сохранения квитанции. Время получения ответа не продлевает срок.

В установочном профиле с динамическими workload контроллер проверяет новые ревизии, пока обрабатывает уже найденные окружения. Дополнительный обход включается, если основной просмотр всех проектов завершился за один проход без ошибок и обнаружил минимум две цели. С интервалом `pollInterval` он читает списки проектов и целей с независимым курсором. Планируйте дополнительную нагрузку этих чтений на API. При ошибке листинга готовность обнаружения снимается до следующего успешного основного обхода.

После полного обхода контроллер ставит в начало очереди окружения, для которых ещё не получено подтверждение текущей ревизии. Внутри обеих групп порядок сохраняется. Для очереди используются только адрес окружения, поколение назначения и номер ревизии из предыдущего успешного обхода. При неполном обходе или ошибке обнаружения этот список сбрасывается. Каждая цель по-прежнему проходит обычную сверку состояния. Первую ошибку обновления отчёта для ранее подтверждённой ревизии контроллер повторно проверит в следующем обычном проходе. Повторно отправленный отчёт после потери ответа учитывается лишь после проверки квитанции и записи результата в журнал.

Контроллер выполняет все действия последовательно. Между двумя обычными целями он может обработать одну новую или изменившуюся цель либо повторно проверить запуск без подтверждённой готовности. Запись `ready` завершает приоритетные повторы только после приёма текущего отчёта Iori. Подтверждение исторической ревизии для этого не подходит. Сверяйте время от принятия спецификации до `ready` по истории одной ревизии и измеряйте частоту обоих листингов при нагрузке.

В записи контроллера `installation target timing` поле `listed_to_start_ms` показывает время от получения страницы со списком целей до начала обработки окружения. В него входят проверка назначения и ожидание других целей. Поле `reconcile_ms` измеряет саму попытку, `priority` отмечает приоритетный проход. Поля `listed_revision` и `listed_generation` относятся к списку. Источником истины для результата остаётся `iori status`. Признак `ready_report_accepted` означает, что в этой попытке Iori принял отчёт о готовности. Значение `false` возможно и при отсутствии нового отчёта для уже готовой ревизии. Время от запроса пользователя до получения страницы измеряйте отдельно.

### Подписанное чтение ограждения Deployment

Профили `runtime.scopedObservation` в `iori-api` и `scopedObservation` в `iori-workload-effect-owner` включают закрытое чтение ограждения по одноразовому окну. Для сквозной проверки Guard получает подписанное открытие от Iori и проверяет квитанцию по своему установленному графу. [Конфигурация API](../../internal/apiconfig/scoped_observation.go) · [Конфигурация владельца](../../internal/apiconfig/scoped_effect_owner_config.go)

| Где | Что согласовать |
|---|---|
| API `runtime.scopedObservation` | Задайте `openingSeedFile`, `journal` и `slots[]`. Для каждой записи задайте `id`, `profile`, `ownerUri`, `target` и `opening`. Профиль защищённого workload Vault обязателен. |
| API `slots[].profile` | Точная существующая запись из `runtime.controllerProfilesFile` для исходящего сертификата Effect Owner. Поля `peerUri`, `subjectId`, `clientId` и `accountId` сверяются с доверенным источником профилей. `subjectId` имеет вид `service_account:<controllerId>`. `clientId` закреплён за тем же контроллером в приватном профиле Kaname. |
| API `slots[].target` | Укажите `accountId`, `projectId`, `applicationId`, `environmentId`, `clusterId`, `controllerId`, `workloadTargetId` и `componentId`. Используйте тот же адрес, кластер и компонент, что в `slot` владельца. `workloadTargetId` совпадает с его `targetId`, `controllerId` с `controller.id`. |
| Effect Owner `scopedObservation` | `slot` совпадает с `slots[].id` API. `receipt.{ownerUri,keyId,seedFile}` задаёт отдельный подписант квитанций. `ownerUri` совпадает с `slots[].ownerUri` API. В `callers[]` перечислите отдельные URI клиентских сертификатов Guard и номера разрешённых `steps`. Каждый такой шаг имеет роль `effect` и закрепляет URI и ID ключа этого подписанта. |
| `opening` в обоих профилях | Скопируйте один объект с полями `coordinatorUri`, `issuerUri`, `keyId`, `publicKey`, `authoritySha256`, `steps[]`. Каждому шагу задайте `role`, `ownerUri`, `keyId`, `publicKey` и при необходимости `predecessors`. Порядок фиксирован, индексация с единицы. Предшественник должен идти раньше шага. Открытые Ed25519 ключи кодируются в base64url без `=`. |

Для `journal.quorum` используйте `key` записи допуска WAL, `clusterId`, `timeout` и закреплённые `endpoints` с `address`, `memberId`, `certificateSha256`. Настройте отдельное клиентское удостоверение в `quorum.tls`. Его CN совпадает с `writerCommonName`. В etcd этому CN нужны `read` на `quorum.key` и `readwrite` на `journal.prefix/` с правом на префикс. Задайте `journal.slots` от 1 до 8 на раздел квоты. Префикс должен находиться вне ветки ключа допуска. `authoritySha256` — 64 строчных шестнадцатеричных знака SHA-256 от строки `iori/etcd-observation/v1`, ID установки, `quorum.key`, `journal.prefix` и числа `clusterId` в десятичном виде. Разделитель между пятью частями — байт NUL. В `quorum.clusterId` сам ID остаётся шестнадцатеричным. [Расчёт пина и размещение записей](../../internal/walauthority/etcd_observation.go) · [Формат профиля кворума](../../internal/apiconfig/wal_owner.go)

Положите бинарные 32-байтовые seed открытия и квитанций в разные защищённые файлы. Seed открытия монтируется в `iori-api`, seed квитанций — в выделенный `iori-workload-effect-owner`. Храните отдельно TLS-ключи и ключи доказательства барьеров. Guard обращается к `POST /v1/scoped-effect-observation` на reader-входе владельца с собственным mTLS. Владелец вызывает `POST /internal/v1/workload-observation/claim` и `POST /internal/v1/workload-observation/confirm` на приватном HTTP/2 mTLS-входе Iori. Для обоих вызовов владелец обновляет bearer из `controller.bearerFile` и сверяет `controller.privateAudience`. После отказа при поздней проверке доступа или повтора окна Guard не получает подписанный результат. [Обработчик Effect](../../internal/scopedeffect/handler.go) · [Вход Iori](../../internal/apigrpc/scoped_observation.go)

Для удалённого Guard добавьте в API `runtime.scopedObservation.slots[].guard`. Его `profile.peerUri` совпадает с `opening.coordinatorUri`, а `profile.clientId` закрепляет отдельный клиент Kaname того же контроллера и аккаунта. ID этого слота должен однозначно находиться среди всех записей установки. `effectOwnerId` берётся из `ownerId` физического Effect Owner. В `kvMount` и `vaultAudience` скопируйте значения защищённого workload-маршрута, а в `proof` — его `profileId`, `profileDigest`, `audience` и `key` подписанта доставки. Используйте тот же origin Vault и namespace, что у защищённого профиля Iori. Ключи доставки, открытия и квитанций закрепляются отдельно.

Guard обращается на тот же приватный HTTP/2 mTLS-вход Iori к `POST /internal/v1/workload-observation/begin` и `POST /internal/v1/workload-observation/seal`. При открытии Guard отправляет подписанное доказательство операции от владельца доставки. Исходное OAuth-удостоверение workload остаётся у Guard. Iori читает текущее назначение по штатным IAM и квоте и открывает одноразовое окно в etcd. Guard сверяет его с исходной операцией и собирает квитанции всех шагов. При закрытии Guard передаёт подписанный дескриптор окна и квитанции. Подтверждение получает победитель CAS после повторного чтения назначения и проверки эпохи WAL.

Для каждого шага Effect Iori сначала резервирует позднюю проверку, затем проверяет текущий IAM и снова сверяет установленный профиль Effect. Положительный результат фиксируется отдельной записью под тем же окном, идентификатором claim и эпохой WAL. Закрытие атомарно сверяет эту запись для всех шагов Effect. При отказе или неопределённом результате записи Guard прекращает запрос к Vault. Включайте новый режим после обновления всех реплик приватного API до ревизии с этой проверкой. [Резервирование и допуск](../../internal/walauthority/etcd_observation.go) · [Проверка при закрытии](../../internal/workloadobservation/guard_coordinator_signed.go)

Для штатного scoped Deployment добавьте в Vault Guard `scopedObservation.{slot,opening,plan,profile,deployment}`. Скопируйте `slot` и `opening` из записи API. Укажите начальный `plan.layout` с шагами `1,2,3` и `profile.step=4`. Блоки `deployment.effect` и `deployment.projection` закрепляют отдельные HTTPS-входы и клиентские сертификаты. В `deployment.pod` задайте `step=17` и `receipt.{ownerUri,keyId,seedFile}` для подписанта Pod. Guard использует собственный клиентский сертификат и bearer для приватного Iori, отдельный Kubernetes-токен для чтения Pod и доверенный Metadata-аудит его создания. При открытии окна Iori передаёт Guard канонические данные рендера, включая записи вывода маршрутов. Их дайджест подписан в окне и сверяется по заключительному `GetTarget`. [Сборка удалённого маршрута](../../internal/apiconfig/vault_workload_scoped_route_linux.go) · [Привязка окна](../../internal/workloadobservation/guard_coordinator_signed.go)

Используйте один и тот же подписанный граф из 29 шагов для всей области Deployment. Для Plan и Profile порядок внутри каждой фазы — начальное ограждение, утверждённый Plan, заключительное ограждение, идентичность Profile. Начальное ограждение каждой фазы открывается без предшественника. Каждый следующий шаг внутри фазы зависит от предыдущего.

| Шаги | Чтение и предварительное условие |
|---|---|
| 1–4 | Начальная фаза Plan и Profile. |
| 5–6 | Прямой Effect по Profile 4 и ранняя Projection по принятому Effect 5. |
| 7–11 и 12–16 | Две отдельные фазы Plan, Profile и дополнительного Effect по обе стороны раннего ACL. Дополнительный Effect следует за Profile своей фазы. |
| 17–18 | Pod резервируется после принятой ранней Projection 6. Поздняя Projection резервируется по квитанции Pod 17. |
| 19–23 и 24–28 | Две отдельные фазы Plan, Profile и дополнительного Effect по обе стороны позднего ACL. |
| 29 | Заключительный прямой Effect по квитанции поздней Projection 18. |

В API укажите `guard.podStep=17` и `projection.{profile,peerKeySha256}` в той же записи `runtime.scopedObservation.slots[]`. Профиль Projection задаёт отдельный приватный mTLS URI и OAuth-клиент того же назначенного контроллера. Закрепите SHA-256 от DER SPKI исходящего сертификата Projection. Квитанции Effect и Projection принимаются при Seal только после долговечной записи об успешной проверке допуска. В Effect Owner ограничьте `scopedObservation.callers[].steps` для Guard шагами `5,29`, для Projection шагами `11,16,23,28` и для Plan шагами `1,3,7,9,12,14,19,21,24,26`. [Точный граф и проверка владельцев](../../internal/workloadobservation/observation_deployment_layout.go)

Владельцам Plan и Profile передайте `projectionPeerUri` и `projectionPeerKeySha256` для их собственных входящих соединений от Projection. В Plan эти поля и `guardPeerKeySha256` находятся в `scopedObservation`. У Profile они находятся на верхнем уровне. Закрепите обоих вызывающих в Plan `readers` для точных аккаунта, проекта и цели. Guard допускается к начальной фазе, Projection — к четырём внутренним фазам. Укажите отдельный URI и SHA-256 от DER SPKI для каждого клиента. [Проверка фаз Plan](../../internal/scopedplan/handler.go) · [Проверка фаз Profile](../../internal/scopedprofile/handler.go)

В читателе `vault-projection-proof` заполните `proof.scopedObservation` теми же `slot`, `opening` и публичным профилем `proof`. Укажите входящие `guardPeerUri` и `guardPeerKeySha256`. Приватный профиль Projection привяжите через `claimPeerUri`, `claimPeerKeySha256`, `coordinator`, `privateAudience` и `bearerFile`. В `receipt` задайте отдельного подписанта Projection, а в `plan`, `profile` и `effect` — отдельные `ReadOwner` для физических чтений. Укажите один Deployment в `workloads`, JWT-профиль в `vault.openBao` и `runtimeBindingAuthority`. Если у защищённого Guard другой KV mount, задайте `guardKvMount`. При использовании базы через Vault задайте `databaseBindingAuthority`. [Конфигурация Projection](../../internal/apiconfig/scoped_vault_projection_owner.go)

`proof.scopedObservation.coordinator` подключается к приватному входу Iori на порту `9443` в Kubernetes. `runtimeBindingAuthority` подключается к отдельному входу `vaultProjectionAuthority` на порту `11443`. Укажите разные `origin` и `peerUri` для этих входов и выделите каждому соединению свой клиентский сертификат. URI клиента `runtimeBindingAuthority` входит в `vaultProjectionAuthority.workloadEnrollments[].callerUris` нужного workload. [Конфигурация входов Iori](../../internal/apiconfig/vault_projection_authority.go)

### Подписанное окно чтения ACL для Deployment

Включайте профиль одновременно в `iori-api`, `iori-workload-plan-owner`, `iori-workload-effect-owner` и отдельном `iori-vault-projection-owner`, который обслуживает запросы чтения Deployment из `proof.workloadCallers`. Используйте один закреплённый выпуск. Этот экземпляр Projection обслуживает один `workloads[].deployment`. Для чтения Guard используется экземпляр с `proof.scopedObservation`.

| Компонент | Конфигурация |
|---|---|
| Iori API | В `runtime.scopedObservation.projectionMetadata[]` закрепите `id`, `target`, `opening`, `effectOwnerId`, профиль workload, UID Namespace и ServiceAccount, а также `serviceAccountId`, `clientId`, `kvMount` и `vaultAudience`. `projection` и `effect` задают `profile` и `peerKeySha256` своих соединений с приватным API. В `plan` укажите `peerUri`, `peerKeySha256` и `ownerUri` для запроса резервации Plan. |
| Plan | В `scopedObservation.projectionMetadata` укажите `slot`, `opening`, `receipt`, `effect`, `coordinator` и `serviceAccountId`/`clientId` workload. `peerUri` и `peerKeySha256` закрепляют TLS-клиента Projection→Plan. `lifecyclePeerUri`, `lifecyclePeerKeySha256` и `privateClientId` повторяют профиль Projection→Iori, к которому привязан запрос открытия. |
| Effect | В `projectionMetadata` укажите `slot`, `opening`, `receipt`, `coordinator` и `bearerFile`. `planPeerUri` и `planPeerKeySha256` закрепляют клиентский сертификат из соединения Plan→Effect. `coordinator` и `bearerFile` используют отдельную регистрацию Effect→Iori. |
| Projection | В `proof.projectionMetadata` укажите `slot`, `opening`, `receipt`, `coordinator`, `plan`, `privateAudience`, `privateClientId` и `bearerFile`. Укажите отдельные клиентские TLS-пары для `coordinator` и `plan`. `coordinator` использует тот же закрытый адрес и URI сервера Iori, что чтение цели этого Deployment. |

Скопируйте один `opening` во все четыре конфигурации. `coordinatorUri` закрепляет URI подписанта Projection. Задайте семь ролей в порядке `effect, plan, effect, projection, effect, plan, effect`. Каждый шаг со второго зависит от предыдущего. Для каждой из трёх ролей закрепите постоянные URI, ID ключа и публичный ключ, соответствующие её `receipt`. Корень окна использует установленный ключ Iori. Записи Claim, принятия ACL и Seal хранятся в том же ограниченном журнале etcd, что окна Guard. Идентификаторы TLS, ключи подписания и идентификаторы OAuth сверяются при запуске.

Проверьте успешное чтение из OpenBao для точной ревизии, цепочку из семи квитанций и принятие шагов `1, 3, 4, 5, 7` в журнале. Повторите с заменой ACL между окнами чтения, отзывом профиля и повторной отправкой Seal. Для успешного результата Projection должен после Seal подтвердить тот же снимок применённой ACL. [Конфигурация Iori API](../../internal/apiconfig/projection_metadata_lifecycle.go) · [Чтение Projection](../../internal/vaultprojection/workload_metadata.go)

### Подключение узлового relay маршрута D6

Модуль `kubeobserve.SandboxRelay` выполняется на том же Linux-узле, что и доверенный containerd. Выделите узловому процессу доступ к закрытому Unix-сокету CRI и закрепите UID процесса runtime. Kubernetes-удостоверению relay нужны точечные `get` закреплённых Namespace, Pod и ServiceAccount. Оператор передаёт точный namespace UID, метки workload, имя контейнера и один порт приложения из доверенного профиля. CRI-доступ и streaming URL остаются внутри узла. Контроллер и приложения получают свои рабочие удостоверения.

Для закреплённого containerd настройте streaming server на явном loopback-адресе и порте. Включите `enable_tls_streaming` и укажите сертификат с SAN точного loopback IP и ключ через `x509_key_pair_streaming`. Настройте relay на тот же HTTPS origin и выделенный корень доверия. На проверенной версии K3s `v1.34.13+k3s1` параметры применяются в секции `plugins."io.containerd.grpc.v1.cri"` через `config-v3.toml.d/*.toml`. После настройки подтвердите совместимость штатных CRI-потоков узла. Relay требует TLS 1.3 и протокол `v4.channel.k8s.io`. [Шаблон K3s v3](https://github.com/k3s-io/k3s/blob/v1.34.13%2Bk3s1/pkg/agent/templates/templates.go#L163-L179)

Владелец HTTPS связывает вызов relay с подтверждённым `routeledger.Claim`. Для D6 требуются один запрос на открытый поток, независимое подтверждение результата и сохранённый снимок владельца маршрута с тем же Pod UID. В проверке подмените UID при неизменном имени Pod, проверьте отказ для `hostNetwork`, затем повторите измерение на новом UID и сравните фактический ответ приложения. [Контракт маршрута D6](../product/production/platform-adapters.md#маршрут-и-доказательство-пробы)

Внешний HTTPS-процесс подключает `routeedge.Handler` для одной пары hostname и адреса маршрута. TLS завершается на этом процессе. Он принимает согласованный SNI и Host по TLS 1.3. Площадка передаёт доверенный резолвер для соответствия `clusterId/namespaceUid/podUid` точному сервисному профилю relay. Настройте таймауты HTTP-сервера и явные лимиты размеров запроса, ответа и одновременных обработок. Профиль пересериализует один HTTP/1.1 запрос к sandbox и сохраняет завершение до выдачи `Iori-Request-Id`. Потоковые upgrades и trailers требуют отдельного профиля. [Контракт HTTPS-владельца](../product/production/platform-adapters.md#маршрут-и-доказательство-пробы)

При первом запуске примените `deploy/postgresql/20261205170000_route_ledger.sql` к отдельной базе внешнего владельца под администраторской ролью. Для существующего журнала остановите выдачу новых допусков старой группой, завершите уже отправленные запросы в пределах окна остановки и снимите старые процессы с входа. Примените обновлённый SQL к той же базе и запустите новую группу. Колонка `http_outcome` допускает существующие строки без HTTP-результата. Запуск проверяет точное определение триггера и разрешения роли, поэтому обновление выполняется одной группой. Незавершённые записи остаются в журнале после перезапуска.

Редакция контракта с `iori_route.rollout_slots` также заменяет проверку `pool` и `pool_command_id`. Двоичные файлы, открывающие этот журнал, должны соответствовать обновлённой схеме. Обновите ограничение исходов журнала применением `contracts/route-ledger.sql` перед установкой владельцев с поддержкой `deactivate`. Обновление сохраняет ранее опубликованные пулы и квитанции. Новый двухслотовый маршрут регистрируется в журнале без действующего трафика старого профиля. Перед передачей `slotEpoch` обновите писателей и читателей снимков workload. [Контракт слотов](../product/production/platform-adapters.md#ограждение-двух-слотов-https)

### Владелец снимков снятого маршрута D6

Пакет v15 содержит `iori-retired-route-owner` и `contracts/route-ledger.sql`. Внешний HTTPS-процесс, управляющий адаптер и владелец снимков используют одну логическую базу журнала по точному `targetId`. Перед применением контракта создайте три ограниченные PostgreSQL NOLOGIN-группы с наследуемыми правами. `iori_route_runtime` обслуживает трафик и команды. `iori_route_snapshot_reader` читает точные снимки, `iori_route_snapshot_collector` фиксирует новый снимок через SQL-функцию. Создайте отдельный логин для каждой роли. Группам требуется `EXECUTE` на `pg_catalog.pg_control_system()` для подтверждения WAL. Используйте для WAL отдельное mTLS-удостоверение. [Журнал и удалённый WAL](../product/production/platform-adapters.md#маршрут-и-доказательство-пробы)

Владелец схемы связывает каждый логин снимков с одной областью через `iori_route.snapshot_access`. `login_oid` берётся из `pg_roles`, `scope` повторяет полный ключ маршрута. Поля ключа имеют вид `InstallationID`, `TargetID`, `RouteID`, `RouteVersion`, `Address` с полями `AccountID`, `ProjectID`, `ApplicationID`, `EnvironmentID`. Для читателя задайте SQL `NULL` в `controller_id`. Для сборщика задайте точный ID контроллера, привязанный к его SPIFFE URI. При ротации логина удалите его старую привязку и привяжите новый OID. После логического восстановления заново сверяйте OID логинов и их области. При обновлении снимите старые процессы с входа, отключите их логины и завершите оставшиеся SQL-сессии до смены прав. Сверьте WAL изменений с физической репликой перед запуском новой группы. [Контракт PostgreSQL](../../deploy/postgresql/20261205170000_route_ledger.sql)

Для установки образа опубликуйте его из проверенного OCI layout с сохранением digest. В Secret с материалами запишите `config.json` и восемь файлов `tls.crt`, `tls.key`, `ca.crt`, `postgres-dsn`, `postgres-ca.crt`, `wal-ca.crt`, `wal-client.crt`, `wal-client.key`. В конфигурации версии `1` задайте `listener.address=0.0.0.0:8443`, пути под `/var/run/iori/retired-route-owner`, `installationId`, `targetId`, `timeout` до `3s` и точный `readerPeerUri` Iori. Объект `slot` содержит `accountId`, `projectId`, `applicationId`, `environmentId`, `routeId`, `routeVersion`. В `database` укажите DSN читателя и `caFile`. В `wal` задайте `owner` с `origin`, `peerUri`, `tls` и `timeout`. Для сбора добавьте в Secret `capture-postgres-dsn` и в профиль `captureDatabase` с путём к нему и PostgreSQL CA. Одновременно задайте `controller` с `id` и отдельным `peerUri`. Профиль только для точного чтения использует один DSN читателя. [Загрузчик профиля](../../internal/apiconfig/retired_route_owner.go)

```bash
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-retired-route-owner:iori-retired-route-owner" \
  "docker://$IORI_RETIRED_ROUTE_REPOSITORY:$IORI_RELEASE_TAG"
python3 scripts/render-release-components.py retired-route-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_OWNER_NAMESPACE" --image-repository "$IORI_RETIRED_ROUTE_REPOSITORY" \
  --name "$IORI_RETIRED_ROUTE_NAME" --secret "$IORI_RETIRED_ROUTE_SECRET" \
  --peer "$IORI_API_NAMESPACE:app=iori-api" --peer "$IORI_CONTROLLER_NAMESPACE:app=iori-controller" \
  > retired-route-owner-k8s.json
kubectl apply -f retired-route-owner-k8s.json
kubectl -n "$IORI_OWNER_NAMESPACE" rollout status "deployment/$IORI_RETIRED_ROUTE_NAME" --timeout=2m
```

Выберите фактические метки доверенных клиентов для `--peer`. Отдельная egress NetworkPolicy должна разрешить доступ к PostgreSQL, владельцу WAL и DNS при использовании имён. Закрепите SAN DNS сервиса и SPIFFE URI владельца в клиентском профиле Iori. В `platform.evidence.targets` сохраните `ownerId` действующего маршрута и укажите `retirementOwnerId` для нового Service. Закрепите единый `targetId` за одной областью и парой ID и версии маршрута. При снятии внешний контроллер получает назначение и эпизод через `GetTarget`, выполняет защищённый `Withdraw` у владельца, собирает снимок и передаёт его ID в `ReportStatus`. Сверьте отказ новых допусков, непустой снимок со старым запросом и затем текущий нулевой снимок после подтверждённого завершения. [Размещение снятого маршрута](placement-owner.md#публикация-размещения-снятого-маршрута) · [Протокол read-back](../product/production/platform-adapters.md#маршрут-и-доказательство-пробы)

### Управляющий владелец маршрута D6

Пакет v16 добавляет `iori-route-effect-owner` для одной пары маршрута и контроллера. Используйте общую логическую БД `contracts/route-ledger.sql` с владельцем HTTPS и владельцем снимков. Выделите управляющему процессу собственный логин группы `iori_route_runtime`. При смене контроллера запустите отдельный профиль для его ID и SPIFFE URI с той же областью журнала. Старый профиль проверяет назначение при каждом вызове. Обновляйте PostgreSQL-контракт и процессы журнала согласованной группой. [Роли журнала](#владелец-снимков-снятого-маршрута-d6)

В `config.json` укажите `version: 1`, `installationId`, `targetId`, `timeout` до `15s`, точный `slot` маршрута, `database` и `wal`. В `control` укажите `address: "0.0.0.0:8443"`, `certificateFile`, `keyFile` и `clientCAFile`. Профиль `controller` содержит `id`, `controlPeerUri`, `privateAudience`, `bearerFile` и `connection` с адресом и закреплённым SPIFFE URI приватного gRPC Iori. Ротация файла bearer используется при следующем `GetTarget`. В `proofs` установите аудиторию и открытые ключи всего барьера. Объект `signer` с `issuer`, `keyId`, `seedFile` указывает на 32-байтовый Ed25519 seed своего `routes/targetId/fenced_at_owner` из этого набора. [Загрузчик профиля](../../internal/apiconfig/route_effect_owner.go)

Secret `route-effect-material` содержит `config.json`, `tls.crt`, `tls.key`, `ca.crt`, `postgres-dsn`, `postgres-ca.crt`, `wal-ca.crt`, `wal-client.crt`, `wal-client.key`, `iori-target-ca.crt`, `iori-target-client.crt`, `iori-target-client.key`, `controller-bearer`, `fence-signing-seed`. В `config.json` используйте абсолютные пути под `/var/run/iori/route-effect-owner`. Для `--peer` укажите закреплённые метки внешнего контроллера. Отдельной egress NetworkPolicy разрешите подключения к приватному gRPC Iori, владельцу WAL и PostgreSQL, а при использовании имён также к DNS. Сверьте DNS SAN сервиса и SPIFFE URI с профилем клиента.

Для публикации и восстановления пула задайте `pool.workloadTargetId` и два объекта `pool.placement` и `pool.workload` с параметрами `origin`, `peerUri`, `tls`. Назначьте владельцу маршрута отдельное удостоверение для каждого чтения. Разрешите эти удостоверения у владельцев размещения и `instances` в точной области установки, аккаунта и проекта. Дополните egress NetworkPolicy адресами этих владельцев. Рендерер подключает дополнительные ключи `pool-placement-ca.crt`, `pool-placement-client.crt`, `pool-placement-client.key`, `pool-workload-ca.crt`, `pool-workload-client.crt`, `pool-workload-client.key`. Установка без `pool` обслуживает ограждение и снятие, а команды публикации требуют этого профиля. [Владелец наблюдений workload](#владелец-истории-workload-d6)

```bash
skopeo copy --preserve-digests \
  "oci:$IORI_BUNDLE/oci/iori-route-effect-owner:iori-route-effect-owner" \
  "docker://$IORI_ROUTE_EFFECT_REPOSITORY:$IORI_RELEASE_TAG"
python3 scripts/render-release-components.py route-effect-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_OWNER_NAMESPACE" --image-repository "$IORI_ROUTE_EFFECT_REPOSITORY" \
  --name "$IORI_ROUTE_EFFECT_NAME" --secret route-effect-material \
  --peer "$IORI_CONTROLLER_NAMESPACE:app=iori-controller" > route-effect-owner-k8s.json
kubectl apply -f route-effect-owner-k8s.json
kubectl -n "$IORI_OWNER_NAMESPACE" rollout status "deployment/$IORI_ROUTE_EFFECT_NAME" --timeout=2m
```

Контроллер вызывает `close-gate`, читает `measure-closed` у владельцев и выбирает общую точку целым числом миллисекунд. Точка должна быть не раньше последнего точного `closedAt` и уже наступить на часах владельца. `attest-closed` подписывает измеренный checkpoint. При новом назначении передайте полный барьер в Iori, затем тот же набор доказательств в `open-gate`. Для следующей ревизии действующего назначения используйте свежий полный набор для её пары. После потери ответа `read-open` восстанавливает состояние точной открытой пары. Для снятия маршрута после открытия вызовите `withdraw` с эпизодом, CAS-версией и стабильным ID команды, затем соберите снимок владельца и отправьте `ReportStatus`. [Контракт управления](../product/production/platform-adapters.md#управляющий-владелец-маршрута)

### Связь владельцев маршрута и Deployment

Для двухслотового профиля создайте два закреплённых Deployment с разными UID и селекторами. Внесите оба `workloads` target и `routes` target в защищённый инвентарь. Примените `contracts/workload-fence.sql` и `contracts/route-ledger.sql` из одного кандидата и используйте новые процессы владельцев. Первый журнал фиксирует неизменяемую привязку слота к маршруту. Для включения профиля используйте свежие журналы физических слотов без прежних команд.

В `rollout.slots[]` владельца маршрута укажите для каждого физического слота `targetId`, `clusterId`, `namespaceUid`, `deploymentUid`, `permitPeerUri` и `settlementOwner`. Последний содержит `origin`, `peerUri` и `tls` с собственной клиентской парой и CA. Для обоих слотов нужны отдельные клиентские роли. В каждом `iori-workload-effect-owner` заполните `rollout` с `targetId` владельца маршрута, `routeId`, `routeVersion`, `permitOwner` и `settlementPeerUri`. Внешний `targetId` workload-владельца остаётся физической целью этой записи. `rollout.permitOwner` содержит `origin`, закреплённый URI сервера и отдельную клиентскую TLS-пару. Согласуйте её SPIFFE URI с `permitPeerUri` соответствующего слота и SPIFFE URI читателя исхода с `settlementPeerUri`.

Добавьте точечных владельцев Deployment в разрешённые `--peer` управляющего Service маршрута. Разрешите egress управляющего владельца к reader Service обоих владельцев Deployment. Профили проверяют клиентские удостоверения и точный слот на каждом маршруте HTTP. Обновите файлы доверия в защищённых томах обоих владельцев. Контроллер регистрирует слоты через `enable-rollout` после открытия ограждения. Для выбора слота и восстановления после рестарта он вызывает `read-rollout` с текущей парой. Слот с `accepting=false` и `inFlight="0"` завершил трафик на момент чтения. Контроллер резервирует точную команду и эпоху через `reserve-slot`, выполняет запись через `execute` и подтверждает исход через `settle-slot`. [Контракт ограждения](../product/production/platform-adapters.md#ограждение-двух-слотов-https)

### Первичная публикация HTTPS-пула контроллером

Для базовой политики добавьте `routedBootstrap` внутрь записи нужного Environment в `environments`. Подготовьте два физических слота по инструкции выше и [наблюдателя двухслотовой выкладки](#наблюдатель-двухслотовой-выкладки) для выбранного слота. Владельцы обоих Deployment и владелец маршрута входят в полную группу `owners` со своими ключами доказательств. Для двух физических слотов опустите `workloadComponentId`.

| Поля `routedBootstrap` | Что указать |
|---|---|
| `componentId`, `routeId`, `routeVersion` | Компонент `web` и точные `route.id` и `route.version` из декларации. |
| `routeTargetId` | Цель `kind: routes` из `owners`. |
| `slots` | Ровно две записи `targetId`, `clusterId`, `namespaceUid`, `deploymentUid` из профиля маршрута. Каждый `targetId` соответствует отдельному владельцу `kind: workloads` из `owners`. |
| `bootstrapTargetId` | `targetId` слота, который будет применён и начнёт принимать запросы. |
| `sampler` | `origin`, `peerUri` и `tls` в формате `iori.connection`. Закрепите серверное и клиентское SPIFFE-удостоверения и origin отдельно от Iori и каждого `owners[].control`. Разрешите контроллеру egress к этому сервису и внесите URI клиента в `listener.callerUri` наблюдателя. |
| `nativeSampler` | Для координации узлового наблюдения контроллером укажите `evidenceTargetId` из узлового профиля и `connection` с выделенными origin, `peerUri` и `tls`. Внесите `evidenceTargetId` в `owners` как защищённую цель `workloads`. Запустите на узле `iori-workload-readback --native-sampler-config /абсолютный/путь/native-sampler.json --native-sampler-serve`. В узловом профиле укажите `managedRoute`, `listener.listen` с mTLS и `listener.callerUri` клиента. |
| `successor` | Для подготовки следующей ревизии укажите `targetId` второго слота и его `sampler` и `nativeSampler` в формате `iori.connection`. Закрепите отдельные origin и серверные и клиентские SPIFFE-удостоверения. Оба узловых профиля используют `routedBootstrap.nativeSampler.evidenceTargetId` и закрепляют каждый свой физический слот. |
| `status` | Для подачи статуса действующего HTTPS-слота используйте `nativeSampler`. Задайте `endpoint` с точным публичным HTTPS URL, `capture` для [сборщика HTTPS](#владелец-снимков-действующего-маршрута-d6), `readback` для исходного слота и `successorReadback` для настроенного второго слота. У каждого соединения свой origin и mTLS-профиль в формате `iori.connection`. |

С `nativeSampler` контроллер открывает окна у наблюдателя слота и на узле. Он выбирает общую целую миллисекунду и завершает узловое наблюдение первым. Наблюдатель слота требует точный ID опубликованного узлового снимка на той же миллисекунде и привязывает его к применённому Deployment. Контроллер сверяет два разных ID снимков и полное совпадение UID Ready Pod перед записью команды публикации. При отсутствии общего окна или расхождении наблюдений новая команда не записывается. Для профиля с отдельным координатором достаточно `sampler`, когда его узловой наблюдатель публикует данные для того же слота и выбранной точки.

Используйте свежий маршрут с версией edge `1` и два слота без истории команд. Контроллер перечитывает открытое состояние всех владельцев. Команда `enable-rollout-checked` передаёт точную версию маршрута и обе физические идентичности в защищённый `/v2/control`. Владелец сравнивает их со своим профилем перед регистрацией слотов. Для выбранного слота он сохраняет точную команду перед резервированием и ждёт независимого подтверждения её применения. После получения полного числа подтверждённых Ready Pod он сохраняет ID снимка, время, точный набор UID и команду публикации. Подтверждение требует edge `2`, ID этой команды и наблюдаемое принятие запросов применённым слотом.

Сохраняйте тот же `stateDirectory` при перезапуске. В пределах окна наблюдения контроллер может повторить запрос публикации с исходными параметрами. После истечения окна он передаёт те же параметры и их отпечаток через `resolve-publish-pool` по защищённому `/v2/control`. Квитанция `applied` требует нового чтения действующего пула. Квитанцию `expired-unapplied` владелец выдаёт после фиксации ключа команды в журнале и подтверждения WAL. Она закрывает этот ключ для отложенной записи и позволяет контроллеру сохранить исход в `stateDirectory`, затем запросить свежий снимок с новым ID команды. При таймауте или отказе проверок контроллер сохраняет исходный снимок. Последующую смену слота, снятие маршрута и отчёт о готовности выполняют отдельные протоколы.

С `successor` контроллер читает принимающий слот у владельца маршрута и готовит новую пару назначения и ревизии на другом закреплённом Deployment. Он ждёт завершения ранее допущенных запросов этого слота, сохраняет команду и исходную эпоху в `stateDirectory`, затем подтверждает применение или остановку через независимых владельцев workload и маршрута. После применения контроллер собирает полный набор Ready-реплик у обоих наблюдателей целевого слота и перечитывает обслуживающий пул и текущую версию edge. Перед защищённым CAS он сохраняет ID снимка, набор UID, ожидаемую версию edge и ключ публикации. Прежний слот принимает новые запросы до смены пула и затем завершает уже принятые запросы. При потере ответа контроллер восстанавливает исход того же ключа через владельца маршрута. Подтверждение HTTPS и новый статус проверяются по принимающему слоту после публикации.

Если поколение или ревизия сменились до получения квитанции, контроллер разрешает точный прежний ключ через `resolve-prior-publish-pool` под текущим открытым ограждением. Владелец проверяет исходный отпечаток и подтверждает историю WAL под блокировкой маршрута. Исход `fenced-unapplied` означает, что исходный CAS не состоялся и исключён новым ограждением. Полученный результат сохраняется отдельно от текущей готовности.

Перед обновлением примените `contracts/route-ledger.sql` из того же кандидата. Контракт добавляет `expired_unapplied_at` в `iori_route.commands` и допускает `NULL` в `edge_version` для исхода `expired-unapplied`. Существующие квитанции сохраняют версии edge. Писатели и читатели журнала проверяют схему при подключении. Сохраняйте ключи закрытых команд при восстановлении базы или обновлении владельцев.

При использовании `status` направьте каждый readback в конечный журнал своего слота. Настроенный в API читатель `instances` должен находить подтверждённые снимки обоих слотов для области и цели `nativeSampler.evidenceTargetId`. Контроллер выбирает наблюдателя и readback по слоту, который владелец маршрута видит принимающим трафик для текущего назначения и ревизии. До и после наблюдения контроллер сверяет версию edge, команду пула и эпоху применённого слота. Сквозной отчёт связывает исходный узловой снимок, закреплённый workload, HTTPS-пробу и подтверждённые Job на общей миллисекунде. API перепроверяет эти сведения при обработке `ReportStatus`.

Включите `status` до открытия ограждения нового поколения, чтобы контроллер создал журнал последовательности. При повторном запуске используйте тот же `stateDirectory`. После потери журнала действующего поколения восстановите его из штатной копии или выдайте новое назначение.

### Узловой снимок одного Deployment

Запустите Linux-бинарник `iori-workload-readback --native-sampler-config /абсолютный/путь/native-sampler.json` на узле с закреплённым runtime guard. Профиль `version: 1` содержит `installationId`, `workloadOwnerId`, `slotTargetId`, `evidenceTargetId` и `timeout` до `3s` на зависимость. Скопируйте `slot` и `render` из профиля физического Deployment. Требуются утверждённый `runtimeClassName` и `readOnlyRootFilesystem: true`. Для web со штатным управляемым маршрутом явно закрепите `managedRoute.targetId`, `routeId` и `routeVersion`.

Укажите согласованные с физическим слотом `registry`, `controller`, `kubernetes`, `planOwner` и `profileAuthority`. Kubernetes-чтение и проверка профиля закрепляют origin одного кластера. Для прямой доставки используйте `profileAuthority.directProjection` с отдельным удостоверением проекции и оставьте `render.vaultAgentImage` и `render.vaultAddress` пустыми. Для лабораторного рендера Injector `profileAuthority.vault.origin` совпадает с `render.vaultAddress`. Оба обращения используют корневой Vault namespace. У чтения цели контроллера своё удостоверение. У `publisher` отдельный origin и клиентская TLS-пара с полномочием публикации в журнал группы `evidenceTargetId`. `runtime` указывает локальный Unix-сокет containerd, `nodeName`, точный `peerUid`, защищённый файл области guard, `birthOwner` с mTLS, `launcherSha256` и `applications` с SHA-256 исполняемого файла для каждой разрешённой прямой ссылки OCI по digest.

Если `profileAuthority.planOwner` указывает на упакованный `iori-workload-plan-owner`, установите `profileAuthority.orderedProfileRead: true`. Упорядоченный запрос связывает начальное ограждение с чтением плана в одном пакете. Владелец плана повторно проверяет ограждение после чтения материала, а узловой наблюдатель сверяет его ещё раз после проверки живого профиля. Внешний владелец может обслуживать этот режим при поддержке [того же контракта упорядоченного чтения](../product/production/platform-adapters.md#формат-закрытого-интерфейса).

Настройте kube-apiserver на Metadata-only аудит создания Pod в выделенном активном журнале. В `audit` укажите абсолютный `path`, точное имя финального validating webhook `webhookName` и полный Kubernetes username создателя `podCreator`. Файл должен быть обычным, с одной жёсткой ссылкой, владельцем root или UID наблюдателя и правами `0400`, `0440`, `0600` или `0640`. Каталоги защищены от подмены. Владелец журнала дописывает записи в конец активного файла. Наблюдатель проверяет полный префикс до границы снимка в пределах 32 МиБ. Если журнал за это время вырос, наблюдатель заново проверяет хеш этого префикса. Изменение префикса, незавершённая строка на границе, подмена файла, потеря записи при ротации и неоднозначное подтверждение завершают попытку отказом.

Укажите `podResourceVersions: "native-etcd-monotonic"` для квалифицированной установки с одним монотонным доменом ревизий встроенного Pod API в etcd. Дайте выделенному читателю `watch` на `pods` в namespace аккаунта в дополнение к его праву `list`. Ведите LIST и WATCH через один закреплённый origin API в общий домен etcd. Используйте тот же namespace и селектор. Перед восстановлением или переключением на другой домен остановите издателей и закройте незавершённые окна. Возобновляйте публикацию после проверки монотонности и закрытия прежних свидетельств для новых отчётов. Если поле опущено, наблюдатель требует совпадения `resourceVersion` двух полных LIST. [Встроенный versioner kube-apiserver](https://github.com/kubernetes/kubernetes/blob/v1.34.13/staging/src/k8s.io/apiserver/pkg/storage/api_object_versioner.go#L25-L85) · [Версии в Kubernetes 1.34](https://v1-34.docs.kubernetes.io/docs/reference/using-api/api-concepts/#resource-versions) · [Восстановление etcd](https://etcd.io/docs/v3.6/op-guide/recovery/#restoring-with-revision-bump)

Команда печатает квитанцию с `snapshotId`, `observedAt` и `instanceIds` после подтверждения публикации. `instanceIds` содержит точное множество подтверждённых Ready-экземпляров. Оба чтения проверяют полный состав выбранных Pod, включая явно неготовые. Число незавершённых Pod совпадает с числом реплик в декларации. Используйте эту точку для соответствующего `ReportStatus`. Смена узла, состава выборки, UID, версии, готовности Pod или попытки процесса завершает окно отказом. В режиме `native-etcd-monotonic` при разрыве до восьми ревизий включительно наблюдатель перечитывает полную выборку на каждой точной ревизии. Для большего разрыва наблюдатель перечитывает исходную выборку и открывает WATCH метаданных Pod всего namespace. Поток начинается с точной первой версии. Подтверждение требует `BOOKMARK`, покрывающего вторую версию, либо события Pod вне выборки со строго большей версией. Событие с UID исходной выборки или подходящими метками до подтверждения закрывает окно. Метаданные посторонних Pod не попадают в снимок или журнал. При недоступной истории окно завершается отказом. Для отчёта о маршруте из двух слотов требуется отдельная совместная точка с сетевой пробой. [Конфигурация узлового наблюдателя](../../internal/apiconfig/native_workload_sampler_linux.go) · [Наблюдатель двухслотовой выкладки](#наблюдатель-двухслотовой-выкладки)

Для общей точки используйте `--native-sampler-config PATH --native-sampler-window` через доверенный узловой запуск. Закрепите команду, профиль и UID наблюдателя. Передайте координатору только приватные потоки stdin и stdout процесса. Наблюдатель записывает одну JSON-строку с `notBefore`, `expiresAt` и координатами установки, слота, компонента, назначения и ревизии. Координатор сверяет эти поля с действующей парой. Откройте нативное окно перед окном слота. Выберите уже наступившую миллисекунду внутри обоих окон и интервала маршрута. Она должна наступить не раньше времени завершения HTTPS-пробы. Запишите её одной строкой `YYYY-MM-DDTHH:MM:SS.mmmZ` и закройте stdin. Дождитесь квитанции нативного снимка, затем завершите окно слота в ту же точку. Окно одноразовое и действует до 15 секунд. При недоступности или истечении любого окна откройте оба заново. [Режим узлового наблюдателя](../../cmd/iori-workload-readback/native_window_linux.go)

### Наблюдатель двухслотовой выкладки

Установите по одному наблюдателю для каждого физического Deployment. Рендер `routed-workload-sampler` запускает образ `iori-workload-readback` из того же пакета с `--sampler-config`. В `sampler.json` укажите `version: 1`, `timeout` до `3s`, `installationId`, `workloadOwnerId`, `slotTargetId`, `routeTargetId`, `routeId` и `routeVersion`. Перенесите `slot` из конфигурации соответствующего писателя Deployment. Поле `evidenceTargetId` должно совпадать с `pool.workloadTargetId` владельца маршрута. Профиль на этой цели должен подтверждать тот же действующий план, который применён к выбранному Deployment.

В `listener` укажите `listen` с адресом `:8443`, серверной парой и клиентским CA и `callerUri` контроллера. Для `routeOwner`, `planOwner`, `runtimeReader` и `publisher` задайте по отдельному `origin`, `peerUri` и клиентской паре `tls`. У каждого канала свой SPIFFE URI. URI клиентской пары `routeOwner` внесите в `observerPeerUri` соответствующего слота маршрута. Добавьте Pod наблюдателя в разрешённые `--peer` Service владельца маршрута. `planOwner` читает утверждённый план физического слота, `runtimeReader` — историю независимого владельца фактического исполнения. `publisher` пишет только в конечный журнал свидетельств, который читают Iori и владелец маршрута. Источник runtime использует отдельный журнал. Его снимок должен покрывать точку запроса и содержать факты OCI и версий привязок, полученные на исполняющем узле.

Каждый слушатель `iori-workload-readback` закрепляет один `callerUri`. Разверните отдельные профили читателя Iori и читателя маршрута с разными `--name`, Secret и клиентскими URI над одной конечной базой. Для двух разных удостоверений наблюдателей так же выделите разные профили публикации. Один процесс readback может обслуживать пару из одного читателя и одного наблюдателя.

Для `kubernetes.origin` и `kubernetes.caFile` закрепите API фактического кластера. Укажите `kubernetes.tokenFile` как `/var/run/iori/workload-readback/kubernetes-token`. Выдайте выделенному ServiceAccount точечный `get` на Namespace, ServiceAccount приложения и Deployment. В namespace приложения дайте `list` на ReplicaSet и Pod. Наблюдатель выбирает оба списка по закреплённому селектору. Политика записи площадки должна защищать этот селектор и ссылки владельцев от подмены.

```bash
python3 scripts/render-release-components.py routed-workload-sampler \
  --release "$IORI_BUNDLE/release.json" --namespace "$IORI_OWNER_NAMESPACE" \
  --image-repository "$IORI_WORKLOAD_READBACK_REPOSITORY" \
  --name "$IORI_SAMPLER_NAME" --secret "$IORI_SAMPLER_SECRET" \
  --service-account "$IORI_SAMPLER_SA" --kubernetes-token-audience "$KUBERNETES_AUDIENCE" \
  --peer "$IORI_CONTROLLER_NAMESPACE:app=iori-controller" > routed-workload-sampler.json
kubectl apply -f routed-workload-sampler.json
```

Secret содержит `sampler.json` и указанные в нём TLS-файлы. Разрешите egress наблюдателя к Kubernetes API, четырём владельцам и DNS установки. Штатный рендер разрешает вход только от указанных контроллеров и закрывает исходящий трафик до подключения сетевых правил площадки.

После потери ответа на применение Deployment передайте в `recover` прежний `commandId`, `changeDigest` и ту же пару поколения и ревизии. Владелец workload читает исход команды на закреплённом Deployment. Для незавершённой записи он подтверждает то же резервирование слота у владельца маршрута и сверяет допуск перед сохранением результата. Повторная отправка PATCH из `recover` исключена. Пока исход неопределён, следующий шаг переключения остаётся закрытым. [Восстановление команды](../../internal/workloadfence/command.go)

После `settle-slot` контроллер вызывает `POST /v1/rollout/slot:sample` по TLS 1.3 с mTLS. Запрос содержит `version: 1`, `scope` маршрута из профиля установки, `fence`, физический `targetId` Deployment, полный `protectedTargets` и число `replicas`. В `scope.targetId` передайте цель маршрута. В `fence` перенесите поля `slot.edit.pair` и `slot.edit.controllerId` из подтверждённого слота. Ответ возвращает `observedAt`, `instanceIds` и `snapshotId` сохранённого снимка. Наблюдатель проверяет весь текущий состав Pod закреплённых Deployment и ReplicaSet, а `instanceIds` содержит только подтверждённые Ready UID. Перед первичной публикацией, переключением и восстановлением маршрута дождитесь полного числа Ready из декларации. Для сужения действующего пула используйте подтверждённое строгое Ready-подмножество той же применённой эпохи. После изменения версии пула начните новый согласованный захват для `ReportStatus`. Передайте `observedAt` и `instanceIds` в выборку `publish-pool` в течение пяти секунд от измерения. Для владельца маршрута с включённым `pool` установите `timeout` до `3s`. Для `ReportStatus` после переключения нужен отдельный согласованный захват, в котором точка workload наступает после конца HTTPS-пробы и входит в интервал снимка действующего маршрута. [Ограждение двух слотов](../product/production/platform-adapters.md#ограждение-двух-слотов-https) · [Клиент контроллера](../../internal/rolloutbridge/sample.go)

Для этого захвата передайте `action=begin` с теми же полями на слушатель выбранного слота. Он вернёт `windowId`, `notBefore` и `expiresAt`. Затем запросите свежий снимок у владельца действующего маршрута с новым ID захвата. Выберите первую целую миллисекунду UTC с учётом нижней границы окна, начала интервала маршрута и времени завершения HTTPS-пробы. Точка должна входить в интервал маршрута и предшествовать `expiresAt`. Когда она наступит, вызовите `action=finish` с теми же полями, `windowId` и `observedAt`. Владелец слота подтверждает эту точку через `runtimeReader` и публикует её в журнале. Сверьте каждую принимающую цель с подтверждённым Ready UID на эту точку. Подтверждённый набор Ready может включать дополнительные реплики. Полное число Ready проверяется независимо от количества принимающих целей. Передайте полный снимок маршрута, включая цели с незавершёнными запросами. Обе фазы обращаются к одному экземпляру наблюдателя. После истечения 15 секунд, перезапуска, потери окна или отказа любой проверки начните новый захват. [Окно наблюдения](../../internal/rolloutsampler/window.go) · [Владелец действующего маршрута](#владелец-снимков-действующего-маршрута-d6)

Зафиксируйте общие `clusterId` и `namespaceUid` для публикации пула и наблюдения его Deployment. Координатор сверяет множества Pod UID, а `ReportStatus` перечитывает владельцев и сравнивает полную идентичность принимающего backend. При приёмке измерьте согласованность часов узлов, PostgreSQL и владельцев HTTPS и runtime на границах интервалов. Сравнение отметок UTC опирается на эту шкалу времени. [Проверка идентичности в отчёте](../../internal/statusevidence/route.go)

### Владелец снимков действующего маршрута D6

Примените `contracts/route-ledger.sql` из кандидата в базе журнала маршрута. До установки профиля подготовьте две NOLOGIN-группы `iori_route_active_reader` и `iori_route_active_collector` и отдельные наследующие логины. Дайте обеим группам `EXECUTE` на `pg_catalog.pg_control_system()` для контроля WAL. Свяжите логины с точным `scope` в `iori_route.snapshot_access`, у логина сборщика заполните `controller_id`. Логины работают через ограниченные функции, которые проверяют область и назначение. [Структура области и SQL-профилей](#владелец-снимков-снятого-маршрута-d6)

Используйте образ `iori-retired-route-owner` из того же пакета, отдельный Secret и имя ресурса `iori-active-route-owner` в команде рендера `retired-route-owner --name iori-active-route-owner`. В `config.json` добавьте `active.componentId` и `active.endpoint` с точным HTTPS URL пробы. Для эталонного RouteEdge URL использует стандартный HTTPS-порт 443. Для профиля со сбором задайте `active.probeCaFile` по пути к проецируемому `probe-ca.crt` и отдельный `captureDatabase`. Дайте сборщику сетевой путь к точному обычному HTTPS endpoint, обоим профилям — к PostgreSQL и владельцу WAL. Удостоверения чтения, сборщика и WAL проверяются раздельно. Iori читает `kind=route` через штатный `/v1/readback`. [Контракт снимка](../product/production/platform-adapters.md#снимок-действующего-https-маршрута)

### Портал браузерного входа

`iori-portal` обслуживает одну пару origin портала и Iori API. Закрепите его версию вместе с API и CLI. До создания confidential-клиента настройте на стороне Kaname единственную аудиторию Iori. Создайте клиент с точным callback `https://portal.example.org/cli/v1/oauth/callback`, проверьте опубликованные `client_id`, issuer и аудиторию Iori. Для первого входа нужен браузерный маршрут `/login?returnTo=…` на origin издателя, который после входа возвращает браузер к `/iam/v1/authorize` того же origin. Закреплённый Kaname предоставляет JSON API входа и OAuth, а браузерный маршрут предоставляет владелец установки Kaname. Прогон v14 использовал форму Kachō. Для отдельной поставки владелец Kaname публикует вход на origin издателя и предъявляет сквозное подтверждение регистрации, приглашения и восстановления сессии. Защищённый слушатель входа остаётся за краем Kaname, включая проверку его mTLS-идентичности. Настройте защищённый путь к интроспекции и отдельный read-only путь к `IsRevoked`. Держите секрет OAuth-клиента в защищённом файле портала. [Каналы Kaname](../product/production/integration-contracts.md#d1d2-kaname-доверенный-край-и-регистрация) · [Слушатель входа Kaname](https://github.com/PRO-Robotech/kaname/blob/979a77fc8f713938e019e0b34ee5e5b16e853ab3/docs/content/api/auth-lane.mdx#кто-вправе-звать--ровно-край-и-это-судится-до-тела-запроса) · [Договор CLI](cli.md#http-контракт-портального-моста)

Для чтения переданной ревизии `iori-portal` обслуживает `/environments/<environmentId>/revisions/<revision>` на том же origin. Портал проверяет текущую сессию Kaname при каждом чтении и обращается к настроенному `apiOrigin` с удостоверением получателя. Для указанного в пакете контейнерного образа положите доверенный PEM-набор CA издателя сертификата API в ключ `api-ca.pem` Secret `iori-portal-material` и укажите `apiCaFile` со значением `/var/run/iori/portal/api-ca.pem`. При запуске бинаря на хосте без `apiCaFile` используются системные корни. Портал запрашивает самый низкий уровень из `allowedAcrs` для ссылки. Если список пуст, применяется профиль входа Kaname. [Передача проверки ревизии](../product/production/release-design.md#передача-проверки-ревизии)

```json
{
  "version": 1,
  "origin": "https://portal.example.org",
  "apiOrigin": "https://iori.example.org",
  "apiCaFile": "/var/run/iori/portal/api-ca.pem",
  "allowedAcrs": ["1", "2", "3"],
  "https": {
    "address": "0.0.0.0:8443",
    "certificateFile": "/etc/iori/portal.pem",
    "keyFile": "/run/iori/portal.key"
  },
  "kaname": {
    "origin": "https://kaname.example.org",
    "issuer": "https://kaname.example.org",
    "audience": "https://iori.example.org",
    "clientId": "uoc_iori_portal",
    "clientSecretFile": "/run/iori/oauth-client-secret",
    "oauthCaFile": "/etc/iori/kaname-public-ca.pem",
    "keys": [{"id": "kaname-signing-key", "algorithm": "EdDSA", "pemFile": "/etc/iori/kaname-signing.pub"}],
    "introspectionUrl": "https://kaname-internal.example.org/internal/tokens/introspect",
    "iamAddress": "kaname-internal.example.org:9443",
    "inspectionTls": {
      "certificateFile": "/etc/iori/inspection.pem",
      "keyFile": "/run/iori/inspection.key",
      "caFile": "/etc/iori/kaname-internal-ca.pem"
    },
    "sessionRevocation": {
      "address": "kaname-revocation.example.org:9443",
      "tls": {
        "certificateFile": "/etc/iori/revocation-client.pem",
        "keyFile": "/run/iori/revocation-client.key",
        "caFile": "/etc/iori/revocation-ca.pem"
      }
    },
    "timeout": "5s"
  }
}
```

```bash
GOWORK=off go build -buildvcs=false -mod=readonly -trimpath -o iori-portal ./cmd/iori-portal
./iori-portal --config /etc/iori/portal.json
```

Трафик до процесса идёт по TLS с исходным `Host`. Исключите OAuth callback query, cookie, authorization-заголовки и тела обмена из журналов ingress и трассировок. Первый профиль запускает одну реплику с временными сессиями в памяти. Перезапуск завершает незаконченные церемонии, пользователь начинает вход заново. Лимиты создания сессий учитывают IP прямого соединения, поэтому на установке с общим прокси проверьте суммарную квоту. Сроки и границы хранилища проверяйте вместе с задержками и нагрузкой на выбранной схеме. [Загрузчик портала](../../internal/apiconfig/portal.go)

### Владелец проекции ACL Vault

При использовании Vault Enterprise 2.2+ настройте OAuth Resource Server, Identity и Agent Registry для `protected-oauth`. Закрепите issuer, JWKS, аудиторию, разрешённые алгоритмы и соответствие типизированного субъекта Kaname конкретному Vault entity ID. При первичной настройке прикрепите к entity его единственную управляемую политику. Имя политики выводится из `installationId`, `profileDigest` и `subjectId`. Проверьте, что эта политика назначена только закреплённому entity в данном namespace. Издатель токенов и источник IAM остаются в Kaname. [Контракт Vault](../product/production/vault-contract.md#роли-и-удостоверения) · [Профиль OAuth Resource Server](https://developer.hashicorp.com/vault/api-docs/system/config-oauth-resource-server) · [Вывод имени политики](../../internal/vaultprojection/projection.go)

Для стендовой установки с OpenBao 2.7.3 задайте `vault.openBao` у владельца проекции. Закрепите `authMount`, `role`, `mountAccessor`, `namespaceId`, `issuer`, `jwksUrl`, `audiences`, `supportedAlgorithms` и `tokenTtlSeconds`. `jwksCaPem` задаёт точное значение доверенного сертификата из конфигурации JWT mount. У `vault.profile` остаётся пустое значение. В `vault.openBao` защищённых маршрутов пользователя и workload укажите те же `authMount` и `role`. В конфигурациях маршрутов и владельцев проекции укажите одинаковый `vault.openBao.revisionDigest` с SHA-256 утверждённой редакции установки. Общий `profileDigest` вычисляется из точных origin, namespace, JWT mount, роли и редакции по команде ниже. Укажите одинаковый результат в API, маршрутах, владельце проекции и планах доставки. Маршруты и владелец проекции сверяют вычисленный digest при запуске. При смене бэкенда или редакции подтвердите начальную проекцию перед открытием запросов. [JWT mount и роли OpenBao](https://openbao.org/docs/api/auth/jwt/) · [Настройки маршрута](../../internal/apiconfig/vault_route.go)

```bash
profile_sha=$(printf '%s\0%s\0%s\0%s\0%s\0%s' \
  iori-openbao-profile-v1 "$BAO_ORIGIN" "$BAO_NAMESPACE" "$BAO_AUTH_MOUNT" "$BAO_ROLE" \
  "$BAO_REVISION_DIGEST" | sha256sum)
printf 'sha256:%s\n' "${profile_sha%% *}"
```

Выделенный JWT mount OpenBao использует чувствительные к регистру aliases. Установщик заранее связывает исходный `sub` Kaname с указанным entity из `subjectEntityIds` через закреплённый accessor. Роль `jwt` выбирает `sub` и ожидаемые аудитории. Задайте одинаковые короткие `token_ttl` и `token_explicit_max_ttl`, отключите `default` и оставьте политики роли пустыми. Управляемую политику закрепите на entity. Для проверки нативного профиля `profileReadTokenFile` даёт только `read` на три точных пути: `sys/mounts/auth/<authMount>`, `auth/<authMount>/config` и `auth/<authMount>/role/<role>`. Храните токены проекции отдельно от защищённых маршрутов и закройте нативный OpenBao KV и auth для клиентских сетей. Проверяйте аудит с HMAC и исключайте полные запросы inline-аутентификации из логов оболочек и прокси. [OpenBao API для mounts](https://openbao.org/docs/api/system/mounts/) · [Устройства аудита OpenBao](https://openbao.org/docs/audit/)

Примените `contracts/vault-projection-journal.sql` к выделенной БД. Предварительно создайте группы `iori_vault_projection_runtime` и `iori_vault_projection_reader` без LOGIN и административных привилегий. Используйте отдельные LOGIN для записи и чтения и предоставьте им только соответствующую группу. Дайте обеим группам `EXECUTE` на `pg_catalog.pg_control_system()` для сверки физического WAL. Выделите владельцу проекции собственные mTLS-удостоверения чтения кандидатов и доступа к WAL. Оба процесса читают один журнал, а WAL-сервис подтверждает запись на авторитетной границе установки. [Роли и журнал PostgreSQL](../../deploy/postgresql/20261207030000_vault_projection_journal.sql)

Откройте приватный слушатель Iori `/v1/read-vault-projection-candidate` двум точным mTLS-идентичностям владельца. Настройте `vaultProjectionAuthority.listen`, `callerUris`, `projects`, `timeout` и выделенный `kaname` peer для штатного IAM Check. Kubernetes-рендер с `--projection-authority-peer NAMESPACE:LABEL=VALUE` публикует порт `11443` только для указанных Pod. Слушатель проверяет установленный проект, действующее решение Kaname и точное WAL-подтверждённое состояние ресурса или намерения. Слушатель доказательств `/v1/read-back-projection` открывается API Iori и защищённому маршруту Vault с их отдельными удостоверениями. В `roleOwner.owner` закрепите его origin и SPIFFE URI. Публичный KV-трафик проходит через защищённый маршрут. [Настройки API](api.md#прямой-профиль-vault)

Конфигурации владельца содержат `version`, `installationId`, `timeout`, `database`, `wal` и `vault`. Провижионеру и читателю доказательств CRUD также нужен `candidateAuthority`. В блоке `vault` укажите `origin` активного узла первичного кластера, `namespace`, `kvMount`, `caFile`, `profileDigest`, `subjectEntityIds`, `metadataTokenFile` и `profileReadTokenFile`. На Vault Enterprise добавьте `profile` и выделите отдельное удостоверение с `read` и `sudo` на одном точном пути `sys/config/oauth-resource-server/<name>`. Metadata token читателя открывает чтение управляемых ACL и Identity, а на Vault Enterprise дополнительно сведения Agent Registry. Metadata token писателя дополнительно меняет только названные управляемые политики. Обоим процессам выдаются только права на метаданные. Прикладное чтение и запись KV происходят под исходным access token Kaname. [Загрузчик установки](../../internal/apiconfig/vault_projection_owner.go) · [Нативный API политики](https://developer.hashicorp.com/vault/api-docs/system/policies)

В конфигурации доказательств заполните `proof.listen`, `proof.audience`, `proof.callers` и `proof.signingKey`. В конфигурации провижионера заполните `catalogFile`. Каталог версии `1` перечисляет каждый установленный `subjectId` с массивом `candidates`. Каждая запись указывает точную область, версию ресурса, RPC, назначение проверки, субъекта, OAuth-клиент и ID намерения для мутации. Каждое право заново подтверждается в Iori и Kaname. [Каталог кандидатов](../../internal/vaultprojection/catalog.go)

Чтобы вывести субъект из проекции и снять все его управляемые правила, задайте `candidates: []`, уберите его `pendingEnrollments`, `publishedEnrollments`, `projectEnrollments` и записи `workloads` из конфигурации провижионера. Сохраните запись субъекта в каталоге и соответствие в `subjectEntityIds` до применения и повторного чтения пустой политики Vault. Обычный отзыв прикладного права начинается в Kaname. Защищённый маршрут применяет это решение на следующем запросе, а провижионер удаляет производное правило при очередной сверке. [Порядок отзыва](../product/production/vault-contract.md#роли-и-удостоверения) · [Источники правил workload](../../internal/vaultprojection/workload.go)

Для новых мутаций укажите SPIFFE URI провижионера в `vaultProjectionAuthority.reconcilerUris`. URI должен входить в `callerUris`. Удостоверение процесса доказательств оставьте в `callerUris`. В `vaultProjectionAuthority.pendingEnrollments` перечислите разрешённые сочетания `accountId`, `projectId`, `applicationId`, `environmentId`, типизированного `subjectId` и `primaryClientId` из таблицы `clientBindings`. Продублируйте каждую нужную область в `pendingEnrollments` соответствующего субъекта каталога. Для субъекта с одними динамическими намерениями задайте `candidates: []`. [Настройка Iori](../../internal/apiconfig/vault_projection_authority.go) · [Схема области](../../internal/vaultgrant/projection_pending.go)

Приватный `POST /v1/read-vault-pending-projection-candidates` подтверждает в WAL весь набор для одной установленной области и возвращает пары `write` и `recover` для текущих `PENDING`-намерений. Предел одной подборки составляет 256 намерений. Переполнение и сбой зависимости останавливают применение для этого субъекта. Провижионер сверяет каждый полученный кандидат через точное чтение Iori и штатный IAM Check. После завершения или закрытия намерения следующий полный проход убирает его правила. [Чтение PostgreSQL](../../internal/store/vault_projection_pending.go) · [Протокол обнаружения](../../internal/vaultgrant/projection_pending_http.go)

Для чтения значений и проверки ссылок добавьте `vaultProjectionAuthority.publishedEnrollments`. Каждый элемент указывает область в `scope` и точный SPIFFE URI провижионера в `callerUri` из списка `reconcilerUris`. В `publishedEnrollments` соответствующего субъекта каталога укажите саму область. Приватный `POST /v1/read-vault-published-projection-candidates` читает до 128 версий за страницу в одной эпохе Environment. Провижионер заново проверяет точные права и применяет политику после получения всех страниц. При смене эпохи проход прекращается, а следующая сверка начинает чтение с первой страницы. [Снимок PostgreSQL](../../internal/store/vault_projection_published.go) · [Протокол опубликованного инвентаря](../../internal/vaultgrant/projection_published_http.go)

Для автоматического обнаружения приложений и окружений в известном Project укажите в API `vaultProjectionAuthority.projectEnrollments` с элементами `{scope: {accountId, projectId, subjectId, primaryClientId}, callerUri}`. Добавьте ту же область в `subjects[].projectEnrollments` каталога провижионера и задайте `candidates: []`. Укажите Project в `vaultProjectionAuthority.projects`, а SPIFFE URI провижионера в `callerUris` и `reconcilerUris`. В `clientBindings` для первичного OAuth-клиента нужен выделенный Vault-клиент с однозначным обратным сопоставлением. Для каталога с обнаружением по Project используйте отдельную идентичность провижионера и пустые списки статических кандидатов, `pendingEnrollments` и `publishedEnrollments`. Удостоверение субъекта в OpenBao должно быть подготовлено заранее. При снятии последней области сохраните явное `vaultProjectionAuthority.projectEnrollments: []` и URI в `reconcilerUris`, пока этот сертификат допущен. При выводе удостоверения удалите его одновременно из `callerUris` и `reconcilerUris`. [Конфигурация Iori](../../internal/apiconfig/vault_projection_authority.go) · [Каталог провижионера](../../internal/vaultprojection/catalog.go)

Приватный `POST /v1/read-vault-project-environments` принимает точную область, идентификатор установки, digest профиля и уникальный ID запроса. Iori сверяет полный снимок подтверждённых App и Env в PostgreSQL с WAL и проверяет их регистрацию в Kaname по точным предкам, редакции модели и версиям ресурсов. В ответ входят ID и версии активных App и Env. Провижионер перечитывает состав Project, ожидающие намерения и эпохи опубликованных версий перед применением политики. Каждое правило проходит отдельную проверку действия субъекта в Kaname. Владелец читает до 32 локально подтверждённых окружений за страницу. Курсор продвигается по проверенным строкам PostgreSQL, включая строки с подтверждённо снятой регистрацией. Число обработанных строк, digest локального снимка и поколение WAL должны совпасть на границах прохода. Инвентарь учитывает предел модели в 50 000 окружений на Project. При неполном снимке проход завершается без применения частичной политики. Размер нативной ACL одного субъекта ограничен 256 КиБ. Защищённый маршрут продолжает проверять права в Kaname на каждом клиентском запросе. [Чтение Project](../../internal/vaultgrant/projection_project_http.go) · [Снимок PostgreSQL](../../internal/store/vault_projection_project_page.go)

В уже настроенных областях очередная сверка подхватывает новые опубликованные версии после подтверждения их регистрации в Kaname. Изменение каталога для новых версий не требуется. Для `Secret.ReadValue` проверяются опубликованные версии, для `Config.Get` со значениями — текущая, для ссылок в `ValidateSpec` и `ReplaceSpec` — точные доступные версии обоих видов. Новые субъекты и Projects текущая поставка добавляет через конфигурацию. После подключения Project его новые приложения и окружения обнаруживаются при очередной сверке. Если проекция ещё готовится, повторите запрос после очередной сверки. Для повторной отправки `ReplaceSpec` сохраните исходный ключ идемпотентности. [Операции Vault](../product/production/api-contract.md) · [Проверка кандидатов](../../internal/vaultprojection/catalog.go)

Разверните читателя и писателя из одного проверенного пакета v21. Создайте для них два разных версионированных Secret с `immutable: true` в namespace платформы. Используйте плоские имена ключей и указывайте в `config.json` абсолютные пути к файлам в `/run/iori/vault-projection-proof` и `/run/iori/vault-projection-reconcile` соответственно. Для читателя задайте `proof.listen.address` со значением `:8443`. Service слушает `443`. Политика входа разрешает трафик от Pod из списка `--peer`, а читатель проверяет их mTLS-идентичности. Укажите `--peer` для каждого клиента читателя. Vault и PostgreSQL предоставляют разные полномочия для двух процессов.

```bash
python3 scripts/render-release-components.py vault-projection-proof \
  --release "$IORI_BUNDLE/release.json" --namespace "$PLATFORM_NS" \
  --image-repository "$REGISTRY/iori-vault-projection-owner" \
  --secret "$VAULT_PROJECTION_PROOF_SECRET" \
  --peer "$PLATFORM_NS:app.kubernetes.io/name=iori-api" \
  --peer "$PLATFORM_NS:app.kubernetes.io/instance=iori-vault-route" \
  | kubectl apply -f -

python3 scripts/render-release-components.py vault-projection-reconcile \
  --release "$IORI_BUNDLE/release.json" --namespace "$PLATFORM_NS" \
  --image-repository "$REGISTRY/iori-vault-projection-owner" \
  --secret "$VAULT_PROJECTION_RECONCILE_SECRET" --attempt "$ATTEMPT" \
  | kubectl create -f -
```

Для доступа читателя и писателя к слушателю кандидатов Iori задайте `--projection-authority-peer` с селекторами `app.kubernetes.io/component=vault-projection-proof` и `app.kubernetes.io/component=vault-projection-reconcile` в namespace установки. Настройте точные mTLS-идентичности обоих процессов в конфигурации слушателя.

Внешний провижионер создаёт одноразовый Job при обновлении каталога и для очередной периодической сверки. Он выделяет каждой попытке новый `ATTEMPT` и запускает следующую только после завершения предыдущей для того же профиля. При потере ответа Kubernetes на создание найдите `iori-vault-projection-reconcile-$ATTEMPT` и продолжите наблюдение той же попытки. После подтверждённого завершения Pod и сохранения результата провижионер удаляет Job и его одноимённую NetworkPolicy. Запуски для одного профиля используют один актуальный каталог.

Во время обновления журнал помечает проекцию ожидающей. Подтверждённая ревизия появляется после чтения фактической политики и повторной проверки исходных прав. При неизвестном исходе изменения Vault ожидающая ревизия блокирует доступ и новую запись проекции. Владелец установки сначала останавливает писателя, устанавливает исход запроса на авторитетном Vault и разрешает существующую запись журнала. После этого он запускает новую сверку. [Протокол применения](../../internal/vaultprojection/journal.go)

Пока ACL для нового намерения ещё не применена, повторите исходную мутацию с тем же `Idempotency-Key` и тем же телом после очередной сверки. CLI сохраняет ключ и проверяет исходное тело в `resume`. [Повтор CLI](../../cmd/iori/vault_write.go)

#### Проекция привязок workload

Для манифеста читателя доказательств D6 передайте `--peer` с селекторами экземпляров `iori-workload-delivery-owner` и `iori-vault-workload-route`.

Добавьте точные `workloadEnrollments` в приватную конфигурацию Iori. В каждом элементе `identity` закрепляет Account, Project, Application, Environment, кластер, компонент, UID Namespace и ServiceAccount, ID и дайджест профиля, типизированного субъекта и ID OAuth-клиента. В `callerUris` запишите отдельные удостоверения провижионера и проверяющего D6 из списка разрешённых клиентов слушателя. Их `runtimeBindingAuthority` обращается к `/v1/check-workload-vault-bindings` только по mTLS. Метод читает метаданные опубликованной версии после WAL и сверяет регистрацию, ключ и штатное `v_usesecret` либо `v_useconfig` для данного ServiceAccount. [Настройки Iori](../../internal/apiconfig/vault_projection_authority.go) · [Проверка привязок](../../internal/vaultgrant/projection_workload_binding.go)

В `workloads` укажите установленную цель, профиль, IAM-клиента, источник материала и независимый `planOwner`. Для Deployment задайте `deployment.controller`, `profileOwner` и `fenceOwner`. Для Job задайте `job.controllerId` и `activeOwner`. Провижионер перечисляет все слоты данного субъекта в одной конфигурации и включает субъекта в базовый каталог. Регулярная сверка объединяет его живые разрешения для активных профилей и применяет одну политику на Vault Identity. Для каждого профиля укажите свою точную `vaultAudience`. При нескольких аудиториях укажите полный список в `vault.profile.audiences`. Каждый защищённый запрос предъявляет JWT с единственной аудиторией своего профиля. [Сведения об установке](../../internal/apiconfig/vault_projection_workload.go) · [Сверка нативного профиля](../../internal/vaultprojection/vault_metadata_identity.go)

Читатель доказательств workload закрепляет один точный слот в `workloads` и SPIFFE URI владельца доставки и защищённого маршрута в `proof.workloadCallers`. У читателя D6 есть доступ на чтение журнала, профиля Vault и ACL. `proof.signingKey`, `proof.audience`, `proof.callers` и `candidateAuthority` нужны читателю доказательств CRUD. В конфигурации владельца доставки и Vault-маршрута установите этот читатель как `projectionOwner`. Совпадение ACL, подтверждение текущего профиля и живого ограждения проверяются до и после чтения фактической политики. [Сборка доказательства](../../internal/vaultprojection/workload.go) · [Приватная точка чтения](../../internal/workloadfederation/projection_handler.go)

Для `database` укажите точные внешние KV v2 mounts в `vault.databaseKvMounts` и закрепите `databaseBindingAuthority` как отдельный HTTPS/mTLS peer владельца базы. Настройте его раздельно для провижионера и проверяющего D6. Вызов `POST /v1/read-workload-database-bindings` передаёт идентичность установленного workload, профиль и логические привязки. Владелец базы возвращает проверенный текущий допуск и физические координаты в том же Vault origin и namespace. Маршрут получает право только на `read` точного `data`-пути. Доказательство операции дополнительно закрепляет физическую версию и ключ. [Протокол владельца базы](../../internal/referencemeta/database_workload.go) · [Проверка проекции](../../internal/vaultprojection/workload_source.go)

Для каждого внешнего mount настройте отдельный экземпляр `iori-vault-workload-route`. В его `vault.kvMount` укажите внешний mount, а в `observationKvMount` — основной KV mount Iori. Владелец доставки выбирает этот маршрут по пути из утверждённого плана. При отсутствии авторитетного подтверждения привязки или живого проверяющего защищённый профиль закрывает доставку. Живую приёмку проведите для Deployment и Job, включая смену или отзыв разрешения у владельца базы и несовпадение версии. [Конфигурация Vault-маршрута](../../internal/apiconfig/vault_workload_route_linux.go) · [Контракт владельцев](../product/production/platform-adapters.md#публикация-утверждённого-плана-workload)

### Закрыть зависшее намерение Vault

В конфигурации API задайте блок `maintenance` с отдельным адресом, серверной TLS-парой и CA операторских сертификатов. Слушатель требует mTLS и обслуживает только `POST /v1/vault-intents:close`. Публикуйте этот адрес в сети обслуживания. В `bindings` укажите точный URI операторского сертификата и пару субъекта и клиента Kaname. Для действия требуется действующий access token Iori этого субъекта с правом `v_closevaultintent` на целевом Environment. [Контракт закрытия](../product/production/vault-contract.md#закрытие-неопределённой-записи)

```json
{
  "maintenance": {
    "listen": {
      "address": "0.0.0.0:9444",
      "certificateFile": "/run/iori/maintenance/server.pem",
      "keyFile": "/run/iori/maintenance/server.key",
      "clientCAFile": "/run/iori/maintenance/operators-ca.pem"
    },
    "bindings": [{
      "callerUri": "spiffe://platform.example/operators/vault-maintenance/alice",
      "subjectId": "user:operator-id",
      "clientId": "operator-client-id"
    }]
  }
}
```

Запустите команду из закрытого контура. Передайте путь к актуальному access token исходного оператора и защищённый файл его закрытого ключа. `--peer-uri` содержит точный URI из сертификата отдельного слушателя.

```bash
"$IORI_BUNDLE/bin/iori" admin vault-intent close \
  --env "$ENVIRONMENT_ID" --intent "$INTENT_ID" --reason incident_stop \
  --ticket "$INCIDENT_ID" --idempotency-key "$CLOSE_KEY" \
  --api-url "$MAINTENANCE_ORIGIN" --peer-uri "$MAINTENANCE_PEER_URI" \
  --ca-file "$MAINTENANCE_CA" --client-cert-file "$OPERATOR_CERT" \
  --client-key-file "$OPERATOR_KEY" --token-file "$OPERATOR_TOKEN_FILE"
```

Сохраните команду с тем же ключом и квитанцию для расследования. При неопределённом исходе выполните точный повтор с теми же аргументами под действующим допуском. Проверьте `auditId` в `EnvironmentService.ListAuditEvents`.

### Подготовить внешний журнал Job

Начиная с v12 пакет включает `iori-job-effect-owner`, `contracts/job-ledger.sql` и `contracts/job-outcomes.sql`. В v26 добавлен `contracts/job-fence-dispatch.sql`, в v27 добавлен `contracts/job-pod-attempts.sql`. [Порядок применения контрактов, настройка mTLS и регистрация webhook](job-effect-owner.md)

Для изолированной проверки журнала создайте отдельную PostgreSQL-базу UTF-8 с тем же типом подтверждения WAL, который применяет владелец эффектов. Администратор создаёт `iori_job_ledger_runtime` как ограниченную `NOLOGIN`-роль, выдаёт её отдельному login и разрешает вызов `pg_catalog.pg_control_system()` для снятия границы WAL. От имени владельца схемы примените SQL-файлы из проверенного пакета в порядке, указанном в инструкции владельца Job. Исполнитель подключается к primary под runtime-ролью с проверкой TLS. Резерв и закрытие имени между контроллерами должны использовать один этот журнал, включая предыдущие поколения. [Порядок применения SQL](job-effect-owner.md#подготовить-хранение-и-удостоверения)

Схема с подписанным открытием проверяет наличие колонок и ограничений для свидетельства барьера. На прежней испытательной схеме без этих данных применение останавливается до изменения журнала. Для переноса существующего журнала сохраните все логические ключи, физические слоты, UID и выданные разрешения, после чего подготовьте новое поколение в закрытом состоянии и подтвердите разрешение прежних эффектов.

Дайте удостоверению Kubernetes `get` на точный namespace и `get` и `create` в защищённой области Job. Политика площадки защищает имя, finalizer и namespace до завершения всех допущенных отправок. Рабочий Job запускается под `applicationId` без автоматического токена ServiceAccount. Для удерживающего Job закрепите образ по digest. Внешний исполнитель связывает этот журнал с допуском полного барьера и авторитетом терминального результата. [Контракт Job](../product/production/platform-adapters.md#долговечная-запись-job)

Частный обработчик владельца Job предоставляет `POST /v1/control` на отдельном слушателе mTLS. Конфигурация связывает сертификат контроллера с одной областью и ключом подписи Job. Каждый вызов передаёт `version: 1`, действие и пару `assignmentGeneration`, `specRevision`, `protectedTargetsDigest`. Поколение и ревизия кодируются десятичными строками. `seal` и `start` принимают `componentId` и `runKey`, а `start` также `definitionDigest`. `attest_closed` и `open` используют общий `observedAt` в UTC с девятью цифрами дробной части и миллисекундной точностью. `open` принимает полный массив `proofs`. При смене поколения порядок включает `close`, чтение `pending`, разрешение прежних эффектов, `measure_closed`, `attest_closed`, приватный `ReportAssignmentBarrier` Iori и `open`. Для восстановления ответа об открытии используется `read_open`. [Обработчик владельца Job](../../internal/jobeffectapi/handler.go)

При первом измерении `readyAt` может опережать `measuredAt` на одну миллисекунду. Повторите измерение после `readyAt`, затем выберите общий `observedAt` в пределах всех подтверждённых интервалов.

Отдельная точка допуска владельца Job требует аутентификации kube-apiserver и правил с `failurePolicy: Fail` для защищаемых ресурсов и подресурсов Job и Namespace. Выбор правил опирается на неизменяемую область. Профиль подключает чтение физического резерва и живого namespace, полную проверку утверждённого PodTemplate после нативных преобразований и точные удостоверения автора создания и автора статуса. Вывод Job и освобождение удерживаемых объектов зависят от авторитетного терминального журнала. [Проверки admission](../../internal/jobadmission/admission.go)

## 3. Развернуть API и подключить исполнителей

При обновлении используйте поля `retirementOwnerId`, `retirementReaders` и `retirementRuntimeOwner` в конфигурации новых бинарников. На случай возврата прежнего бинарника сохраните его конфигурацию. Расширенная схема PostgreSQL при таком возврате продолжает обслуживать прежнюю форму отчёта.

До перехода на миграцию `20261205030000` обновите владельца `/v1/plan-assignment` до [текущей схемы запроса](../product/production/assignment-plan-v1.schema.json). После восстановления истории удалений Iori включает `workloadRetirements` в запрос размещения. Владелец со старой строгой схемой отклонит его, и запросы назначения и статуса для затронутого окружения вернут `503`.

Перед отправкой `ReportStatus.workloadRetirements` обновите обработчик `/v1/resolve-read-targets` до [схемы с `retired_workload`](../product/production/placement-v1.schema.json) и все реплики приватного API. Авторитет размещения должен подтвердить полный снимок исторических слотов под действующим ограждением. Для одного закреплённого Deployment в слоте без управляемого маршрута на всём протяжении его истории укажите `iori-workload-effect-owner:8443` в `retirementOwnerId` и разрешите mTLS-профиль Iori в `retirementReaders`. Владельцу потребуются Kubernetes-права `list` через `retirementReadTokenFile` и доверенный mTLS-профиль `retirementRuntimeOwner={origin,peerUri,tls}` для сведений о завершении процессов. Для нескольких исторических слотов установите владельца свидетельства, который подтверждает каждый слот и возвращает полный массив за одно чтение. [Протокол подтверждения](../product/production/platform-adapters.md#формат-закрытого-интерфейса)

В пакетах начиная с v13 установите `iori-api` через Deployment, два отдельных Service и входную NetworkPolicy. До открытия слушателей процесс проверяет защищённый профиль и пин дескриптора Kaname. `CheckRegistration` подтверждает точный отпечаток ресурса. Стендовый gRPC-адаптер Iori использует `runtime.kanameAuthorities.vaultIssuerMethod` для управляемого издателя. Для production нужны обычный JWT Kaname и проверка отдельного доказательства операции на стороне защищённого маршрута Vault в D5/D6. В фиксированном контуре из пакета v14 подключите `iori-placement-owner` с полным инвентарём целей. [Установка API](api.md) · [Пин метода текущего адаптера](api.md#пин-нативных-rpc-kaname) · [Установка владельца размещения](placement-owner.md) · [Контракт Kaname](../product/production/kaname-adapter.md)

1. **Миграции.** Запустите API с нативным миграционным sidecar из пакета кандидата. Он использует отдельную роль и единую блокировку миграций. Сначала проверьте пустую базу, затем переход со схемы предыдущего поддерживаемого бинаря. Приложение использует runtime-роль без владения таблицами и `BYPASSRLS`. До открытия слушателей API сверяет версии и контрольные суммы обязательного для него префикса миграций. Проба готовности повторяет эту проверку и сверяет допуск обслуживающего primary. `mutationsReady` отдельно показывает доступность подтверждения на удалённой копии. Каждая защищённая операция выполняет собственную проверку WAL. [Группы миграций](../product/production/implementation.md#2-миграции-и-фиксация)
2. **Публичный HTTPS.** Поднимите собственный HTTP/JSON-вход Iori с TLS и опубликованными схемами. Разрешите `/iori/v1` и общие `/operations/{operation_id}` и `/operations/{operation_id}:cancel` на этом же хосте. Сверьте сертификат, цепочку доверия, схему ошибок и нейтральный `401` с `WWW-Authenticate` для Iori. Для записи проверьте `Idempotency-Key`, транспортный ответ на отказ и получение терминальной операции после удалённого WAL. Закройте внешний доступ к приватному gRPC, `/livez`, `/readyz` и `/metrics`. Автоматизация может использовать только согласованные публичные методы с актуальным Kaname удостоверением. [Контракт HTTP и операций](../product/production/api-contract.md) · [W01–W03 и O08](../product/production/quality.md)
3. **Приватный gRPC контроллера.** Выпустите отдельные mTLS удостоверения и ограничьте сетевой путь. Контроллер сам опрашивает `InternalControllerService.ListTargets` и `GetTarget`. Оператор читает `GET /iori/v1/environments/{environment_id}/controllerAssignment` и переносит `AssignmentView.lastGeneration` в `expectedGeneration`, включая случай pending. При отсутствии назначений используется `"0"`. В `POST /iori/v1/environments/{environment_id}:assignController` он отправляет эту предпосылку, канонический `controllerSubjectId` и устойчивый `Idempotency-Key` под правом `assignController`. Pending не даёт права на обычные эффекты. Дождитесь проверенного полного `ReportAssignmentBarrier` и повторного чтения актуального active контроллером. Установите защиту поколения и ревизии на каждой границе записи эффекта, включая Kubernetes workload, маршруты и журнал Job. [Назначение и отчётность](../product/production/api-contract.md#операции-контроллера-и-оператора) · [D6](../product/production/integration-contracts.md#d6-назначение-и-подтверждение)
4. **Идентичность workload и доставка.** Провижионер создаёт стабильный ServiceAccount приложения в каждом кластере с `namespace=accountId`, `serviceAccountName=applicationId` и сверяет UID Namespace и SA. Для каждой среды, компонента, ревизии и поколения нужен собственный профиль доставки с точными KV-путями и привязанной к профилю аудиторией проекции Kubernetes. Владелец доставки проверяет привязанный к Pod JWT и получает обычный JWT Kaname с зарегистрированной OAuth-аудиторией. В Vault запрос проходит через защищённый маршрут с доказательством на конкретный Pod и операцию. В лабораторной установке применяется Kubernetes login Vault. Admission закрывает лишние проекции и подмену профиля. У приложения, тенанта и контроллера нет произвольного `TokenRequest` для управляемого SA. Контроллер выставляет готовый профиль через разрешённые аннотации. Приложению доступны только итоговые файлы или переменные. Проверьте отсутствие синхронизации значений в Kubernetes Secrets. [Профиль и аннотации](../product/production/vault-contract.md#прямая-доставка-значений-в-pod)
5. **Проверка полного пути.** Выдайте отдельные точные права автору, CI, читающему QA и контроллеру. Сначала пройдите валидный сценарий, затем независимые негативные пары. Для CI, у которого есть только `writeSpec`, актуальную предпосылку передаёт уполномоченный читатель. После `ReplaceSpec` сохранённая операция подтверждает запись. Готовность берите из `GetRevisionStatus` для конкретной ревизии и сверяйте с независимым снимком владельцев эффекта. [Пользовательский проход](README.md) · [Приёмка](../product/production/quality.md)

Задайте в runtime DSN `pool_max_conns=12` для начального профиля O05. Это суммарный лимит PostgreSQL на реплику API. При лимите 12 обычный пул получает пять соединений, тяжёлые публичные запросы и приватные отчёты получают по три, служебные пробы получают одно. При меньшем лимите одно соединение резервируется для проб. По трети остатка с округлением вниз получают тяжёлые запросы и отчёты, остальные соединения получает обычный пул. API требует минимум четыре соединения и ограничивает суммарный лимит двенадцатью. Настройки `pool_min_conns` и `pool_min_idle_conns` распределяются пропорционально с округлением вниз. Каждый пул проверяет логин и обязательные миграции до открытия слушателей. Сравнивайте метрики `iori_db_pool_*` по метке `pool` со значениями `ordinary`, `heavy`, `reports`, `probes`. [Профиль O05](../product/production/implementation.md#5-целевой-профиль-нагрузки-и-slo)

Один запрос `/readyz` получает одну сессию PostgreSQL для снимка, возвращает её в пул и проверяет допуск primary и удалённый WAL по этому снимку. Проба использует общий бюджет в одну секунду. Таймаут подтверждения WAL после проверки primary оставляет HTTP 200 с `mutationsReady=false`.

Списки Application, Environment, Secret и Config делят до трёх слотов на реплику в пределах размера тяжёлого SQL-пула. Слот списка удерживается во время проверок кандидатов и окончательного подтверждения WAL. SQL-сессия возвращается в пул сразу после выборки и снятия границы WAL на этой сессии. Очередь за слотом расходует общий бюджет попытки. После подтверждения WAL API снова проверяет исходное удостоверение перед выдачей страницы. [Архитектура списков](../product/production/architecture.md#локальный-контекст-и-точное-решение)

Заложите до 13 одновременных mTLS-соединений к владельцу WAL на реплику API. Обычные и тяжёлые запросы делят восемь соединений, приватные отчёты получают три, служебные пробы получают два. Все запросы используют один адрес и профиль доверия. Один WAL-клиент сверяет поколение и конфликт допусков для всех трёх групп. При девяти репликах API верхняя граница составляет 117 одновременных соединений. [Контракт авторитета WAL](../product/production/postgresql-authority.md)

Приватный слушатель использует HTTP/2 с mTLS. На одну реплику API действует общий лимит в 16 одновременных вызовов `ReportStatus` и `ReportAssignmentBarrier`. Слот назначается по заголовкам и освобождается после завершения чтения и обработки RPC. Окно приёма HTTP/2 составляет 512 КиБ на поток и 2 МиБ на соединение. Для допущенного отчёта gRPC получает первый кадр с телом до 4 МиБ. Бюджет составляет до трёх секунд от допуска и учитывает более короткий срок клиента. При исчерпании слотов возвращается `UNAVAILABLE` с `DEPENDENCY_UNAVAILABLE`. `GetTarget`, `ListTargets` и `OperationService` используют собственные пути приёма. При остановке HTTP/2 закрывает соединение в рамках `shutdownTimeout`. Если клиент удерживает соединение после GOAWAY, ожидание может занять до секунды из этого бюджета. [Профиль O05](../product/production/implementation.md#5-целевой-профиль-нагрузки-и-slo)

Общая квота API использует миграцию `20261205010000` и подтверждённый WAL для списаний. На всех обслуживающих репликах закрепите один список субъектов контроллеров из `runtime.privateKaname.serviceAccountClients`. Переведите трафик на единый набор реплик с этой миграцией и проверкой квоты после завершения обслуживания старой версией. После переключения для возврата рабочего трафика требуется совместимый бинарь с общей квотой. Для проверяемой канонической пары исчерпание через одну реплику должно вернуть `RATE_LIMITED` и через соседнюю. При недоступном подтверждении выдаётся `DEPENDENCY_UNAVAILABLE`, включая чтение, которому нужно подтвердить списание. [Квоты API](../product/production/api-contract.md#ошибки-наблюдаемость-и-лимиты) · [Приёмка O06](../product/production/quality.md#отказоустойчивость-восстановление-и-ёмкость)

Миграция `20261205020000` резервирует существующие ID операций из обычных и Vault-квитанций в общей таблице. На время построения реестра PostgreSQL удерживает блокировку записи обеих таблиц. Если журнал содержит одинаковый ID в разных квитанциях, весь переход откатывается и журнал миграций остаётся на предыдущей версии. Для расследования сохраните исходный снимок базы и сопоставьте обе квитанции с аудитом до повторного запуска. После успешного перехода общий реестр проверяет и записи от предыдущего совместимого бинаря. [Контракт операций](../product/production/api-contract.md#общий-ресурс-операции)

## 4. Принять один комплект доказательств

Снимайте `/metrics` со служебного порта `ops.address`. Для HTTP используйте
`iori_http_server_handling_seconds` и `iori_http_server_handled_total`.
Сравнивайте методы по `rpc`, отдельно считайте чтение значений Config с
`variant="values"`. `http_status` отражает записанный код, `none` означает
завершившийся вызов без записанного ответа. Для приватных вызовов используйте
`kacho_grpc_server_handling_seconds` и `kacho_grpc_server_handled_total`
corelib с `listener="internal"`. По успешным исходам снимайте p50, p95 и p99.
Считайте частоту ошибок по кодам и сверяйте время и полученный результат
от клиента через ingress. Метрика gRPC охватывает допуск и обработчик.
Клиентская проверка дополнительно покрывает TLS и доставку ответа.
[Целевой профиль нагрузки](../product/production/implementation.md#5-целевой-профиль-нагрузки-и-slo)

Для атрибутированных HTTP 503 снимайте `iori_http_dependency_unavailable_total` по `rpc` и `dependency`. Метки `kaname`, `oci_resolver`, `route_resolver` и `database_resolver` направляют к владельцам решений. `postgresql` относится к соединению или транзакции, `postgresql_capacity` — к нативному отказу места SQLSTATE `53100`, `wal_authority` — к владельцу допуска и подтверждения WAL. Поле `request_id` операторской записи связывает диагноз с `X-Request-Id` попытки. Клиент получает канонический `DEPENDENCY_UNAVAILABLE`. Аудит подтверждённых операций хранится в PostgreSQL отдельно от этих сигналов.

Если источник отказа — `wal_authority`, сопоставьте время ошибки API с записью `WAL verification unavailable` у владельца WAL. Поля `phase`, `stage`, `elapsed_ms` и `expired` показывают фазу, последнюю проверку, длительность и истечение общего бюджета. Фаза `open` проверяет допуск до операции, `confirm` подтверждает границу WAL. При `admission_open` или `admission_close` проверьте свежесть и неизменность WALAdmission. Для `generation_or_channel`, `primary_address` и `primary_identity` сравните назначенную пару и фактический primary CNPG. Для `stream_observation` проверьте доступность обеих сторон репликации, топологию и свежесть снимков. Для `standby_catchup` и `flush_proof` проверьте подтверждение записи на назначенной реплике. Запись отражает этап отказа. При сетевой ошибке запрос может вообще не дойти до владельца. Не отключайте проверку WAL при повторе.

D1–D6 должны быть подтверждены на том же кандидате. На каждый запуск сохраняйте время, версию и конфигурацию владельца, профиль площадки, ID прогона, запроса, операции и канонической цели, ревизию и поколение, исходы контрольного и изменённого плеча. Секреты, JWT и bearer-токены в собранные артефакты не включайте. [Матрица приёмки и правила свидетельств](../product/production/quality.md)

| Контроль | Что увидеть в журнале и независимом свидетельстве |
|---|---|
| D1/D2/D3 · вход, полномочия и клиенты | Вход, приглашение, step-up и отзыв у Kaname. Выбор нативного Project, точная регистрация App/Env и штатная проверка текущего права. Портал и CLI различают `401`, `403`, нейтральный `404`, конфликт и `503`. Точный повтор сохраняет `Operation.id` и результат. |
| D4/D5/D6 · внешний эффект | Реальный pull нужного digest, подтверждение доступа исходного субъекта по проекции ACL и доставки конкретной версии и ключа, точные UID и наблюдения Kubernetes, полный снимок активного маршрута и долговечный журнал Job. Несовпадающий или неизвестный эффект закрывает `ready`. Отдельно проверяются чужой профиль, просроченное назначение, поздний старый запрос и потеря ответа. |
| E1/E2 · первый и приглашённый пользователь | В E1 новая учётная запись доходит до готовой первой ревизии, потеря ответа не удваивает эффекты. В E2 издатель CI имеет доступ к staging, QA — свой доступ к состоянию, релиз-инженер переносит тот же digest на отдельной базе production. Есть независимые снимки обеих сред. |
| E3/E4 · отказ, возврат и перенос | В E3 виден сохранённый отказ новой ревизии и отдельно прежний трафик, разрешённый возврат проходит новой ревизией и сохраняет Job-ключ. В E4 смена поколения требует нового барьера и свежего отчёта. Смешанный маршрут, старая конфигурация и 1/3 Ready при HTTPS 200 дают ноль успешных ожиданий. |
| Эксплуатационный допуск | В целевом профиле 8 Project, 320 окружений и 240 запросов/с проведите штатные 24 часа и отдельный 10-минутный пик. На изолированном стенде отдельно смоделируйте потерю primary, синхронной копии, региона, обязательного IAM/Vault авторитета и исполнителя. Подтвердите fail-closed, безопасный failover, восстановление и сохранность подтверждённых квитанций. [Ёмкость и SLO](../product/production/implementation.md#5-целевой-профиль-нагрузки-и-slo) |

## 5. Обновить установку или восстановить её

- **Обновление API.** Сохраните старый образ, рабочую конфигурацию и доказанную границу WAL. Примените совместимую расширяющую миграцию и проверьте параллельную работу N и N−1, прежние квитанции и версии канонизации. Затем продвигайте canary по 5% → 25% → 100% с выдержкой по 15 минут на первых двух долях. Следите за ошибками допуска и фиксации, задержками, синхронным WAL, свежестью отчётов и изоляцией. При регрессии остановите продвижение и верните предыдущий подписанный бинарь на совместимой схеме. [Rollout и миграции](../product/production/implementation.md#4-обновление-приватное-наблюдение-и-поставка-образов)
- **Несовместимая схема.** До изменения выведите прежние реплики из обслуживания, закройте допуск писателей и сохраните согласованный снимок с доказанной границей WAL. Проверка запуска сверяет обязательный префикс конкретного бинаря. Допустимость более поздних миграций для предыдущего бинаря устанавливается приёмкой совместимости. При наличии новых подтверждённых записей возобновляйте обслуживание с бинарём, который понимает эти записи. [Проверка O03](../product/production/quality.md#отказоустойчивость-восстановление-и-ёмкость)
- **Включение правил W3.** Сначала примените миграцию реестра Job и разверните бинарь, который умеет сравнивать квитанции по правилам v1, v2 и v3, сохранив v2 для новых записей. Переключите новые записи на v3, когда каждая обслуживающая реплика и выбранный бинарь отката читают v3. Даже результат `already_current` может впервые сохранить квитанцию с правилом v3. После первого сохранённого результата v3 откат миграции закрыт. Возврат бинаря проходит на расширенной схеме с сохранённым чтением квитанций v3. [Правила повторов](../product/production/api-contract.md#полная-декларация-валидация-и-повторы)
- **Потеря базы или региона.** Остановите приём без доказанного первичного писателя или удалённой копии. Оградите прежний ingress и primary, воспроизведите подтверждённый WAL-префикс в нужной линии и назначьте подтверждающий удалённый поток до возобновления записи. На изолированном восстановлении сверьте Vault версии и маркеры, историю ключей, канонические ID, подтверждённые операции и максимумы ревизий/поколений у владельцев эффекта. При пробеле в доверенной истории оставьте затронутую область закрытой. [Протокол failover и PITR](../product/production/implementation.md#3-доступность-резервирование-и-возврат-записи)
- **Восстановление ingress.** На время PITR закройте допуск новых HTTP-запросов на прежнем ingress, включая запросы в существующих соединениях. Сверьте завершение ранее принятых запросов с журналом маршрута. Закрытие ограждения маршрута допускает обслуживание из ранее опубликованного пула, пока ingress принимает трафик. Откройте восстановленный ingress после допуска нового поколения и проверки фактического пула. [Допуск запроса маршрута](../../internal/routeledger/traffic.go) · [Ограждение маршрута](../../internal/routeledger/postgres.go)
- **Восстановление приложения.** Автор приложения или релиз-инженер читает историю, берёт свежую предпосылку и с новым ключом сохраняет выбранную конфигурацию как новую ревизию. Внешние владельцы сверяют разрешённые immutable версии привязок, runtime, маршрут и Job. Если при смене роли нужна ротация, провижионер закрывает старый профиль и проверяет drain, сохраняя стабильный SA при действующих соседних профилях. [Возврат приложения](README.md) · [Ограждение](../product/production/integration-contracts.md#d6-назначение-и-подтверждение)
