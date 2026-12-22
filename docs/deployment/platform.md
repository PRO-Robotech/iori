# Подготовка и развёртывание платформы Iori

Для чистого Kind используйте [инструкцию из проверенного комплекта](openbao-kind.md#профиль-v78-и-граница-проверки). Она закрепляет версии чартов, образы и порядок зависимостей. Владелец устанавливает релиз через `helm install`, либо установку выполняет проверенный контур CD на Flux или Argo CD. Ресурсы Kubernetes создают Helm и контроллеры, которые постоянно сверяют состояние. Ключи, сертификаты и конфигурация поступают из предусмотренных чартами источников. [Чарт Iori](../../deploy/iori/Chart.yaml) · [Чарты зависимостей](../../deploy/platform)

Ниже приведены локальные проверки и контракты компонентов. Контракты отдельных внешних владельцев требуют собственной поставки площадки и совместной приёмки. Для допуска production требуются D1–D6, E1–E4 и применимые O01–O08 на одной ревизии. [Состав production v1](../product/production/implementation.md#7-целевая-поставка-iori) · [Текущая готовность](../product/production/readiness.md)

## 1. Собрать и проверить контракт локально

Откройте корень репозитория в Bash. Нужны Go 1.26.12, Python 3, `mktemp`, `cmp` и `sha256sum`. Скрипт берёт proto Kaname из версии Go-модуля в `go.mod` и проверяет исходные байты ZIP в свежем кэше по `go.sum`. Используйте доверенный Go-прокси вашей площадки. [Версии Go-модулей](../../go.mod) · [Скрипт сборки](../../scripts/build-proto.sh)

Для воспроизводимой сборки v70 используйте [сохранённое дерево Kaname](../../.github/inputs/kaname-f564026b-source.tar). Коммит `f564026b` недоступен через публичный Go proxy. [Подготовка модуля](../../.github/scripts/prepare-kaname-module.sh) требует Git, GNU tar и Info-ZIP `zip`. Она сверяет архив, commit, дерево и обе суммы `go.sum`. Только этот модуль читается из временного файлового прокси. Обычные настройки Go остаются без изменений. В CI этот шаг выполняется отдельно в каждом задании до сборки. При работе с отдельным checkout коммита `044eca45` запускайте скрипт из ветки поставки, оставив рабочим каталогом корень исходников Iori.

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

Для проверки установленного бинаря временный PostgreSQL принимает `iori_api` по клиентскому сертификату. Миграцию выполняет тот же бинарь. Тест подтверждает ответ `/readyz` с кодом 200 при доступном чтении и `mutationsReady=false` при отставании реплики. После отзыва доступа наблюдателя к представлению истории миграций ожидается 503. Возврат доступа восстанавливает 200 без перезапуска API. Отставание реплики в этом тесте моделируется.

Транспортный цикл проверяется на трёх TCP-слушателях. Отдельный PostgreSQL-прогон проверяет допуск primary, [публикацию контроллером допуска к схеме](kubernetes-readback.md#доступ-api-к-postgresql) при закрытом для API журнале миграций и отсутствие готовности подтверждать мутации без удалённого сброса WAL.

```bash
GOWORK=off go test -race -mod=readonly -count=20 ./internal/apiserver
PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race ./scripts/test-dl01.sh '^TestW2StoreMigrationAndReservationBoundaries$'
PG_BINDIR=/usr/lib/postgresql/18/bin GOFLAGS=-race ./scripts/test-dl01.sh '^TestAPIRuntime$'
GOWORK=off go test -race -mod=readonly -count=1 ./internal/apiconfig ./internal/walauthority
```

## 2. Зафиксировать кандидата и подготовить зависимости

Для установки соберите паспорт одного кандидата. В него входят ревизия исходников, SHA-256 дескриптора и OpenAPI, digest образов Iori, мигратора, контроллера и используемых клиентов, подписанное происхождение сборки и SBOM, версия схемы, точные версии и конфигурации внешних сервисов. Пакет поставки должен содержать инсталляционный артефакт и команду установки, которую проверил его владелец. Закрепите исполняемые версии провижионера и компонентов доставки в Pod. Параметры площадки и доверия фиксируйте в паспорте по безопасным локаторам, без самих закрытых ключей и токенов. [Артефакты выпуска и совместимость](../product/production/implementation.md#4-обновление-приватное-наблюдение-и-поставка-образов)

В штатном профиле модель Iori поступает в Kaname из ConfigMap закреплённого чарта. Мигратор модели применяет её через PostgreSQL, а постоянный контроллер проверяет публичное подтверждение и привязку к установке. В паспорте сохраняются контрольные суммы манифестов и подтверждённая ревизия модели. [Чарт Kaname](../../deploy/platform/kaname/Chart.yaml) · [Порядок установки](openbao-kind.md#профиль-v78-и-граница-проверки)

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

Для установки используйте закреплённые чарты из `platform/helm` того же комплекта. Сверяйте digest образов по `release.json`, а контрольные суммы файлов по `SHA256SUMS`. Примеры values и команды для конкретного пакета предоставляет его [runbook](openbao-kind.md#профиль-v78-и-граница-проверки).

В архивных форматах пакета OCI и SQL-контракты добавлялись независимо от поставки чартов. Например, v24 содержит примеры Envoy и CNPG, v25 добавляет образ контроллера, v26 и v27 добавляют контракты Job fence и регистрации попыток. v28 закрепляет старый профиль наблюдаемости и его проверочные материалы. v33 содержит контракт внешнего сборочного клиента. Состав и назначение этих файлов проверяются по паспорту соответствующей редакции. [Декларация приложения](project-file.md) · [Контракт наблюдаемости](../product/production/ingress-logs.md) · [Журнал Job](job-effect-owner.md)

`bin/iori-launch` и OCI `iori-launch-init` в архиве проверяются вместе. Верификатор сверяет байты бинарника внутри init-образа и точку входа `/iori-launch --install`. Нативный чарт объединяет владельца доставки и Guard OpenBao в `iori-proxy`. [Допуск запуска](launcher-admission.md) · [Шаблон доставки](../../deploy/iori/templates/_workload-delivery.tpl)

### Проверить подписанные материалы выпуска

Для проверенных пакетов начиная с v2 храните отдельный каталог доказательств. Сканер собирает SPDX 2.3 для каждого исполняемого файла и образа. Доверенная среда сборки выпускает SLSA Build Provenance для каждого из этих компонентов. Для OCI subject — SHA-256 байтов манифеста из пакета, для двоичного компонента — SHA-256 исполняемого файла. Используйте имя компонента из `release.json` и один subject в каждом in-toto Statement v1. [SLSA Build Provenance](https://slsa.dev/spec/v1.2/build-provenance)

Сборщик формирует `buildDefinition` и `runDetails` по фактической CI-сборке. В `resolvedDependencies` фиксируется исходный репозиторий с `digest.gitCommit`. Для Linux/amd64 используйте Syft `v1.57.2` и Cosign `v3.1.6` с проверенными контрольными суммами. Проверяющему также нужен OpenSSL для разбора открытых ключей. В `IORI_SIGNING_CONFIG` задайте утверждённый файл сервисов подписи. Для профиля `private` создайте файл без удалённых сервисов командой `"$COSIGN" signing-config create --out "$IORI_SIGNING_CONFIG"`. [Выпуск Syft](https://github.com/anchore/syft/releases/tag/v1.57.2) · [Выпуск Cosign](https://github.com/sigstore/cosign/releases/tag/v3.1.6)

После завершения сборки доверенный исполнитель сохраняет в `IORI_BUILD_METADATA` фактические `buildDefinition` и `runDetails` в формате SLSA Provenance v1. Укажите источник и точную Git-ревизию в `buildDefinition.resolvedDependencies`, фактические `buildType` и `externalParameters` и идентификатор исполнителя в `runDetails.builder.id`. Получите политику по независимому каналу. Заполнять сведения о запуске из политики запрещено.

```bash
python3 -IB scripts/release-evidence.py prepare-builder-inputs "$IORI_BUNDLE" "$IORI_BUILDER_INPUTS" \
  --revision "$IORI_REVISION" --build-metadata "$IORI_BUILD_METADATA" --policy "$IORI_RELEASE_POLICY"
```

На Linux укажите новый каталог `IORI_BUILDER_INPUTS` вне проверяемого комплекта с существующим родительским каталогом. Исполнитель проверяет комплект и соответствие параметров политике, затем публикует каталог целиком без замены существующих файлов. В `builder-inputs.json` для каждого ключа `components` записаны `path` относительно комплекта, `sha256` и `statement` относительно каталога входов. На этом шаге формируются неподписанные заявления о сборке. До окончания подписи обеспечьте неизменность проверенных входов, сверьте каждый файл с его SHA-256 и передайте сборщику точные пути из описи. Метаданные и каждое заявление должны укладываться в 1 МиБ.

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

Издатель выпуска размещает OCI-образы с сохранением digest. В установке Kind издатель приложений сверяет защищённые образы, подписи и опубликованное подтверждение для launcher. Kyverno проверяет допустимый digest для пользовательских namespace. Профиль `trusted-build` дополнительно требует подтверждения происхождения. Точные источники образов и связь релизов указаны в [проверенном комплекте](openbao-kind.md#профиль-v78-и-граница-проверки).

Helm закрепляет Deployment, Service, NetworkPolicy, ServiceAccount и проекции материалов. Контроллеры платформы выпускают сертификаты и подтверждают публикацию. API, портал и издатель используют образы одной ревизии. Владелец установки проверяет метки и DNS-имена конечных сервисов, цепочки CA и фактические ограничения сетевого доступа. [API](api.md#манифест-kubernetes) · [Сертификаты Kind](kind-certificates.md)

Миграции API выполняет конечный init-контейнер `iori-migrate` под отдельной ролью PostgreSQL. Повторный старт сверяет уже применённые версии и контрольные суммы под транзакционной блокировкой. При ошибке журнал контейнера показывает стадию сбоя, а Pod остаётся неготовым. [Шаблон API](../../deploy/iori/templates/api.yaml)

Версионированная конфигурация транспорта и базы использует `version: 1`, `installationId`, три адреса `public`, `private`, `ops` и `shutdownTimeout`. Укажите абсолютные файловые пути к серверным цепочкам и ключам, CA клиентских сертификатов контроллера, `database.dsnFile` и `database.caFile`. Настройте DSN с `sslmode=verify-full` на каждом адресе. Пул подключается к primary под логином `iori_api` в базе `iori`. WAL-контроллер публикует допуск для этого логина и схемы на текущем primary. Доступ к прикладным данным открывается при действующей публикации. [Операционный интерфейс допуска](../product/production/postgresql-authority.md)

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

В защищённом профиле с `runtime.victoria.metricsProxy` отдельный адрес отзыва должен вести на Kaname. Его DNS-имя сверяется с сертификатом сервера. Оба канала используют один системный набор доверенных корней и серверный URI `spiffe://kaname.local/ns/prt-kaname/sa/kaname`. При расхождении набора доверия профиль закрывает доступ. Если сервер предъявляет другую идентичность, Iori прерывает соединение до вызова `IsRevoked`.

В `platform.vault.metadataKey` укажите `issuer`, `keyId` и абсолютный `seedFile` с 32 сырыми байтами Ed25519 seed. Файл seed доступен для чтения только процессу. В `roleKey` укажите `issuer`, `keyId` и `publicKey` владельца read-back как 32 исходных байта Ed25519 в base64url без padding. В `roleOwner.owner` укажите `origin`, `peerUri` и `tls` для закрытого `/v1/read-back-projection` в прямом профиле или лабораторного `/v1/read-back-role`. `roleOwner.timeout` по умолчанию равен `3s` и ограничен оставшимся сроком делегирования. В стендовых профилях `grant` закрепляет RSA-ключ издателя. Для доказательств операции, проекции, регистрации и барьера назначения нужны разные ключи подписи. [Конфигурация профилей](api.md#прямой-профиль-vault)

Возьмите `profileDigest` из утверждённого профиля фактического Vault. Перед установкой сверьте origin, namespace, KV mount, issuer и audience выдачи и конфигурацию Vault Identity. Лабораторная установка также закрепляет auth mount и его accessor. Пустой `namespace` задаёт корневой namespace. Для JWT login сроки токена Vault задаются целыми секундами и должны соблюдать `1 ≤ tokenTtlSeconds ≤ tokenExplicitMaxTtlSeconds ≤ 5`. В production `caller` совпадает со SPIFFE URI клиента read-back, в лабораторном профиле используется SPIFFE URI клиента обмена. [Контракт выпуска и read-back](../product/production/kaname-adapter.md#d5-штатная-выдача-oauth-и-проверки-iam)

Направляйте `platform.vault.origin` только на активный узел авторитетного первичного кластера Vault. Балансировщик должен ограничивать набор узлов этой топологией. Для проверки узла используйте `HEAD /v1/sys/health` в корневом namespace с `standbyok=false` и `perfstandbyok=false`. Проверка принимает штатный `200` активного узла. В Enterprise сверяйте также режим репликации и принадлежность узла первичному кластеру. Маршрут охватывает все KV-вызовы и, для лабораторного профиля, JWT login. Проверяйте отсутствие кеширования, повторной отправки запроса и ответа с резервного узла.

При приёмке переключите активный узел между выдачей JWT Kaname и прямым чтением. На лабораторном профиле проверьте переключение между JWT login и чтением. Отдельно проверьте переключение между потерей ответа на `CAS=0` и проверкой маркера `subkeys`. Сверьте отсутствие подтверждённого результата в период неопределённости и одну сохранённую версию с исходной квитанцией после восстановления. Для read-back владельца роли подтвердите тот же первичный кластер. [Статусы Vault](https://developer.hashicorp.com/vault/api-docs/system/health) · [Маршрутизация в Vault HA](https://developer.hashicorp.com/vault/docs/concepts/ha)

Контракт `controllerProfilesFile` задаёт защищённый JSON с `version: 1`, тем же `installationId` и списком `profiles`. Запись содержит точный URI SAN, `subjectId` вида `service_account:<ID>`, `clientId` и `accountId`. При каждом допуске gRPC Iori перечитывает проекцию. Отзыв публикуется новым поколением через владельца профиля. Отсутствие записи в действительном файле отзывает допуск, а недоступный или недостоверный снимок закрывает его целиком. [Чтение профилей](../../internal/apiconfig/controller_profiles.go)

В `preconditionKeys`, `cursorKeys` и `vaultDigestKeys` задайте текущую версию и пути к файлам с исходными байтами ключей. Сохраняйте предыдущие версии на время жизни предпосылок, курсоров и квитанций. Закрытые обычные файлы монтируйте с правами `0400` или `0600` владельцу процесса. Для Kubernetes Secret загрузчик также поддерживает плоскую read-only проекцию и файлы с ограниченным чтением через заданный `fsGroup`. Смена содержимого применяется при новом запуске реплики. [Форма конфигурации](../../internal/apiconfig/config.go)

| Этап и владелец | Что закрепляет поставка | Свидетельство для допуска production |
|---|---|---|
| Канонический Project и IAM · Kaname, портал, провижионер | Закреплены issuer, ключи, клиенты, redirect URI, проверка состояния удостоверения и ACR. В Kind каталог Iori применяет мигратор модели Kaname. App, Env, Secret и Config регистрируются по точным родителям и подтверждаются в Iori. | Парная проверка различает допустимое удостоверение, отзыв, отсутствие права и недоступность источника. Проверяются `CheckRegistration`, актуальный каталог и эффективные права на точных объектах. [D1/D2](../product/production/integration-contracts.md) |
| Прямой доступ к Vault · владелец интеграции Iori и оператор Vault | Настройте обычную выдачу JWT Kaname под исходным субъектом для зарегистрированной аудитории. Владелец интеграции подтверждает привязки Vault Identity и применённую ACL. Защищённый маршрут связывает этот JWT с отдельным доказательством на точный объект, путь, версию и действие. Для подтверждения записи нужен отдельный допуск `subkeys`. | D5 доказывает отсутствие login и `auth.client_token`, отказ для чужого пути и версии, ограничение CAS, возврат отказа для ещё действующего JWT после отзыва и закрытие при отставании проекции. [Контракт Vault](../product/production/vault-contract.md) · [B09](../product/production/quality.md#vault-и-выдача-приложению-b01b09) |
| Доступ OCI и внешние привязки · реестр, вычислительная площадка, владельцы маршрутов и БД | Настройте read-only `CheckManifest` для точного Environment и поддерживаемых платформ. Начальный профиль — `linux/amd64` до назначения контроллера. Реестр подтверждает digest manifest или нужные дочерние manifest index. Установите отдельный runtime-допуск для pull. Включите авторитетные проверки версии, ключа и области привязок `secret`, `config`, `database` и маршрутов. | На одном артефакте независимо доказаны предварительная проверка и реальный pull. Авторитетно отсутствующая версия или ключ дают предметный отказ. Недоступная обязательная проверка даёт временный отказ. [D4/D5](../product/production/integration-contracts.md) |
| PostgreSQL, WAL и архив · SRE / владелец базы | Настройте авторитетный primary, `fsync`, `full_page_writes`, `synchronous_commit=on` и ровно назначенный синхронный поток в другой регион. Обеспечьте операционный кворум допуска primary, отслеживание номера конфигурации, `system identifier` и timeline, проверку `flush_lsn` для аутентифицированного потока и независимое ограждение прежнего писателя. Подготовьте неизменяемые резервные копии, архив WAL, восстановление ключей и отдельное восстановление Vault. | На той же физической сессии фиксируется граница WAL после снимка или `COMMIT`. Нужный удалённый standby подтвердил её, конфигурация primary действительна. При неизвестной линии WAL, отставшей копии или невозможности оградить прежнего писателя защищённый успех закрыт. Пройдены O01/O02 и B08. Целевой RPO 0 для подтверждённых результатов при потере одного узла, зоны или региона проверяется на выбранной схеме. [HA и восстановление](../product/production/implementation.md#3-доступность-резервирование-и-возврат-записи) |

### Владелец допуска WAL

В Kind владелец WAL работает в `iori-proxy`. Чарт закрепляет удостоверения читателей и соединения с PostgreSQL. Отдельный режим `iori-wal-owner postgres-wal` описывает внешний профиль с собственным контуром допуска, узкими SQL-проекциями и доверенным чтением etcd. Для него нужна отдельная поставка площадки. [Шаблон владельца WAL](../../deploy/iori/templates/wal-owner.yaml) · [Контракт владельца, SQL и etcd](../product/production/postgresql-authority.md#установка-владельца-wal)

В `platform.wal.owner` закрепляются origin Service, URI слушателя и отдельный клиентский профиль Iori. Наблюдение готовности Pod подтверждает запуск listener. Операционная приёмка отдельно проверяет допуск primary, удалённую физическую реплику и WAL-границу защищённой операции.

### Владелец допуска истории регистрации Kaname

Режим `iori-wal-owner kaname-history` описывает отдельного внешнего владельца. Его `POST /v1/kaname/iori-history/confirm` по mTLS 1.3 подтверждает точную запись из etcd. Профиль использует отдельный доступ к etcd только на чтение, закреплённый URI Kaname и независимый ключ подписи. Сертификат слушателя покрывает имя Service из `authn.ioriHistory.origin`. Для такого контура нужна отдельно проверенная поставка площадки. [Контракт истории регистрации](../product/production/postgresql-authority.md#допуск-истории-регистрации-kaname)

Приёмка проверяет `CheckRegistration` после подтверждённого допуска на точной первичной БД. Отдельные сценарии проверяют закрытый отказ при остановленном кворуме, закрытом допуске и отставании от границы WAL. [Договор D2](../product/production/integration-contracts.md#d1d2-kaname-доверенный-край-и-регистрация)

### Владелец метаданных OCI

Фактическое состояние закреплённого Deployment читает `iori-infrastructure-controller`. [Привязка слотов к установленному контроллеру](kubernetes-readback.md#наблюдение-закреплённого-deployment)

Для базового профиля D4 оператор реестра может запустить `iori-adapter registry`. Сервис отвечает на входящий `/v1/check-manifest` по mTLS. Он сверяет URI сертификата Iori, `installationId`, `registryId`, точные Environment, профиль платформ и разрешённые пути репозиториев. Upstream задаётся одним доверенным HTTPS origin. Сервис запрашивает у него манифесты и связанные image config по SHA-256. За загрузку слоёв и допуск к запуску отвечает отдельный runtime-профиль. [Договор D4](../product/production/platform-adapters.md#d4-checkmanifest-и-runtime)

В Kind слушатель метаданных OCI подключается с закреплённым профилем Zot и TLS из поставки. `oci-owner.json` закрепляет HTTPS origin upstream, лимит до `5s` и точное удостоверение. Базовый upstream отвечает на чтение OCI manifest, index и image config. Для чтения закрытых репозиториев допускается отдельная пара `username` и `passwordFile`. Профиль с отдельной выдачей токена или перенаправлением к хранилищу требует проверенного endpoint метаданных. [Шаблон OCI-владельца](../../deploy/iori/templates/registry-owner.yaml)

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

SQL-контракт защищённого перехода `iori.stage_trusted_build_transition` принимает точный адрес, действующие пару, digest и поколение политики, активное поколение назначения, ревизию декларации и целевую пару с digest. Для перехода из base исходная пара и digest пусты, поколение политики равно `0`. Для целевого base его пара и digest пусты. Контракт проверяется локально. Для эксплуатации требуется штатный координатор, который оформит намерение с полномочием `iori_owner`, и приёмка владельцев Deployment и Job. [Миграция защищённого перехода](../../internal/store/migrations/20261208010000_trusted_build_transitions.sql)

Намерение приостанавливает новые `ReplaceSpec` до завершения перехода. Точный повтор принятой операции использует сохранённую квитанцию и текущие права. Штатный `AssignController` с тем же контроллером и текущим поколением закрепляет следующее назначение и его полный план. `ReportAssignmentBarrier` публикует политику вместе с активацией назначения и квитанцией после проверки доказательств владельцев.

Для установки защищённых переходов `runtime.trustedBuildTransition.reportDatabase` задаёт отдельные DSN и CA для приватного пула отчётов. Логин `iori_api_report` получает роль `iori_runtime` и членство `iori_barrier_verifier`. Остальные пулы используют `iori_api`. WAL-контроллер подтверждает права каждого логина и одну базу `iori` на текущем primary. После переключения PostgreSQL нужна публикация для нового primary. В `runtime.trustedBuildTransition.proofs` закрепите отдельные Ed25519-ключи по каждой фактической цели Deployment и Job и тот же audience барьера, что в `runtime.assignmentProof`. Ключи обычного барьера остаются для Route и других целей.

Для смены политики координатор собирает полный барьер. Deployment и Job подтверждают физическое закрытие с доказательством v2 для точного намерения. Route и остальные цели используют обычное доказательство v1. После `ReportAssignmentBarrier` приватный `GetTarget` возвращает принятую квитанцию, дайджест набора доказательств и самый ранний срок подписи. Перед открытием владельцы повторно сверяют эти данные, подписи и свой закрытый журнал. Если срок истёк до открытия, запросите следующее поколение назначения с уже действующей политикой и соберите свежий барьер. Включайте защищённые переходы на площадке после нативной приёмки всех владельцев на том же пакете. [Протокол CheckManifest](../product/production/platform-adapters.md#d4-checkmanifest-и-runtime)

Миграция `20261208040000` закрепляет опубликованный digest политики при коммите декларации. После активации проверьте, что используемый профиль OCI-владельца имеет тот же digest. Для новых записей защищённого Environment нужен API с этим контрактом. Совместимое обновление и возврат прежнего API проверяются отдельно на профиле без опубликованного digest.

Переходите на новую схему журнала Deployment с закрытым допуском. Сначала остановите выдачу новых команд старым писателям и сохраните журнал незавершённых команд. Установите версии контрактов Deployment и Job из того же пакета, что и новый API. Продолжите подтверждение или ограждение незавершённых команд на новых владельцах с исходными идентификаторами. Для базового профиля откройте gate штатным барьером после подтверждения `base` в `GetTarget`. Сохранённый допуск остаётся частью открытого gate до закрытия. Завершение команды новым писателем сохраняет этот допуск. Старый писатель получает отказ при попытке записать терминальный результат в открытый gate с таким допуском.

### Журнал попыток защищённого маршрута Vault

Маршрут использует одну логическую базу PostgreSQL. Логин `iori_vault_route` получает ограниченную роль `iori_vault_route_runtime`, вызов `pg_catalog.pg_control_system()` и доступ к `consume_attempt`. Журнал хранит установку, ID попытки и подписанный срок. В Kind SQL из проверенного комплекта применяет CNPG при инициализации базы Iori. Чарт проецирует DSN, CA и удостоверение `tls-iori-proxy-to-postgres-client`, а CNPG ограничивает вход логином и удостоверением процесса. [SQL журнала](../../deploy/postgresql/20261207010000_vault_route_attempts.sql) · [Runbook Kind](openbao-kind.md#профиль-v78-и-граница-проверки)

Маршрут получает подтверждение коммита и WAL на назначенной физической реплике до обращения к Vault. При переключении используйте только primary с подтверждённым префиксом журнала. Для очистки отдельный владелец базы вызывает `iori_vault_route.prune_attempts(max_rows)` с размером пачки от 1 до 10 000. Функция сохраняет монотонную границу очистки в той же транзакции, что и удаление просроченных записей. [Контракт допуска к Vault](../product/production/vault-contract.md#роли-и-удостоверения)

### Защищённый маршрут Vault

В Kind `vaultRoute.enabled` включает защищённый маршрут в основном релизе Iori. Слушатель получает из чарта маршруты трафика, проекции HMAC, workload-удостоверения, DSN и CA. Для отдельного внешнего профиля `openbao-user` конфигурация версии 1 закрепляет `listen` и `callerUri` из `platform.vault.protected.route.owner`. [Шаблон защищённого маршрута](../../deploy/iori/templates/_vault-route.tpl)

| Раздел | Что закрепить |
|---|---|
| `installationId`, `timeout`, `kanameIssuer`, `kaname` | Ту же установку, issuer и Vault-аудиторию, что у API. Выдайте отдельные материалы доступа к штатным IAM и OAuth-методам Kaname. Бюджет маршрута ограничен тремя секундами. |
| `vault` | Точные `origin`, `namespace`, `kvMount`, `profileDigest` и `caFile` авторитетного Vault. |
| `proof` | `audience` и открытый `key` доказательства Iori, те же `clientBindings`, `bodyKeyId` и ключ в защищённом `bodyKeyFile`. |
| `projection` | Отдельные mTLS-настройки read-back в `owner`, `audience` владельца ответа и его открытый `key`. Каждый допуск сверяется с текущей проекцией для точной области. |
| `database`, `wal` | Логин и CA общей базы журнала и отдельный mTLS-владелец подтверждения WAL. |

Вход к маршруту ограничен удостоверением Iori API. Прикладной трафик к Vault проходит через маршрут. Приёмка проверяет отказ с чужим сертификатом, прямой доступ к KV, потерю WAL после погашения, повтор доказательства на другой реплике и отзыв в Kaname. [Сценарии D5](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

### Защищённая доставка значений в workload

В [нативном профиле Kind](openbao-kind.md) для Deployment владелец доставки и Guard работают в одном релизе и обновляются вместе. На маршруте с `nativeObservation` они обмениваются двумя подписями в одном запросе HTTP/1.1 с mTLS. Владелец посылает `POST` на путь точной версии с исходным JWT Kaname и подписанным описанием чтения. Первая подпись имеет тип `iori-vault-workload-observation+jwt` с операцией `observe`. Подпись операции `read` имеет отдельный тип `iori-vault-workload-operation+jwt`. Guard сверяет Pod, ServiceAccount, план запуска, права и установленные границы доступа. Открытие запроса ограничено сроком первой подписи и тремя секундами. После открытия наблюдателю отведено до 15 секунд. Клиент ждёт промежуточный ответ до 18 секунд с начала обмена, на весь обмен отведена 21 секунда. Действуют и более ранние сроки JWT и родительского запроса. Подготовка доставки целиком ограничена 45 секундами. Положительное решение сохраняется только на время этого запроса.

После проверки Guard возвращает промежуточный ответ `103` с одноразовым UUID в `Iori-Workload-Challenge`. Владелец подписывает тот же запрос с этим UUID и свежим сроком, затем завершает тело `application/jose`. Guard повторно проверяет исходный JWT, подпись, Pod, согласованную область, версию и упорядоченный список ключей по данным этого запроса. Только после регистрации одноразовой попытки через общий журнал и WALAdmission Guard может выполнить один `GET` в OpenBao. На завершение обмена и чтение отведено до трёх секунд с момента отправки UUID. Срок также ограничен временем действия JWT, проверенной регистрацией Kaname и родительским запросом. Если до выдачи UUID Guard явно вернул HTTP 503, владелец может один раз заново подписать запрос наблюдения в рамках того же обмена OAuth. При отказе в доступе, потере ответа или после выдачи UUID повтора нет. Новых сертификатов для этого обмена нет. Прямые маршруты с фиксированным наблюдателем и Job используют прежний протокол.

Режимы `workload-delivery` и `openbao-workload` задают границы служб доставки и Guard. В Kind их слушатели находятся в одном `iori-proxy`. Единственный `iori-launch-init` предъявляет две проекции токена точного Pod. Утверждённый профиль запуска связывает три разные аудитории `subjectTokenAudience`, `federationTokenAudience` и `vaultAudience`. Kaname подтверждает федерацию ServiceAccount по второму токену, а владелец проекции подтверждает применённую ACL. Guard принимает закреплённый сертификат владельца доставки и отдельное доказательство чтения. [Допуск запуска](launcher-admission.md) · [Контракт доставки](../product/production/vault-contract.md#прямая-доставка-значений-в-pod) · [Шаблоны доставки и Guard](../../deploy/iori/templates/_workload-guard.tpl)

| Настройки | Что закрепить |
|---|---|
| Обе службы | `nativeObservation` с настройками журнала планов, WAL и источника наблюдений установленного контроллера. UID, шаблон и одобренный материал должны соответствовать текущему назначению. |
| Владелец доставки | `kanameTokenCaFile`, `tokenReview.issuer`, `profileId`, `profileDigest`, `observationVault` и `routes`. Для локальной проверки токена используется контроллер. Отдельному клиенту TokenReview требуется только `create` для `tokenreviews`. Kaname определяет клиента по федеративной учётной записи приложения. |
| Маршрут workload | `callerUri` закрепляет SPIFFE URI клиента из `routes[].guard`. `vault` закрепляет точные origin, namespace, mount, CA и digest профиля. В `proof` укажите `profileId`, `audience` и открытый `key`, соответствующий `signer` владельца доставки. `database` и `wal` используют авторитетный общий журнал попыток установки. [Схема маршрута workload](../../internal/apiconfig/vault_workload_route_linux.go) |

Доставка в Kind работает внутри `iori-proxy`. Право читать Pod, ServiceAccount, Namespace и ConfigMap для наблюдений принадлежит контроллеру. У прокси нет запасного способа прочитать эти объекты. Сервис использует подтверждение контроллера при выдаче значений. При отсутствии актуального подтверждения операция завершается без выдачи. Отдельный внешний Guard использует `scopedObservation`. Старый автономный профиль доставки и монтирование PVC аудита через `--audit-claim` исключены из текущего формата поставки.

Привяжите HTTPS origin и CA владельца доставки в материал утверждённого плана. Для нескольких KV mounts установите маршрут с собственным endpoint на каждый mount. Владелец ACL подтверждает одну ожидаемую пару ревизии и digest плана для каждого разрешённого endpoint отдельно. Сквозная проверка фиксирует нативный Pod, чтение точных версий и отказ другой ревизии, Vault endpoint и отозванному субъекту. [Условия D6](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)

Для защищённого Job чарт включает `nativeObservation.job` с отдельным доступом к журналу допущенных Pod. Контроллер наблюдает создателя Pod и публикует результат. Выдача привязана к текущему запуску, утверждённому плану и идентичности ServiceAccount. [План Job в едином релизе](job-effect-owner.md#защищённый-план-job-в-едином-релизе)

#### Журнал выдачи для защищённых Job

Чарт добавляет `jobIssuance` вместе с `nativeObservation.job`. Доступы к журналу выдачи, допущенным Pod и планам разделены. Все три используют тот же адрес WAL и закреплённую TLS-идентичность. Миграция базы получает отдельную роль записи аренды. Запуск без журнала выдачи в профиле Job отклоняется.

Контракт `contracts/job-issuance.sql` выделяет роль `iori_job_issuance_runtime` без LOGIN и право `EXECUTE` на `pg_catalog.pg_control_system()`. Логин выдачи использует только полномочия журнала. В Kind поставку SQL и роли обеспечивает CNPG через чарт Iori. [Хранилище Job](job-effect-owner.md#хранение-job-в-едином-релизе-iori)

Запись содержит `AttemptID` из Prepare, точную установку, адрес и профиль, пару назначения, Job и Pod с UID и ссылку на событие CREATE из аудита. Канонические метаданные привязок отсортированы по имени файла. Для каждого файла сохранены тип, физическая версия и SHA-256 от метаданных Vault namespace, пути и ключа. Запись появляется после всех ограждённых чтений, в том числе для утверждённого пустого набора. Значения, хеши значений и учётные данные в журнал не попадают. Для повтора той же попытки требуется свежая авторизация и повторное чтение. Точный повтор сохраняет исходные метаданные и время записи, изменение исходных координат или привязок отклоняется.

Журнал подтверждает только выдачу владельцем Prepare. Подтверждение получения ответа Pod, передачи данных процессу и терминального результата требуют отдельного связывания с аттестованным событием среды исполнения. Подключение такого источника и чтение журнала владельцем терминального результата остаются отдельной работой.

### Подтверждение прав в OpenBao

Профиль `protected-oauth` использует Service `iori-vault-projection-proof`. Его обслуживает `iori-proxy`. Прокси передаёт в приватный Iori API запрос для конкретного субъекта и ревизии, сверяет ответ с запросом и с журналом проекций, подтверждённым WAL. Для приложения API проверяет действующую регистрацию в Kaname до и после получения результата. Только инфраструктурный контроллер читает требуемые метаданные OpenBao. Прокси не получает токены или ключи их чтения. При отсутствии контроллера операция завершается ошибкой, сохранённый ответ предыдущей операции использовать нельзя.

Чарт запускает длительную сверку политик в `iori-vault-projection-owner` с `--mode reconcile --interval 30s`. Публикация изменений продолжает работать без открытой пользовательской сессии. Установка v78 исключает отдельный процесс `--mode proof`, одноразовую Job записи и лабораторный `iori-vault-role-owner`. Последний относится к [историческому JWT login](../product/production/vault-adapter.md#интерфейс-владельца-роли-vault).

### Владелец истории workload D6

Внешний `iori-workload-readback` использует выделенную базу с `contracts/workload-readback.sql` и ограниченную `NOLOGIN`-роль `iori_workload_readback_runtime`. Логин получает `EXECUTE` на `pg_catalog.pg_control_system()` для сверки идентичности базы. Для него требуется отдельно проверенная поставка площадки.

В `config.json` читатель на `8443` закрепляет `callerUri` Iori, а издатель на `9443` — отдельное удостоверение наблюдателя. `scopes` ограничивает операции точными `accountId`, `projectId` и `targetIds`. Приватные файлы поступают в отдельную проекцию. `database` использует `sslmode=verify-full` и отдельный CA. `wal` закрепляет физического владельца допуска и удалённую копию. После смены primary открытие требует ограждения старого писателя и сверки истории. [Договор допуска PostgreSQL](../product/production/postgresql-authority.md)

Для проверки истории `instances` привяжите `workloads/targetId` в каталоге Iori к Service `iori-workload-readback` на `8443`. Service `iori-workload-readback-publisher` на `9443` принимает только наблюдателя.

Для прямого профиля добавьте `profileAuthorities` в `config.json` пакетного `iori-workload-readback`. Каждая запись закрепляет `targetId`, `clusterId`, отдельный mTLS `planOwner` и блок `materialAuthority` с адресом центрального API и клиентским TLS. В `directProjection` задайте `origin`, `namespace` и `ioriKvMount` по фактическому защищённому маршруту KV, а в `directProjection.owner` укажите отдельный mTLS origin, `peerUri` и `tls` владельца проекции. Установите владельца с поддержкой `POST /v1/read-back-workload-projection` и разрешите исходящему удостоверению только чтение своей области. Поле `vault` для прямого профиля опустите. До и после подтверждения проекции Reader запрашивает у Iori API результат сверки UID и проверяет открытое ограждение. [Контракт владельца проекции](../product/production/platform-adapters.md#чтение-прямой-проекции-прав-workload)

Профиль `directProjection` обязателен. Отдельные токены для проверки ролей, ACL и auth mount OpenBao в процессе чтения статуса исключены. Состояние политик поддерживает контроллер. Во время запроса сервис проверяет действующее право пользователя и привязку результата к приложению.

Внешний `planOwner` должен отдавать точный утверждённый `workload_plan` и текущий `fence` через `/v1/readback`. Выдайте исходящему mTLS-удостоверению владельца профилей только эти чтения в установленной области. Используйте отдельный SPIFFE URI от Iori и наблюдателя. В `platform.evidence` закрепите Service `iori-workload-readback` и клиентскую пару чтения Iori. Его вход выдаёт `instances` и `workload_profile` с метаданными. Физические пути, имена ключей и файлов доступны в `workload_plan` у внешнего владельца по выделенным удостоверениям.

Для пакетного `iori-workload-plan-owner` включите `orderedProfileRead: true` в соответствующей записи `profileAuthorities`. Упорядоченный запрос включает `profile-fence` и `profile-plan` для одной цели. Владелец наблюдает открытое ограждение перед чтением плана и повторно после проверки его материала. Читатель отдельно сверяет ограждение после проверки живой идентичности и проекции. Для внешнего владельца значение по умолчанию `false` сохраняет отдельные запросы. Включайте опцию у внешнего владельца, если его `/v1/readback` проверяет тот же `inventoryDigest`, возвращает строки в порядке запроса и передаёт обе строки в пределах общего лимита 4 МиБ. [Контракт подтверждения профиля](../product/production/platform-adapters.md#формат-закрытого-интерфейса)

#### Подтверждения контроллера для внешних читателей

В штатном Kind используются встроенные наблюдения. Список `api.workloadObservationReaders` пуст. Дополнительные читатели, сетевые разрешения и клиентские сертификаты для них при установке не создаются. Этот раздел относится к площадкам с отдельно установленными читателями.

Каждому читателю назначьте собственный сертификат cert-manager от `candidate-client`. В `materialAuthority` задайте `origin` центрального API `https://iori-api-projection.prt-iori.svc.cluster.local:11443`, `peerUri` сервера `spiffe://iori-kind.local/owners/iori-api` и файлы `tls.caFile`, `tls.certificateFile` и `tls.keyFile`. Сервер проверяется по `backend-servers`. Внешние процессы не получают права на чтение объектов в Kubernetes или учетные данные инфраструктурного контроллера.

| Компонент и имя ServiceAccount | Где указывается `materialAuthority` | Что доступно по операции |
|---|---|---|
| `iori-workload-plan-owner` | `directMaterials.<targetId>` | Совпадение полного утверждённого материала Deployment |
| `iori-workload-readback` | `profileAuthorities[]` | Подтверждение UID до и после чтения прав |
| `iori-workload-profile-owner` | В конфигурации Profile | Подтверждение UID на закреплённом шаге подписанного чтения |
| `iori-vault-projection-owner` | `material` соответствующего workload | Подтверждение материала либо UID для управляемой ACL |

В родительском чарте Iori добавьте в `api.workloadObservationReaders` одну запись на область доступа. Поле `callerUri` имеет вид `spiffe://iori-kind.local/ns/prt-iori/sa/<имя из таблицы>`. Укажите `spkiSha256` открытого ключа клиента в виде 64 строчных шестнадцатеричных символов без префикса, `podInstance` из метки `app.kubernetes.io/instance`, `targetId`, `accountId`, `applicationId`, `namespaceUid` и `serviceAccountUid`. Для Deployment используйте `initial-workload`. Цель `native-jobs` доступна только владельцу проекции при установленном профиле Job. При ротации ключа обновите публичный отпечаток и конфигурацию через штатную доставку чарта. До обновления разрешения новый ключ доступа не получает.

Сетевая политика разрешает только выбранным Pod в `prt-iori` соединение с портом проекции API. Конкретная операция проходит по mTLS через `POST /internal/iori/v1/delivery-observations`. Читатели не получают доступа к общим наблюдениям прокси или входу в БД. Контроллер проверяет неизменяемый ConfigMap между чтениями идентичности приложения. Для файла доставки используется имя из полного SHA-256. У ранее выданных материалов с явно выбранным именем нужны точные имена в `configMaps`. Для читателей UID это поле недопустимо.

Ответ содержит только решение о совпадении и отпечаток запроса с одноразовым идентификатором и сроком действия до трёх секунд. Ключи, данные ConfigMap и пути Vault не передаются. Пересоздание Namespace или ServiceAccount прекращает совпадение. Потеря связи с контроллером даёт недоступность операции. Клиент не повторяет предыдущее положительное решение.

Проверка `rollout status` подтверждает запуск слушателей. Для проверки готовности истории опубликуйте известный снимок в изолированной области и прочитайте его с удостоверением Iori. При закрытом допуске WAL уже запущенный сервис отдаёт недоступность и восстанавливает подтверждение после открытия нового допуска.

### Владелец утверждённых планов workload D6

Во внешнем профиле `iori-workload-plan-owner` использует выделенную базу UTF-8 с `contracts/workload-plans.sql`. Клиентский сертификат аутентифицирует логин `iori_workload_plan`. Ему назначаются ограниченная группа `iori_workload_plan_runtime` и право `EXECUTE` на `pg_catalog.pg_control_system()`. Наблюдатель WAL проверяет права на обе таблицы контракта и публикует результат. Для отдельной базы он публикует только контракт планов. Задайте `walOwner.allowedCallers.workloadPlan` с URI `spiffe://iori-kind.local/ns/prt-iori/sa/iori-workload-plan-owner` и отдельным отпечатком SPKI. Чарт разрешит вход с Pod этого владельца. Для встроенного варианта действует роль `assignmentController`. При открытии пула сервис не инспектирует PostgreSQL. Для чтения, записи и подтверждённого отсутствия требуются действующее решение WAL и полномочия на операцию.

`config.json` задаёт `version=1`, `installationId`, `timeout` до `3s`, `database` с `dsnFile` и `caFile`, `wal` по схеме `platform.wal`. `reader` и `publisher` используют отдельные TLS-удостоверения на `8443` и `9443`. `readers` и `provisioners` задают точные `peerUri` и `scopes` по аккаунту, проекту и целям. Материалы поступают в отдельную файловую проекцию.

В `fenceOwners` закрепите для каждого `targetId` адрес и mTLS действующего владельца ограждения (`origin`, `peerUri`, `tls`). Удостоверение этого исходящего чтения отличается от всех клиентских удостоверений сервиса планов. Владелец ограждения подтверждает точный защищённый инвентарь для активных `g/r` и выпускает свежие наблюдения из журнала эффектов. В `profileAuthorities[].planOwner` сервиса чтения истории укажите `iori-workload-plan-owner` с отдельной парой для чтения.

Для прямой доставки добавьте `directMaterials.<targetId>` с `clusterId`, `materialAuthority`, а также `ioriKvMount`, `kanameOrigin`, `vaultOrigin`, `vaultNamespace`, `issuer` и `keyId`. Для `kanameCaDigest`, `vaultCaDigest` и `signingKeyDigest` закрепите SHA-256 доверенных файлов в формате `sha256:<hex>`. Возьмите эти пины из конфигурации площадки. В `subjects` закрепите канонический субъект Kaname формата `service_account:<id>` по ключу `accountId/applicationId`. Для каждого прямого target обязателен соответствующий `fenceOwners.<targetId>`.

Для защищённого материала вместо трёх отпечатков открытых файлов задайте `protectedOwnerOrigin` и `protectedOwnerCaDigest`. Только контроллер читает объекты кластера. Владелец плана связывает ответ с точными полномочиями, UID, ревизией, полным набором привязок и отпечатками доверенных файлов. [Проверка материала](../product/production/vault-contract.md#прямая-доставка-значений-в-pod)

Провижионер публикует утверждённый план через `iori-workload-plan-owner-publisher`. Для проверки установки повторите ту же публикацию после потери ответа, прочитайте план через `iori-workload-plan-owner` и сверьте исходные `snapshotId` и `measuredAt`. При закрытии ограждения чтение и подтверждение публикации прекращаются. [Протокол утверждения плана](../product/production/platform-adapters.md#публикация-утверждённого-плана-workload)

При переходе на проверку физической версии KV v2 остановите выпуск Pod по старым профилям. Подтвердите незавершённые публикации точным повтором у прежнего владельца планов и дождитесь штатного вывода Pod и завершения финализаторов под прежним admission. Обновите владельца планов, рендер, admission и launcher согласованным набором. Возобновите назначения с утверждённым `vaultKvVersion` для каждой привязки. Утверждённые ранее планы сохраняют исходные байты. Для профилей с пустым `render` дополнительное поле не требуется.

#### Подписанное чтение Deployment Plan

В `scopedObservation` владельца планов задайте `slot`, точный `target` и `opening` из записи API для этого слота. В `layout` укажите три номера шагов `before`, `material`, `after`. Первый и последний принадлежат одному Effect Owner. `material` зависит от `before`, а `after` от `material`. Положите отдельный 32-байтовый seed в `receipt.seedFile`. Его открытый ключ, `receipt.ownerUri` и `receipt.keyId` совпадают с настройками шага `material`. В `guardPeerUri` укажите отдельный mTLS URI Guard для соединения с Plan. Запись `readers` допускает этот URI к точным аккаунту, проекту и физической цели.

В `effectOwnerId` укажите `ownerId` физического владельца. `effect` закрепляет его reader-вход, а `coordinator` — приватный mTLS-вход Iori. У каждого соединения свой клиентский TLS-профиль. В Effect Owner добавьте URI клиента Plan в `scopedObservation.callers` только для шагов `before` и `after`. В API `runtime.scopedObservation.slots[].plan` укажите URI клиента Plan из `coordinator.tls` в `peerUri`, его SHA-256 от DER SubjectPublicKeyInfo в `peerKeySha256` и URI подписанта шага в `ownerUri`. Этот профиль допускает только к `POST /internal/v1/workload-observation/plan/claim`.

В `proof` укажите `profileId`, `profileDigest`, `audience` и открытый ключ подписанта доставки. Закрепите те же `vaultOrigin`, `vaultNamespace`, `kvMount`, `vaultAudience` и `kanameIssuer`, что в профиле проверяемой workload-операции. В конфигурации Vault Guard заполните `scopedObservation.plan.owner` адресом и выделенной TLS-парой Plan reader. В `scopedObservation.plan.layout` скопируйте номера трёх шагов. Guard передаёт исходное подписанное доказательство и три открытия в `POST /v1/scoped-workload-plan-observation`. Plan возвращает подтверждённый план и квитанции после второго чтения ограждения. Подмена окна, несовпадение ограждения и неопределённый readback закрывают этот запрос.

Iori резервирует шаг Plan только после того, как etcd в одной транзакции сверит точную резервацию первого Effect и запись об успешной проверке IAM. Повтор запроса не резервирует этот шаг заново.

#### Подписанное чтение Kubernetes Profile

Компонент `iori-workload-profile-owner` получает подтверждение через выделенную роль Iori API. Контроллер проверяет UID Namespace, UID ServiceAccount и повторно UID Namespace. При расхождении подписанное чтение фиксирует несовпадение. Недоступность контроллера не даёт положительной квитанции.

В конфигурации Profile версии `1` укажите те же `installationId`, `slot`, `target`, `opening`, `effectOwnerId` и публичный профиль `proof`, что в Plan. Перенесите из Plan настройки `vaultOrigin`, `vaultNamespace`, `kvMount`, `vaultAudience` и `kanameIssuer`. В `layout.after` укажите заключительный Effect шага Plan, в `layout.profile` укажите непосредственно зависящий от него шаг Profile. В `receipt` закрепите URI, ID ключа и отдельный seed подписанта Profile. Задайте `materialAuthority` с отдельной клиентской парой для [подтверждения UID](#подтверждения-контроллера-для-внешних-читателей).

`reader` задаёт TLS-вход Profile. Закрепите отдельный клиентский сертификат Guard по `guardPeerUri` и SHA-256 от DER SubjectPublicKeyInfo в `guardPeerKeySha256`. В `coordinator` укажите приватный адрес Iori и клиентскую TLS-пару Profile, а в `claimPeerKeySha256` её SHA-256 от DER SubjectPublicKeyInfo. Скопируйте URI клиента Profile, его пин и URI подписанта Profile в `runtime.scopedObservation.slots[].profileClaim.{peerUri,peerKeySha256,ownerUri}` API. Этот сертификат допускает вызов только `POST /internal/v1/workload-observation/profile/claim`.

В Guard укажите `scopedObservation.profile.owner` с адресом Profile и TLS-парой Guard→Profile и укажите `scopedObservation.profile.step` из `layout.profile`. Guard передаёт в Profile исходное подписанное доказательство, два адресных открытия и квитанцию заключительного Effect. Profile начинает чтение после сверки принятой записи Effect. Подтверждённое несовпадение UID закрывает операцию отказом. Ошибка чтения Kubernetes делает проверку недоступной.

Внешний Profile использует отдельный ServiceAccount с отключённым автоматическим монтированием токена, точный сетевой источник Guard и файлы под `/var/run/iori/workload-profile-owner`. Для подтверждений в формате 78 поставляются `material-authority-ca.crt`, `material-authority-client.crt` и `material-authority-client.key`. Пара для `coordinator` остаётся отдельной. Параметр `--kubernetes-token-audience` исключён из этой поставки.

### Внешний исполнитель Deployment D6

**Архивные форматы v11–v78.** Ниже до раздела об установке контроллера описан прежний протокол. В v79 отсутствуют отдельные процессы `iori-workload-effect-owner` и `iori-job-effect-owner`. В штатной установке `iori-controller` читает назначения из Iori API, ведёт журнал на PVC и исполняет Deployment и Job в своём цикле сверки. Сертификаты внешнего управляющего сервиса для этого не нужны. Состав работающей установки показан в [профиле контроллера](../../deploy/iori/files/kind/assignment-controller.yaml).

Внешний исполнитель описывает контракт площадки. Для него нужна поставка с непрерывной сверкой Deployment и отдельная база PostgreSQL с авторитетным primary, синхронной копией и владельцем WAL. `contracts/workload-fence.sql` задаёт схему, а логин `iori_workload_fence_runtime` получает `EXECUTE` на `pg_catalog.pg_control_system()`. Исполнитель проверяет права, индексы, ссылки и триггеры при подключении.

Поставка площадки резервирует Deployment с нулём реплик в namespace с именем `accountId` и закрепляет UID Namespace, Deployment и ServiceAccount `applicationId`. Метки селектора присутствуют у Deployment и в Pod template. Начальный слот имеет `iori.pro-robotech.io/workload-gate=bootstrap` и `iori.pro-robotech.io/workload-command=none`. Учётная запись владельца получает точечные `get` для Namespace и ServiceAccount и `get`/`patch` для закреплённого Deployment. Токен принадлежит контроллеру этого эффекта.

Внешний профиль владельца и его материалы проецируются только для чтения под `/var/run/iori/workload-effect-owner`. Следующие поля задают границы владельца и его зависимостей.

| Поля | Установка |
|---|---|
| `version`, `installationId`, `ownerId`, `targetId`, `timeout` | Версия `1`, точная область площадки и общий бюджет до `15s`. |
| `reader`, `control`, `readers` | Слушатели `8443` и `9443` с отдельными сертификатами и доверенным клиентским CA. В `readers` перечислите `peerUri` и `scopes` как у владельца планов. |
| `controller` | `id` канонического сервисного аккаунта Kaname, `controlPeerUri` доверенного координатора, `connection={origin,peerUri,tls}` на приватный gRPC Iori, `privateAudience` и `bearerFile`. Поставщик обновляет этот файл короткоживущим токеном именно указанного аккаунта. |
| `slot` | `accountId`, `projectId`, `applicationId`, `environmentId`, `componentId`, `clusterId`, `namespaceUid`, `serviceAccountUid`, `deploymentName`, `deploymentUid`, `selectorLabels`. |
| `kubernetes`, `render` | В `kubernetes` задайте `origin`, `caFile`, `tokenFile`. В `render` закрепите образ нативного launcher по digest в `carrierImage`, утверждённый `runtimeClassName`, `runAsUser`, `runAsGroup` и `readOnlyRootFilesystem: true`. |
| `planOwner`, `registry` | У `planOwner` отдельный mTLS-профиль `origin`, `peerUri`, `tls`. Для чтения метаданных образа у `registry` задайте `origin`, `caFile` и при необходимости пару `username`/`passwordFile`, ограниченную нужными репозиториями. |
| `proofs`, `signer` | `proofs={audience,keys}` по тому же формату и с той же аудиторией, что `runtime.assignmentProof` Iori. `signer={issuer,keyId,seedFile}` с отдельным 32-байтовым Ed25519 seed. Публичный ключ должен быть закреплён за `workloads`, точным `targetId` и `fenced_at_owner`. |
| `trustedRegistry` | Для выпуска Deployment в режиме trusted-build установите профиль проверки манифестов в том же формате, что `platform.registry` Iori. Закрепите mTLS-владельца, профиль окружения, ID, ревизию и digest политики. Обычное чтение OCI-конфигурации остаётся в `registry`. |
| `transitionSigner` | Для барьера смены политики trusted-build задайте `issuer`, `keyId` и `seedFile` отдельного Ed25519-ключа на 32 байта. Его публичный ключ закрепите в `runtime.trustedBuildTransition.proofs` Iori за этим `workloads`, `targetId` и `fenced_at_owner`. |
| `database`, `wal` | Доверенные `dsnFile` и `caFile`, параметры владельца WAL по схеме `platform.wal`. |

Запрос `attest` выбирает версию подписи по свежему `GetTarget`. Ожидающая смена политики требует точного `TrustedBuildState.transition`, подтверждённого WAL состояния `installed` и чтения того же Deployment по UID и версии ресурса. Для `pending_barrier` со статусом политики `closed` без `transition` подпись v1 выдаётся, только если авторитетный Iori явно вернул `transitionOpen=false`. Это сохраняет обычный барьер переназначения для мигрированной политики без digest. Обновите владельцев Deployment и Job до включения выдачи поля в приватном API Iori.

Для опубликованного перехода физическое открытие использует полный смешанный барьер, принятый Iori для той же пары поколения и ревизии. Новая запись шаблона trusted-build требует собственной актуальной OCI-аттестации для заявленного образа и нативного манифеста из утверждённого шаблона. Срок подписи открытия относится к переходу в состояние `open`. Kubernetes проверяет Pod, повторно созданный из уже утверждённого шаблона, через штатный защищённый admission. Проверка при записи Deployment выпускает новый допуск только для этой записи.

Поставка обновляет `contracts/workload-fence.sql` и образ владельца в согласованном закрытом переходе. Проверка запуска сверяет точное тело триггера. Перед возвратом к прежней схеме новый владелец подтверждает исход незакрытых резервов и физически закрывает допуск. История защищённых команд сохраняется.

В одном кластере владелец использует проецируемый токен выделенного ServiceAccount с аудиторией kube-apiserver. Путь `kubernetes.tokenFile` — `/var/run/iori/workload-effect-owner/kubernetes-token`. Профиль `fenceOwners` обращается к читателю на `8443`. Координатор использует управляющий Service на `9443` и `/v1/control`.

Для `measure-retirement` передайте в `kubernetes.retirementReadTokenFile` путь к отдельному удостоверению с правами `list` на `pods` и `apps/replicasets` в Namespace аккаунта. Политика площадки должна сохранять исключительность селектора слота и обязательные метки на его ReplicaSet и Pod. Читатель отправляет этот селектор со всеми запросами списка. Если отдельное удостоверение отсутствует, владелец возвращает `503` на запрос подтверждения вывода.

Координатор читает цель в Iori, закрывает старое ограждение, собирает подписанные наблюдения на общем времени, передаёт их в `ReportAssignmentBarrier` при смене назначения и перечитывает `GetTarget`. После перехода в `active` он передаёт полный комплект владельцу и подтверждает физическое открытие. Затем провижионер публикует утверждённый план, координатор получает отпечаток рендера и передаёт команду. Этот профиль исполняет `worker` и `web` без управляемого маршрута в заранее подготовленном слоте `linux/amd64`. Маршрутизируемому `web` нужна двухслотовая смена трафика, а Job — собственный журнал. [Протокол исполнителя](../product/production/platform-adapters.md#управление-внешним-исполнителем-deployment)

Внешний координатор на Go импортирует `github.com/PRO-Robotech/iori/pkg/controllerclient`. `OpenReader` даёт `ListTargets` и `GetTarget`, а `OpenReporter` открывает отдельное соединение для `ReportAssignmentBarrier` и `ReportStatus`. Задайте для каждого соединения точный HTTPS origin приватного gRPC, SPIFFE URI сервера, корневой CA, клиентский сертификат, идентификаторы контроллера и Account, private audience и ограниченный таймаут. `Credential` получает действующий исходный bearer этого контроллера от Kaname при вызове. Координатор сам выбирает время чтения, сохраняет тело отчёта вместе с idempotency key перед отправкой и повторяет эту пару после потери ответа. Клиент сверяет координаты квитанции, включая поколение, а для статуса также ревизию и sequence. Соединения установленных владельцев эффектов сохраняют доступ только к `GetTarget`. [Клиент контроллера](../../pkg/controllerclient/client.go)

Смена ServiceAccount контроллера требует отдельного профиля преемника в поставке площадки. Сохраняются адрес слота, идентичность владельца, назначение подписанта и общий журнал PostgreSQL. Координатор и `fenceOwners` переходят на профиль преемника при закрытом допуске. Преемник завершает незаконченный `closing` перед установкой ограждения своего поколения.

### Установить контроллер базового назначения

`iori-controller` получает назначение и точную ревизию по приватному gRPC Iori. До работы с Kubernetes он проверяет границы назначения и состояние ограждений. Создание, обновление и повторный запуск Deployment и Job выполняются в цикле сверки. Для них нет сетевого `POST /v2/control`. Встроенный обработчик сверяет UID namespace, ServiceAccount и объекта Kubernetes при выполнении операции. Запуск API, SQL-мигратора и пользовательского контейнера не требует такого доступа. [Конфигурация](../../internal/apiconfig/assignment_controller.go) · [Deployment](../../internal/apiconfig/assignment_embedded_workload.go) · [Job](../../internal/apiconfig/assignment_native_job.go)

В штатном Kind Deployment контроллера, проекции материалов, сетевой доступ и хранилище журнала создаёт закреплённый чарт. Контроллер читает профиль под `/var/run/iori/controller`. [Runbook Kind](openbao-kind.md#профиль-v78-и-граница-проверки) · [Шаблон контроллера](../../deploy/iori/templates/assignment-controller.yaml)

| Поля `config.json` | Что указать |
|---|---|
| `version`, `installationId`, `pollInterval`, `timeout`, `stateDirectory` | Версия `1`, ID установки, интервал от `1s` до `1m`, положительный таймаут до `30s` и путь `/var/lib/iori-controller`. |
| `iori` | Точные `controllerId`, `accountId`, `privateAudience`, абсолютный `bearerFile` и `connection` с `origin`, `peerUri` и `tls` с полями `caFile`, `certificateFile` и `keyFile`. |
| `proofs` | `audience` и `keys` с открытыми ключами Ed25519 в формате `runtime.assignmentProof`. Установите точные области `kind/targetId/fenced_at_owner` по составу ограждений. |
| `environments` | Для фиксированного окружения укажите `address` с `accountId`, `projectId`, `applicationId`, `environmentId`. Для Deployment нужен `embeddedWorkload` с начальным слотом. Для автоматического обнаружения новых аккаунтов, приложений и Job используйте поставляемый профиль `accountTemplate.installationWorkload`. |

Владелец `kind: workloads` указывает `workloadComponentId` из утверждённой спецификации. Удалённый `control` отклоняется даже при наличии выданного клиентского сертификата. Контроллер сохраняет команду до вызова Kubernetes и при восстановлении сверяет её с текущим назначением. Старые шаблоны с отдельным исполнителем необходимо заменить штатным профилем. Для Job штатный чарт подставляет `installationWorkload.job.native` при `nativeJobs.enabled=true`. Прямое перечисление `kind: jobs` или внешнего `job.control` не поддерживается.

Если подтверждение Deployment потерялось и незавершённая команда удерживает проверку ограждения, контроллер снова подтверждает ту же ревизию в Iori и передаёт владельцу сохранённую команду через `recover`. Владелец завершает только существующую запись журнала по наблюдаемому состоянию Kubernetes. Неопределённый результат удерживает проверку закрытой. Перед продолжением контроллер перечитывает всю группу владельцев. Обновляйте контроллер и владельца workloads совместно для этого протокола.

Для Job укажите `jobComponentId` у одного владельца `kind: jobs` с устойчивым журналом запусков. Контроллер сверяет компонент и ключ запуска с точной ревизией, затем вызывает `start` и `settle` у закреплённого владельца после открытия всех ограждений. При повторе используется тот же `runKey`. Терминальный исход сохраняет первоначальные поколение и ревизию исполнения. Настройте этот компонент при подготовке enrollment. Для смены привязки предусмотрите отдельный защищённый state directory нового экземпляра, назначение в `pending_barrier` и тот же устойчивый журнал владельца Job. Сохраните прежнее состояние до подтверждения перехода.

Выдайте контроллеру `reportstatus` на точный Environment. Для нового поколения он создаёт курсор отчётов до активации барьера и хранит его в том же защищённом каталоге. Подтверждённый исход Job попадает в отчёт для всей декларации. Соседние компоненты без собственных наблюдений передаются как `pending`. Квитанция сообщает о принятом отчёте, а `Ready` определяется независимым чтением Iori. При потере ответа контроллер повторяет сохранённый отчёт. Если в активном поколении утрачен журнал, проведите авторизованный переход через новое `pending_barrier`, чтобы начать новую последовательность отчётов. [Выдачи контроллера](../../deploy/kaname/README.md)

Контракт внешнего `bearerFile` требует короткоживущий токен Kaname того же контроллера, аккаунта и приватной аудитории. Клиент перечитывает файл при запросах. Штатный профиль Kind использует доставляемые платформой OAuth-удостоверения. Сетевой профиль разрешает только приватный Iori, назначенных владельцев и DNS.

Хранилище журнала контроллера сохраняет UID, GID и права файлов. Ему нужны эксклюзивный `flock`, атомарный `rename` и `fsync` для файла и каталога. Для каталога `journal` закреплены UID и GID `65532` и режим `0700`. Совместимость `fsGroup` и CSI подтверждается на том же PVC при замене Pod.

Чарт задаёт стратегию `Recreate`. Журнал удерживает блокировку на время работы процесса и остаётся на PVC. Приёмка сверяет точные назначения и открытые ограждения до и после замены Pod с тем же хранилищем. В протоколах владельцев для этого служат `read-open` у маршрута и Deployment и `read_open` у Job.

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

Для штатного scoped Deployment добавьте в Vault Guard `scopedObservation.{slot,opening,plan,profile,deployment}`. Скопируйте `slot` и `opening` из записи API. Укажите начальный `plan.layout` с шагами `1,2,3` и `profile.step=4`. Блоки `deployment.effect` и `deployment.projection` закрепляют отдельные HTTPS-входы и клиентские сертификаты. В `deployment.pod` задайте `step=17` и `receipt.{ownerUri,keyId,seedFile}` для подписанта Pod. Guard использует собственный клиентский сертификат и bearer для приватного Iori. В `deployment.pod.authority` закрепите подключение к входу API `11443` с отдельным клиентским удостоверением `spiffe://iori-kind.local/ns/prt-iori/sa/iori-scoped-workload-guard`. Чтение Kubernetes и журнала Metadata принадлежит инфраструктурному контроллеру. Старые `observation.kubernetes`, `observation.audit` и `observation.material.kubernetes` отклоняются при разборе профиля. При открытии окна Iori передаёт Guard канонические данные рендера, включая записи вывода маршрутов. Их дайджест подписан в окне и сверяется по заключительному `GetTarget`. [Сборка удалённого маршрута](../../internal/apiconfig/vault_workload_scoped_route_linux.go) · [Привязка окна](../../internal/workloadobservation/guard_coordinator_signed.go)

Внешний режим с Metadata включается отдельно от штатной установки Kind. В `api.workloadObservationReaders[]` укажите тот же URI, отпечаток SPKI, экземпляр Pod и область приложения. Установите `targetId: initial-workload` и добавьте `deployment` с точными `projectId`, `environmentId`, `componentId`, `deploymentName`, `deploymentUid` и `selectorLabels`. Для нескольких окружений одного приложения создайте отдельные записи с тем же SPKI. Поле `configMaps` запрещено. В `api.workloadPodAudit` укажите существующий `claimName` доверенного журнала в `prt-iori`, `webhookName` и `podCreator`. Файл `audit.jsonl` с полными строками Metadata монтируется только в контейнер контроллера для чтения. В штатном Kind используется сохранённое подтверждение CREATE и этот том не требуется.

После резервирования шага Guard передаёт в Iori API имя и UID Pod, отпечаток установленной привязки и типизированное подтверждение ожидаемого запуска. Контроллер сопоставляет их с событием CREATE и текущими Namespace, ServiceAccount, Pod, ReplicaSet и Deployment. Ответ ограничен этим запросом и действующим окном. Подтверждённое несовпадение запрещает выдачу. Недоступность журнала или устаревший ответ прерывают попытку. Для повторной выдачи требуется новое подтверждение.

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

#### Внешнее подтверждение прав одного Deployment

В штатной установке Kind дополнительных прав для этого режима нет. Для отдельного Deployment используйте профиль `vault-projection-proof` процесса `iori-proxy`. Выберите ровно один вариант в `proof`.

| Назначение | Параметр профиля | ServiceAccount для подключения к API |
|---|---|---|
| Чтение Guard до и после проверки Pod | `scopedObservation` | `iori-scoped-vault-proof` |
| Подписанное чтение ACL для Deployment | `projectionMetadata` | `iori-deployment-vault-proof` |

В обоих вариантах задайте `controllerObservation: true`. В `proof.controllerAuthority` закрепите `origin` равным `https://iori-api-projection.prt-iori.svc.cluster.local:11443` и `peerUri` равным `spiffe://iori-kind.local/owners/iori-api`. В `tls` задайте пути к CA сервера, отдельному клиентскому сертификату с URI `spiffe://iori-kind.local/ns/prt-iori/sa/<ServiceAccount из таблицы>` и его ключу. Входящие сертификаты, удостоверение для журнала WAL, клиенты чтения материалов и привязки окружения остаются отдельными. Подмена ключа или назначение удостоверения другой роли прерывает чтение.

В `api.workloadObservationReaders[]` укажите `callerUri`, `spkiSha256`, `podInstance`, `targetId: initial-workload`, `accountId`, `applicationId`, `namespaceUid` и `serviceAccountUid`. Вложенный `proof` содержит `projectId`, `environmentId`, `componentId`, `serviceAccountId`, `clientId` и `ruleDigests`. Выберите действующие идентификаторы `sva` и `soc` одной федеративной регистрации Kaname. Не задавайте `configMaps` и `deployment`. Один URI и ключ удостоверяют одну роль. Для неё разрешён один точный выбор на приложение. Для самого читателя используйте метки `app.kubernetes.io/name` с именем роли из таблицы и `app.kubernetes.io/instance` со значением `podInstance`.

Для `ruleDigests` используйте от 1 до 64 уникальных SHA-256 в лексикографическом порядке. Каждый элемент — 64 строчные шестнадцатеричные цифры от полного разрешённого массива правил в формате JSON без пробелов и завершающего перевода строки. Порядок правил должен совпасть с утверждённым запросом. Каждое правило содержит `capability` со значением `read` и затем `path`. Пустому набору соответствует `[]`. Подмножества требуют собственного разрешения. Расширять `vaultProjectionAuthority.callerUris` для этих клиентов запрещено.

Через `POST /internal/iori/v1/vault-projection-proof` API принимает только запрос для утверждённой области, привязанный к ревизии WAL. До чтения ACL и после него API проверяет регистрацию Kaname и получает от инфраструктурного контроллера подтверждение обоих UID. При отказе, истёкшем сроке или смене привязки подтверждение не выдаётся. Клиенту недоступны содержимое политики OpenBao и отдельные операции наблюдения Kubernetes. В `vault.openBao` остаётся только публичный `issuer`. Сведения о прежних сущностях Vault, токены, полномочия чтения профиля и файл подтверждения OpenBao слушателю не передаются. При переходе с прежней политики внешней установки контроллер сначала должен подтвердить в журнале действующую политику клиента `soc`.

В читателе `vault-projection-proof` заполните `proof.scopedObservation` теми же `slot`, `opening` и публичным профилем `proof`. Укажите входящие `guardPeerUri` и `guardPeerKeySha256`. Приватный профиль Projection привяжите через `claimPeerUri`, `claimPeerKeySha256`, `coordinator`, `privateAudience` и `bearerFile`. В `receipt` задайте отдельного подписанта Projection, а в `plan`, `profile` и `effect` — отдельные `ReadOwner` для физических чтений. Укажите один Deployment в `workloads`, публичный `vault.openBao.issuer` и `runtimeBindingAuthority`. Если у защищённого Guard другой KV mount, задайте `guardKvMount`. При использовании базы через Vault задайте `databaseBindingAuthority`. [Конфигурация Projection](../../internal/apiconfig/scoped_vault_projection_owner.go)

`proof.scopedObservation.coordinator` подключается к приватному входу Iori на порту `9443` в Kubernetes. `runtimeBindingAuthority` подключается к отдельному входу `vaultProjectionAuthority` на порту `11443`. Укажите разные `origin` и `peerUri` для этих входов и выделите каждому соединению свой клиентский сертификат. URI клиента `runtimeBindingAuthority` входит в `vaultProjectionAuthority.workloadEnrollments[].callerUris` нужного workload. [Конфигурация входов Iori](../../internal/apiconfig/vault_projection_authority.go)

### Подписанное окно чтения ACL для Deployment

Включайте профиль одновременно в `iori-api`, `iori-workload-plan-owner`, `iori-workload-effect-owner` и выделенном слушателе `vault-projection-proof` в `iori-proxy`, который обслуживает запросы чтения Deployment из `proof.workloadCallers`. Используйте один закреплённый выпуск. Этот экземпляр Projection обслуживает один `workloads[].deployment`. Для чтения Guard используется экземпляр с `proof.scopedObservation`.

| Компонент | Конфигурация |
|---|---|
| Iori API | В `runtime.scopedObservation.projectionMetadata[]` закрепите `id`, `target`, `opening`, `effectOwnerId`, профиль workload, UID Namespace и ServiceAccount, а также `serviceAccountId`, `clientId`, `kvMount` и `vaultAudience`. `projection` и `effect` задают `profile` и `peerKeySha256` своих соединений с приватным API. В `plan` укажите `peerUri`, `peerKeySha256` и `ownerUri` для запроса резервации Plan. |
| Plan | В `scopedObservation.projectionMetadata` укажите `slot`, `opening`, `receipt`, `effect`, `coordinator` и `serviceAccountId`/`clientId` workload. `peerUri` и `peerKeySha256` закрепляют TLS-клиента Projection→Plan. `lifecyclePeerUri`, `lifecyclePeerKeySha256` и `privateClientId` повторяют профиль Projection→Iori, к которому привязан запрос открытия. |
| Effect | В `projectionMetadata` укажите `slot`, `opening`, `receipt`, `coordinator` и `bearerFile`. `planPeerUri` и `planPeerKeySha256` закрепляют клиентский сертификат из соединения Plan→Effect. `coordinator` и `bearerFile` используют отдельную регистрацию Effect→Iori. |
| Projection | В `proof.projectionMetadata` укажите `slot`, `opening`, `receipt`, `coordinator`, `plan`, `privateAudience`, `privateClientId` и `bearerFile`. Укажите отдельные клиентские TLS-пары для `coordinator` и `plan`. `coordinator` использует тот же закрытый адрес и URI сервера Iori, что чтение цели этого Deployment. |

Скопируйте один `opening` во все четыре конфигурации. `coordinatorUri` закрепляет URI подписанта Projection. Задайте семь ролей в порядке `effect, plan, effect, projection, effect, plan, effect`. Каждый шаг со второго зависит от предыдущего. Для каждой из трёх ролей закрепите постоянные URI, ID ключа и публичный ключ, соответствующие её `receipt`. Корень окна использует установленный ключ Iori. Записи Claim, принятия ACL и Seal хранятся в том же ограниченном журнале etcd, что окна Guard. Идентификаторы TLS, ключи подписания и идентификаторы OAuth сверяются при запуске.

Проверьте успешное чтение из OpenBao для точной ревизии, цепочку из семи квитанций и принятие шагов `1, 3, 4, 5, 7` в журнале. Повторите с заменой ACL между окнами чтения, отзывом профиля и повторной отправкой Seal. Для успешного результата Projection должен после Seal подтвердить тот же снимок применённой ACL. [Конфигурация Iori API](../../internal/apiconfig/projection_metadata_lifecycle.go) · [Чтение Projection](../../internal/vaultprojection/workload_metadata.go)

### Подключение узлового relay маршрута D6

Узловой relay — часть внешнего контракта RouteEdge. `kubeobserve.SandboxRelay` выполняется на том же Linux-узле, что и доверенный containerd. Поставка узла ограничивает доступ к Unix-сокету CRI и закрепляет UID процесса runtime. Kubernetes-удостоверение relay имеет точечные `get` для Namespace, Pod и ServiceAccount. Профиль закрепляет UID namespace, метки workload, имя контейнера и один порт приложения. CRI-доступ и streaming URL остаются внутри узла.

Для закреплённого containerd настройте streaming server на явном loopback-адресе и порте. Включите `enable_tls_streaming` и укажите сертификат с SAN точного loopback IP и ключ через `x509_key_pair_streaming`. Настройте relay на тот же HTTPS origin и выделенный корень доверия. На проверенной версии K3s `v1.34.13+k3s1` параметры применяются в секции `plugins."io.containerd.grpc.v1.cri"` через `config-v3.toml.d/*.toml`. После настройки подтвердите совместимость штатных CRI-потоков узла. Relay требует TLS 1.3 и протокол `v4.channel.k8s.io`. [Шаблон K3s v3](https://github.com/k3s-io/k3s/blob/v1.34.13%2Bk3s1/pkg/agent/templates/templates.go#L163-L179)

Владелец HTTPS связывает вызов relay с подтверждённым `routeledger.Claim`. Для D6 требуются один запрос на открытый поток, независимое подтверждение результата и сохранённый снимок владельца маршрута с тем же Pod UID. В проверке подмените UID при неизменном имени Pod, проверьте отказ для `hostNetwork`, затем повторите измерение на новом UID и сравните фактический ответ приложения. [Контракт маршрута D6](../product/production/platform-adapters.md#маршрут-и-доказательство-пробы)

Внешний HTTPS-процесс подключает `routeedge.Handler` для одной пары hostname и адреса маршрута. TLS завершается на этом процессе. Он принимает согласованный SNI и Host по TLS 1.3. Площадка передаёт доверенный резолвер для соответствия `clusterId/namespaceUid/podUid` точному сервисному профилю relay. Настройте таймауты HTTP-сервера и явные лимиты размеров запроса, ответа и одновременных обработок. Профиль пересериализует один HTTP/1.1 запрос к sandbox и сохраняет завершение до выдачи `Iori-Request-Id`. Потоковые upgrades и trailers требуют отдельного профиля. [Контракт HTTPS-владельца](../product/production/platform-adapters.md#маршрут-и-доказательство-пробы)

При первом запуске примените `deploy/postgresql/20261205170000_route_ledger.sql` к отдельной базе внешнего владельца под администраторской ролью. Для существующего журнала остановите выдачу новых допусков старой группой, завершите уже отправленные запросы в пределах окна остановки и снимите старые процессы с входа. Примените обновлённый SQL к той же базе и запустите новую группу. Колонка `http_outcome` допускает существующие строки без HTTP-результата. Запуск проверяет точное определение триггера и разрешения роли, поэтому обновление выполняется одной группой. Незавершённые записи остаются в журнале после перезапуска.

Редакция контракта с `iori_route.rollout_slots` также заменяет проверку `pool` и `pool_command_id`. Двоичные файлы, открывающие этот журнал, должны соответствовать обновлённой схеме. Обновите ограничение исходов журнала применением `contracts/route-ledger.sql` перед установкой владельцев с поддержкой `deactivate`. Обновление сохраняет ранее опубликованные пулы и квитанции. Новый двухслотовый маршрут регистрируется в журнале без действующего трафика старого профиля. Перед передачей `slotEpoch` обновите писателей и читателей снимков workload. [Контракт слотов](../product/production/platform-adapters.md#ограждение-двух-слотов-https)

### Владелец снимков снятого маршрута D6

Архивный пакет v15 содержит `iori-retired-route-owner` и `contracts/route-ledger.sql`. Это контракт внешнего журнала маршрута и отдельной поставки площадки. Внешний HTTPS-процесс, управляющий адаптер и владелец снимков используют одну логическую базу журнала по точному `targetId`. Перед применением контракта создайте три ограниченные PostgreSQL NOLOGIN-группы с наследуемыми правами. `iori_route_runtime` обслуживает трафик и команды. `iori_route_snapshot_reader` читает точные снимки, `iori_route_snapshot_collector` фиксирует новый снимок через SQL-функцию. Создайте отдельный логин для каждой роли. Группам требуется `EXECUTE` на `pg_catalog.pg_control_system()` для подтверждения WAL. Используйте для WAL отдельное mTLS-удостоверение. [Журнал и удалённый WAL](../product/production/platform-adapters.md#маршрут-и-доказательство-пробы)

Владелец схемы связывает каждый логин снимков с одной областью через `iori_route.snapshot_access`. `login_oid` берётся из `pg_roles`, `scope` повторяет полный ключ маршрута. Поля ключа имеют вид `InstallationID`, `TargetID`, `RouteID`, `RouteVersion`, `Address` с полями `AccountID`, `ProjectID`, `ApplicationID`, `EnvironmentID`. Для читателя задайте SQL `NULL` в `controller_id`. Для сборщика задайте точный ID контроллера, привязанный к его SPIFFE URI. При ротации логина удалите его старую привязку и привяжите новый OID. После логического восстановления заново сверяйте OID логинов и их области. При обновлении снимите старые процессы с входа, отключите их логины и завершите оставшиеся SQL-сессии до смены прав. Сверьте WAL изменений с физической репликой перед запуском новой группы. [Контракт PostgreSQL](../../deploy/postgresql/20261205170000_route_ledger.sql)

Профиль версии 1 закрепляет digest образа, `listener.address=0.0.0.0:8443`, `installationId`, `targetId`, таймаут до `3s` и mTLS-профили. Проекции под `/var/run/iori/retired-route-owner` передают конфигурацию, цепочки TLS и отдельные материалы PostgreSQL и WAL.

Сетевой профиль ограничивает вход точными клиентами. Исходящий доступ ограничен PostgreSQL, владельцем WAL и DNS. `platform.evidence.targets` сохраняет `ownerId` действующего маршрута и добавляет `retirementOwnerId` отдельного читателя. Обе цели связываются с одной точной областью, ID и версией маршрута.

### Управляющий владелец маршрута D6

Архивный пакет v16 описывает отдельного `iori-route-effect-owner` для одной пары маршрута и контроллера. Этот профиль требует поставки площадки. Используйте общую логическую БД `contracts/route-ledger.sql` с владельцем HTTPS и владельцем снимков. Выделите управляющему процессу собственный логин группы `iori_route_runtime`. При смене контроллера запустите отдельный профиль для его ID и SPIFFE URI с той же областью журнала. Старый профиль проверяет назначение при каждом вызове. Обновляйте PostgreSQL-контракт и процессы журнала согласованной группой. [Роли журнала](#владелец-снимков-снятого-маршрута-d6)

В `config.json` укажите `version: 1`, `installationId`, `targetId`, `timeout` до `15s`, точный `slot` маршрута, `database` и `wal`. В `control` укажите `address: "0.0.0.0:8443"`, `certificateFile`, `keyFile` и `clientCAFile`. Профиль `controller` содержит `id`, `controlPeerUri`, `privateAudience`, `bearerFile` и `connection` с адресом и закреплённым SPIFFE URI приватного gRPC Iori. Ротация файла bearer используется при следующем `GetTarget`. В `proofs` установите аудиторию и открытые ключи всего барьера. Объект `signer` с `issuer`, `keyId`, `seedFile` указывает на 32-байтовый Ed25519 seed своего `routes/targetId/fenced_at_owner` из этого набора. [Загрузчик профиля](../../internal/apiconfig/route_effect_owner.go)

Профиль проецирует `config.json` и отдельные материалы слушателя, PostgreSQL, WAL, приватного Iori и подписи `fence-signing-seed` под `/var/run/iori/route-effect-owner`. NetworkPolicy закрепляет точные удостоверения и адреса внешнего контроллера и владельцев, а TLS сверяет DNS SAN и SPIFFE URI.

Для публикации и восстановления пула задайте `pool.workloadTargetId` и два объекта `pool.placement` и `pool.workload` с параметрами `origin`, `peerUri`, `tls`. Назначьте владельцу маршрута отдельное удостоверение для каждого чтения. Разрешите эти удостоверения у владельцев размещения и `instances` в точной области установки, аккаунта и проекта. Дополните egress NetworkPolicy адресами этих владельцев. Поставка площадки подключает дополнительные ключи `pool-placement-ca.crt`, `pool-placement-client.crt`, `pool-placement-client.key`, `pool-workload-ca.crt`, `pool-workload-client.crt`, `pool-workload-client.key`. Установка без `pool` обслуживает ограждение и снятие, а команды публикации требуют этого профиля. [Владелец наблюдений workload](#владелец-истории-workload-d6)

Контроллер вызывает `close-gate`, читает `measure-closed` у владельцев и выбирает общую точку целым числом миллисекунд. Точка должна быть не раньше последнего точного `closedAt` и уже наступить на часах владельца. `attest-closed` подписывает измеренный checkpoint. При новом назначении передайте полный барьер в Iori, затем тот же набор доказательств в `open-gate`. Для следующей ревизии действующего назначения используйте свежий полный набор для её пары. После потери ответа `read-open` восстанавливает состояние точной открытой пары. Для снятия маршрута после открытия вызовите `withdraw` с эпизодом, CAS-версией и стабильным ID команды, затем соберите снимок владельца и отправьте `ReportStatus`. [Контракт управления](../product/production/platform-adapters.md#управляющий-владелец-маршрута)

### Связь владельцев маршрута и Deployment

Двухслотовый профиль относится к внешнему контракту RouteEdge. Его поставка резервирует два Deployment с разными UID и селекторами. Оба `workloads` target и `routes` target входят в защищённый инвентарь. Журналы `contracts/workload-fence.sql` и `contracts/route-ledger.sql` берутся из одного кандидата. Журнал закрепляет неизменяемую привязку физического слота к маршруту. Этот переход требует проверки на целевой площадке.

В `rollout.slots[]` владельца маршрута укажите для каждого физического слота `targetId`, `clusterId`, `namespaceUid`, `deploymentUid`, `permitPeerUri` и `settlementOwner`. Последний содержит `origin`, `peerUri` и `tls` с собственной клиентской парой и CA. Для обоих слотов нужны отдельные клиентские роли. В каждом `iori-workload-effect-owner` заполните `rollout` с `targetId` владельца маршрута, `routeId`, `routeVersion`, `permitOwner` и `settlementPeerUri`. Внешний `targetId` workload-владельца остаётся физической целью этой записи. `rollout.permitOwner` содержит `origin`, закреплённый URI сервера и отдельную клиентскую TLS-пару. Согласуйте её SPIFFE URI с `permitPeerUri` соответствующего слота и SPIFFE URI читателя исхода с `settlementPeerUri`.

Сетевые правила открывают владельцам Deployment только управляющий вход маршрута, а его egress — только к reader Service обоих владельцев. Клиентские сертификаты привязаны к точному слоту. Контроллер регистрирует слоты через `enable-rollout` после открытия ограждения. Действующий пул и историю переключений подтверждает владелец маршрута.

### Первичная публикация HTTPS-пула контроллером

Для базовой политики добавьте `routedBootstrap` внутрь записи нужного Environment в `environments`. Подготовьте два физических слота по инструкции выше и [наблюдателя двухслотовой выкладки](#наблюдатель-двухслотовой-выкладки) для выбранного слота. Владельцы обоих Deployment и владелец маршрута входят в полную группу `owners` со своими ключами доказательств. Для двух физических слотов опустите `workloadComponentId`.

| Поля `routedBootstrap` | Что указать |
|---|---|
| `componentId`, `routeId`, `routeVersion` | Компонент `web` и точные `route.id` и `route.version` из декларации. |
| `routeTargetId` | Цель `kind: routes` из `owners`. |
| `slots` | Ровно две записи `targetId`, `clusterId`, `namespaceUid`, `deploymentUid` из профиля маршрута. Каждый `targetId` соответствует отдельному владельцу `kind: workloads` из `owners`. |
| `bootstrapTargetId` | `targetId` слота, который будет применён и начнёт принимать запросы. |
| `sampler` | `origin`, `peerUri` и `tls` в формате `iori.connection`. Закрепите серверное и клиентское SPIFFE-удостоверения и origin отдельно от Iori и каждого `owners[].control`. Разрешите контроллеру egress к этому сервису и внесите URI клиента в `binding.callerUri` API наблюдений. |
| `nativeSampler` | Для координации узлового наблюдения контроллером укажите `evidenceTargetId` из узлового профиля и `connection` с выделенными origin, `peerUri` и `tls`. Внесите `evidenceTargetId` в `owners` как защищённую цель `workloads`. Для узловой части предусмотрен [отдельный профиль контроллера](#узловой-снимок-одного-deployment). Укажите `managedRoute` и согласуйте `callerUri` и `listenerUri` с привязкой API наблюдений. |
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

### API наблюдений RouteEdge

Профиль двухслотовой выкладки предназначен для площадок с заранее выделенными Deployment. Обычная установка Kind использует `ordinaryStatus` и управляемый HTTPS. Дополнительные узловые наблюдатели для этого пути не нужны.

Начиная с v78 архивная команда `routed-workload-sampler` отклоняется до вывода манифестов. Старый шаблон передавал токен Kubernetes в контейнер API и ссылался на удалённый параметр `--sampler-config`.

Каждой роли наблюдения соответствует один API и один контроллер. Для обычного снимка слота они работают в двух контейнерах общего Pod. Для узлового снимка им нужны разные Pod на одном узле. У внутреннего API есть только серверное удостоверение и клиентский CA. Контроллер читает Kubernetes и публикует результат в разрешённый ему журнал.

| Контейнер | Запуск и монтируемые материалы |
|---|---|
| API наблюдений | `iori-workload-readback --observation-api-config /var/run/iori/observation-api/config.json`. Файл содержит `version: 1`, `listen` и `binding`. В `listen` укажите `address`, `certificateFile`, `keyFile` и `clientCAFile`. Входящий TLS 1.3 с проверкой клиентского сертификата и точного SPIFFE URI. |
| Контроллер слота | `iori-api infrastructure-controller --config /var/run/iori/control-input/route-observation.json`. В файле `version: 1`, `binding`, `kubernetes`, `routeOwner`, `planOwner`, `runtimeReader` и `publisher`. |
| Узловой контроллер | Для узлового Pod используйте `iori-api infrastructure-controller --config /var/run/iori/control-input/native-route-observation.json`. Только этому контроллеру доступны его узловые источники, аудит и удостоверение публикации исходного снимка. |

Задайте `automountServiceAccountToken: false` и проецируйте токен Kubernetes только в контейнер контроллера. У него нет сетевого порта для приёма команд и серверного ключа API. API не получает токены, файлы аудита, доступ к процессам узла или тома с данными контроллера. Для каждой пары выделите отдельный том для Unix-сокета в `/run/iori/route-control`.

- Для обычного слота используйте `emptyDir` в памяти и одинаковый непривилегированный UID у API и контроллера. API создаёт каталог `api` с режимом `0700` и сокет `api/controller.sock` с режимом `0600`. Параметр `node` здесь запрещён.
- Для узлового снимка укажите один и тот же объект `"node": {"apiUID": 65532, "groupID": 65531}` в `binding` API и на верхнем уровне профиля контроллера. Числа приведены для примера. Выделите непривилегированный UID для API и отдельный ненулевой основной GID для пары. Контроллер использует UID 0 и этот GID, поскольку ему доступен защищённый файл области runtime guard. Только ему нужен `hostPID: true`, чтобы сопоставить процесс guard с его экземпляром. Оба процесса должны находиться в одном пользовательском пространстве имён Linux. Указания одной дополнительной группы через `fsGroup` недостаточно.
- Для двух Pod чарт площадки должен предоставить отдельный общий том на этом узле с поддержкой Unix-сокетов, `flock` и атомарного `RENAME_NOREPLACE`. Только API получает запись. Контроллеру достаточно чтения и обхода каталогов. Если корень тома наследует GID через setgid, он должен совпадать с `groupID`. Оба процесса используют собственный `/proc/self/fd`. API сам создаёт каталог `api` с режимом `0750` и публикует готовый сокет с режимом `0660`. Каждая сторона сверяет UID и основной GID собеседника через `SO_PEERCRED`. Подмена группы или владельца останавливает обмен. При запуске контроллера раньше API он ждёт появления сокета.

В `binding` укажите `native`, `installationId`, `workloadOwnerId`, `slotTargetId`, `evidenceTargetId`, `controllerId`, `slot`, `routeTargetId`, `routeId`, `routeVersion`, `callerUri`, `listenerUri` и `timeout` до `3s`. Используйте `native: false` для слота, `native: true` для узлового снимка. Закрепите UID Namespace, ServiceAccount и Deployment, имена и селектор в [профиле слота](kubernetes-readback.md#наблюдение-закреплённого-deployment). `callerUri` принадлежит клиенту API, `listenerUri` должен совпадать с серверной парой. Для узлового контроллера укажите те же поля в его собственном профиле. Он выводит идентификатор контроллера из `controller.id` и данные маршрута из `managedRoute`.

Контроллер забирает из локальной очереди задание на наблюдение установленного слота. Обе стороны проверяют отпечаток своей привязки, тип наблюдения, область команды и срок. Повторное использование результата другого запроса исключает одноразовый идентификатор. Оба чтения относятся к одному окну одного экземпляра. После потери окна откройте новое. Старые режимы запуска с прямым Kubernetes-клиентом в процессе API исключены.

### Узловой снимок одного Deployment

Узловой инфраструктурный контроллер использует профиль `native-route-observation.json` и узловой runtime guard. Профиль `version: 1` закрепляет `installationId`, `workloadOwnerId`, `slotTargetId`, `evidenceTargetId` и таймаут до `3s` на зависимость. `slot` и `render` совпадают с профилем физического Deployment. Требуются утверждённый RuntimeClass и `readOnlyRootFilesystem: true`. Этот узловой профиль квалифицируется отдельно от поставки Kind. [Контракт узлового guard](runtime-guard.md)

Укажите согласованные с физическим слотом `registry`, `controller`, `kubernetes`, `planOwner` и `profileAuthority`. Kubernetes-чтение и проверка профиля закрепляют origin одного кластера. В обязательном `profileAuthority.directProjection` задайте отдельное mTLS-удостоверение владельца проекции в `owner={origin,peerUri,tls}` и точный профиль OpenBao в `origin`, `namespace` и `ioriKvMount`. У чтения цели контроллера своё удостоверение. У `publisher` отдельный origin и клиентская TLS-пара с полномочием публикации в журнал группы `evidenceTargetId`. `runtime` указывает локальный Unix-сокет containerd, `nodeName`, точный `peerUid`, защищённый файл области guard, `birthOwner` с mTLS, `launcherSha256` и `applications` с SHA-256 исполняемого файла для каждой разрешённой прямой ссылки OCI по digest. [Допуск запуска](launcher-admission.md)

Если `profileAuthority.planOwner` указывает на упакованный `iori-workload-plan-owner`, установите `profileAuthority.orderedProfileRead: true`. Упорядоченный запрос связывает начальное ограждение с чтением плана в одном пакете. Владелец плана повторно проверяет ограждение после чтения материала, а узловой наблюдатель сверяет его ещё раз после проверки живого профиля. Внешний владелец может обслуживать этот режим при поддержке [того же контракта упорядоченного чтения](../product/production/platform-adapters.md#формат-закрытого-интерфейса).

Настройте kube-apiserver на Metadata-only аудит создания Pod в выделенном активном журнале. В `audit` укажите абсолютный `path`, точное имя финального validating webhook `webhookName` и полный Kubernetes username создателя `podCreator`. Файл должен быть обычным, с одной жёсткой ссылкой, владельцем root или UID наблюдателя и правами `0400`, `0440`, `0600` или `0640`. Каталоги защищены от подмены. Владелец журнала дописывает записи в конец активного файла. Наблюдатель проверяет полный префикс до границы снимка в пределах 32 МиБ. Если журнал за это время вырос, наблюдатель заново проверяет хеш этого префикса. Изменение префикса, незавершённая строка на границе, подмена файла, потеря записи при ротации и неоднозначное подтверждение завершают попытку отказом.

Укажите `podResourceVersions: "native-etcd-monotonic"` для квалифицированной установки с одним монотонным доменом ревизий встроенного Pod API в etcd. Дайте выделенному читателю `watch` на `pods` в namespace аккаунта в дополнение к его праву `list`. Ведите LIST и WATCH через один закреплённый origin API в общий домен etcd. Используйте тот же namespace и селектор. Перед восстановлением или переключением на другой домен остановите издателей и закройте незавершённые окна. Возобновляйте публикацию после проверки монотонности и закрытия прежних свидетельств для новых отчётов. Если поле опущено, наблюдатель требует совпадения `resourceVersion` двух полных LIST. [Встроенный versioner kube-apiserver](https://github.com/kubernetes/kubernetes/blob/v1.34.13/staging/src/k8s.io/apiserver/pkg/storage/api_object_versioner.go#L25-L85) · [Версии в Kubernetes 1.34](https://v1-34.docs.kubernetes.io/docs/reference/using-api/api-concepts/#resource-versions) · [Восстановление etcd](https://etcd.io/docs/v3.6/op-guide/recovery/#restoring-with-revision-bump)

Контроллер открывает окна через `nativeSampler` на API узлового наблюдения. Путь этого запроса — `POST /v1/rollout/native-workload:sample`. Он выбирает общую точку внутри окна слота, узлового окна и срока маршрута после успешной HTTPS-пробы. Если одно из окон закрылось, контроллер повторяет наблюдение целиком. В статус попадает подтверждённая квитанция с `snapshotId`, `observedAt` и точным набором готовых `instanceIds`. Разовый запуск и диалог через стандартные потоки с v78 исключены.

### Наблюдатель двухслотовой выкладки

В `route-observation.json` закрепите публичную привязку `binding` из [конфигурации API наблюдений](#api-наблюдений-routeedge). `slot` совпадает с профилем писателя. `evidenceTargetId` закрепляет цель опубликованного наблюдения. Время каждого чтения должно попадать в интервал запроса к Kubernetes, а выбранная точка должна находиться между чтениями. Обязательны версии обеих выборок. [Версия коллекции Kubernetes](https://kubernetes.io/docs/reference/using-api/api-concepts/#resource-versions) может измениться при тех же версиях отдельных объектов. Наблюдатель сверяет точные UID и версии объектов, состав Pod, Ready и контейнеры. Для доказательства непрерывности между снимками применяется отдельная узловая проверка LIST и WATCH, описанная выше.

Для `routeOwner`, `planOwner`, `runtimeReader` и `publisher` задайте по отдельному `origin`, `peerUri` и клиентской паре `tls`. У каждого канала свой SPIFFE URI. URI клиентской пары `routeOwner` внесите в `observerPeerUri` соответствующего слота маршрута. NetworkPolicy разрешает наблюдателю точный Service владельца маршрута. `planOwner` читает утверждённый план физического слота, `runtimeReader` — историю независимого владельца фактического исполнения. `publisher` пишет только в конечный журнал свидетельств, который читают Iori и владелец маршрута. Источник runtime использует отдельный журнал. Его снимок должен покрывать точку запроса и содержать факты OCI и версий привязок, полученные на исполняющем узле.

Каждый слушатель закрепляет один `callerUri`. Для разных клиентов нужны отдельные профили чтения над одной конечной базой.

Для `kubernetes.origin` и `kubernetes.caFile` закрепите API фактического кластера. В профиле контроллера `kubernetes.tokenFile` должен указывать на его проецируемый токен. Выдайте выделенному ServiceAccount точечный `get` на Namespace, ServiceAccount приложения и Deployment. В namespace приложения дайте `list` на ReplicaSet и Pod. Наблюдатель выбирает оба списка по закреплённому селектору. Политика записи площадки должна защищать этот селектор и ссылки владельцев от подмены.

Поставка площадки ограничивает egress Pod адресами Kubernetes API, доверенных владельцев и DNS установки. Вход на API разрешён только закреплённым клиентам.

После потери ответа на применение Deployment передайте в `recover` прежний `commandId`, `changeDigest` и ту же пару поколения и ревизии. Владелец workload читает исход команды на закреплённом Deployment. Для незавершённой записи он подтверждает то же резервирование слота у владельца маршрута и сверяет допуск перед сохранением результата. Повторная отправка PATCH из `recover` исключена. Пока исход неопределён, следующий шаг переключения остаётся закрытым. [Восстановление команды](../../internal/workloadfence/command.go)

После `settle-slot` контроллер вызывает `POST /v1/rollout/slot:sample` по TLS 1.3 с mTLS. Запрос содержит `version: 1`, `scope` маршрута из профиля установки, `fence`, физический `targetId` Deployment, полный `protectedTargets` и число `replicas`. В `scope.targetId` передайте цель маршрута. В `fence` перенесите поля `slot.edit.pair` и `slot.edit.controllerId` из подтверждённого слота. Ответ возвращает `observedAt`, `instanceIds` и `snapshotId` сохранённого снимка. Наблюдатель проверяет весь текущий состав Pod закреплённых Deployment и ReplicaSet, а `instanceIds` содержит только подтверждённые Ready UID. Перед первичной публикацией, переключением и восстановлением маршрута дождитесь полного числа Ready из декларации. Для сужения действующего пула используйте подтверждённое строгое Ready-подмножество той же применённой эпохи. После изменения версии пула начните новый согласованный захват для `ReportStatus`. Передайте `observedAt` и `instanceIds` в выборку `publish-pool` в течение пяти секунд от измерения. Для владельца маршрута с включённым `pool` установите `timeout` до `3s`. Для `ReportStatus` после переключения нужен отдельный согласованный захват, в котором точка workload наступает после конца HTTPS-пробы и входит в интервал снимка действующего маршрута. [Ограждение двух слотов](../product/production/platform-adapters.md#ограждение-двух-слотов-https) · [Клиент контроллера](../../internal/rolloutbridge/sample.go)

Для этого захвата передайте `action=begin` с теми же полями на слушатель выбранного слота. Он вернёт `windowId`, `notBefore` и `expiresAt`. Затем запросите свежий снимок у владельца действующего маршрута с новым ID захвата. Выберите первую целую миллисекунду UTC с учётом нижней границы окна, начала интервала маршрута и времени завершения HTTPS-пробы. Точка должна входить в интервал маршрута и предшествовать `expiresAt`. Когда она наступит, вызовите `action=finish` с теми же полями, `windowId` и `observedAt`. Владелец слота подтверждает эту точку через `runtimeReader` и публикует её в журнале. Сверьте каждую принимающую цель с подтверждённым Ready UID на эту точку. Подтверждённый набор Ready может включать дополнительные реплики. Полное число Ready проверяется независимо от количества принимающих целей. Передайте полный снимок маршрута, включая цели с незавершёнными запросами. Обе фазы обращаются к одному экземпляру наблюдателя. После истечения 15 секунд, перезапуска, потери окна или отказа любой проверки начните новый захват. [Окно наблюдения](../../internal/rolloutsampler/window.go) · [Владелец действующего маршрута](#владелец-снимков-действующего-маршрута-d6)

Зафиксируйте общие `clusterId` и `namespaceUid` для публикации пула и наблюдения его Deployment. Координатор сверяет множества Pod UID, а `ReportStatus` перечитывает владельцев и сравнивает полную идентичность принимающего backend. При приёмке измерьте согласованность часов узлов, PostgreSQL и владельцев HTTPS и runtime на границах интервалов. Сравнение отметок UTC опирается на эту шкалу времени. [Проверка идентичности в отчёте](../../internal/statusevidence/route.go)

### Владелец снимков действующего маршрута D6

Примените `contracts/route-ledger.sql` из кандидата в базе журнала маршрута. До установки профиля подготовьте две NOLOGIN-группы `iori_route_active_reader` и `iori_route_active_collector` и отдельные наследующие логины. Дайте обеим группам `EXECUTE` на `pg_catalog.pg_control_system()` для контроля WAL. Свяжите логины с точным `scope` в `iori_route.snapshot_access`, у логина сборщика заполните `controller_id`. Логины работают через ограниченные функции, которые проверяют область и назначение. [Структура области и SQL-профилей](#владелец-снимков-снятого-маршрута-d6)

Контракт внешнего читателя `iori-active-route-owner` использует тот же образ, что и `iori-retired-route-owner`, с отдельной конфигурацией. `active.componentId` и `active.endpoint` закрепляют компонент и точный HTTPS URL пробы. Для сборщика `active.probeCaFile` задаёт CA пробы, а `captureDatabase` — отдельный логин. Сборщик обращается к точному URL, оба профиля подключаются к PostgreSQL и владельцу WAL. Удостоверения разделены. Iori читает `kind=route` через `/v1/readback`. [Контракт снимка](../product/production/platform-adapters.md#снимок-действующего-https-маршрута)

### Портал браузерного входа

В штатном Kind браузерный вход на origin Iori использует OAuth-клиентов, регистрацию которых подтверждает установленный контроллер. Для отдельного браузерного портала конфигурация закрепляет пару origin портала и API, точный callback, client ID, issuer Kaname и одну аудиторию Iori. Браузер идёт от `/login?returnTo=…` к `/iam/v1/authorize` того же issuer. [Профиль и вход CLI](cli.md#профиль-и-вход) · [Параметры портала](../../deploy/iori/templates/_portal-api.tpl)

Портал обслуживает `/environments/<environmentId>/revisions/<revision>` на своём origin. Он проверяет текущую сессию Kaname при каждом чтении и обращается к `apiOrigin` с удостоверением получателя. `apiCaFile` закрепляет доверенный CA API через файловую проекцию. При пустом `allowedAcrs` действует профиль Kaname. [Передача проверки ревизии](../product/production/release-design.md#передача-проверки-ревизии)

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

Трафик до процесса идёт по TLS с исходным `Host`. Исключите OAuth callback query, cookie, authorization-заголовки и тела обмена из журналов ingress и трассировок. Первый профиль запускает одну реплику с временными сессиями в памяти. Перезапуск завершает незаконченные церемонии, пользователь начинает вход заново. Лимиты создания сессий учитывают IP прямого соединения, поэтому на установке с общим прокси проверьте суммарную квоту. Сроки и границы хранилища проверяйте вместе с задержками и нагрузкой на выбранной схеме. [Загрузчик портала](../../internal/apiconfig/portal.go)

### Владелец проекции ACL Vault

В полном профиле Kind постоянный ACL-контроллер синхронизирует политики OpenBao. Прокси получает от Iori API [результат независимого чтения контроллером](kubernetes-readback.md#подтверждение-прав-в-openbao) и связывает его с авторизацией Kaname и ревизией журнала. Отдельный профиль Vault OAuth Resource Server описывает внешний вариант, в котором issuer, JWKS, аудитория и Vault Identity закрепляются за точным субъектом Kaname. Производная policy принадлежит только сопоставленному entity. [Чарт проекции](../../deploy/iori/templates/vault-projection.yaml) · [Профиль OpenBao](openbao-kind.md#профиль-v78-и-граница-проверки)

В контракте OpenBao `vault.openBao` закрепляет `authMount`, `role`, `mountAccessor`, `namespaceId`, issuer, JWKS, аудитории, алгоритмы и срок токена. `jwksCaPem` совпадает с CA JWT mount, `vault.profile` пуст. Маршруты и владелец проекции используют одни `authMount`, `role` и `revisionDigest`. Следующая команда только вычисляет digest из открытых координат профиля.

```bash
profile_sha=$(printf '%s\0%s\0%s\0%s\0%s\0%s' \
  iori-openbao-profile-v1 "$BAO_ORIGIN" "$BAO_NAMESPACE" "$BAO_AUTH_MOUNT" "$BAO_ROLE" \
  "$BAO_REVISION_DIGEST" | sha256sum)
printf 'sha256:%s\n' "${profile_sha%% *}"
```

Выделенный JWT mount OpenBao использует чувствительные к регистру aliases. Установщик заранее связывает исходный `sub` Kaname с указанным entity из `subjectEntityIds` через закреплённый accessor. Роль `jwt` выбирает `sub` и ожидаемые аудитории. Задайте одинаковые короткие `token_ttl` и `token_explicit_max_ttl`, отключите `default` и оставьте политики роли пустыми. Управляемую политику закрепите на entity. Для проверки нативного профиля `profileReadTokenFile` даёт только `read` на три точных пути: `sys/mounts/auth/<authMount>`, `auth/<authMount>/config` и `auth/<authMount>/role/<role>`. Храните токены проекции отдельно от защищённых маршрутов и закройте нативный OpenBao KV и auth для клиентских сетей. Проверяйте аудит с HMAC и исключайте полные запросы inline-аутентификации из логов оболочек и прокси. [OpenBao API для mounts](https://openbao.org/docs/api/system/mounts/) · [Устройства аудита OpenBao](https://openbao.org/docs/audit/)

Контракт `contracts/vault-projection-journal.sql` разделяет роли `iori_vault_projection_runtime` и `iori_vault_projection_reader` без LOGIN. У процессов разные логины и удостоверения. Обе роли читают идентичность PostgreSQL через `pg_catalog.pg_control_system()`. WAL-владелец подтверждает запись в общем журнале. На Kind SQL и роли доставляет чарт через CNPG.

Приватный `/v1/read-vault-projection-candidate` принимает точные mTLS-идентичности. `vaultProjectionAuthority.listen`, `callerUris`, `projects`, `timeout` и Kaname peer задают установленную область. API проверяет актуальное IAM-решение и WAL-подтверждённое состояние ресурса или намерения. Отдельный `/v1/read-back-projection` возвращает подтверждение применения.

Конфигурации владельца содержат `version`, `installationId`, `timeout`, `database`, `wal` и `vault`. Провижионеру и читателю доказательств CRUD также нужен `candidateAuthority`. В блоке `vault` укажите `origin` активного узла первичного кластера, `namespace`, `kvMount`, `caFile`, `profileDigest`, `subjectEntityIds`, `metadataTokenFile` и `profileReadTokenFile`. На Vault Enterprise добавьте `profile` и выделите отдельное удостоверение с `read` и `sudo` на одном точном пути `sys/config/oauth-resource-server/<name>`. Metadata token читателя открывает чтение управляемых ACL и Identity, а на Vault Enterprise дополнительно сведения Agent Registry. Metadata token писателя дополнительно меняет только названные управляемые политики. Обоим процессам выдаются только права на метаданные. Прикладное чтение и запись KV происходят под исходным access token Kaname. [Загрузчик установки](../../internal/apiconfig/vault_projection_owner.go) · [Нативный API политики](https://developer.hashicorp.com/vault/api-docs/system/policies)

В конфигурации доказательств заполните `proof.listen`, `proof.audience`, `proof.callers` и `proof.signingKey`. В конфигурации провижионера заполните `catalogFile`. Каталог версии `1` перечисляет каждый установленный `subjectId` с массивом `candidates`. Каждая запись указывает точную область, версию ресурса, RPC, назначение проверки, субъекта, OAuth-клиент и ID намерения для мутации. Каждое право заново подтверждается в Iori и Kaname. [Каталог кандидатов](../../internal/vaultprojection/catalog.go)

Чтобы вывести субъект из проекции и снять все его управляемые правила, задайте `candidates: []`, уберите его `pendingEnrollments`, `publishedEnrollments`, `projectEnrollments` и записи `workloads` из конфигурации провижионера. Сохраните запись субъекта в каталоге и соответствие в `subjectEntityIds` до применения и повторного чтения пустой политики Vault. Обычный отзыв прикладного права начинается в Kaname. Защищённый маршрут применяет это решение на следующем запросе, а провижионер удаляет производное правило при очередной сверке. [Порядок отзыва](../product/production/vault-contract.md#роли-и-удостоверения) · [Источники правил workload](../../internal/vaultprojection/workload.go)

Для новых мутаций укажите SPIFFE URI провижионера в `vaultProjectionAuthority.reconcilerUris`. URI должен входить в `callerUris`. Удостоверение процесса доказательств оставьте в `callerUris`. В `vaultProjectionAuthority.pendingEnrollments` перечислите разрешённые сочетания `accountId`, `projectId`, `applicationId`, `environmentId`, типизированного `subjectId` и `primaryClientId` из таблицы `clientBindings`. Продублируйте каждую нужную область в `pendingEnrollments` соответствующего субъекта каталога. Для субъекта с одними динамическими намерениями задайте `candidates: []`. [Настройка Iori](../../internal/apiconfig/vault_projection_authority.go) · [Схема области](../../internal/vaultgrant/projection_pending.go)

Приватный `POST /v1/read-vault-pending-projection-candidates` подтверждает в WAL весь набор для одной установленной области и возвращает пары `write` и `recover` для текущих `PENDING`-намерений. Предел одной подборки составляет 256 намерений. Переполнение и сбой зависимости останавливают применение для этого субъекта. Провижионер сверяет каждый полученный кандидат через точное чтение Iori и штатный IAM Check. После завершения или закрытия намерения следующий полный проход убирает его правила. [Чтение PostgreSQL](../../internal/store/vault_projection_pending.go) · [Протокол обнаружения](../../internal/vaultgrant/projection_pending_http.go)

Для чтения значений и проверки ссылок добавьте `vaultProjectionAuthority.publishedEnrollments`. Каждый элемент указывает область в `scope` и точный SPIFFE URI провижионера в `callerUri` из списка `reconcilerUris`. В `publishedEnrollments` соответствующего субъекта каталога укажите саму область. Приватный `POST /v1/read-vault-published-projection-candidates` читает до 128 версий за страницу в одной эпохе Environment. Провижионер заново проверяет точные права и применяет политику после получения всех страниц. При смене эпохи проход прекращается, а следующая сверка начинает чтение с первой страницы. [Снимок PostgreSQL](../../internal/store/vault_projection_published.go) · [Протокол опубликованного инвентаря](../../internal/vaultgrant/projection_published_http.go)

Для автоматического обнаружения приложений и окружений в известном Project укажите в API `vaultProjectionAuthority.projectEnrollments` с элементами `{scope: {accountId, projectId, subjectId, primaryClientId}, callerUri}`. Добавьте ту же область в `subjects[].projectEnrollments` каталога провижионера и задайте `candidates: []`. Укажите Project в `vaultProjectionAuthority.projects`, а SPIFFE URI провижионера в `callerUris` и `reconcilerUris`. В `clientBindings` для первичного OAuth-клиента нужен выделенный Vault-клиент с однозначным обратным сопоставлением. Для каталога с обнаружением по Project используйте отдельную идентичность провижионера и пустые списки статических кандидатов, `pendingEnrollments` и `publishedEnrollments`. Удостоверение субъекта в OpenBao должно быть подготовлено заранее. При снятии последней области сохраните явное `vaultProjectionAuthority.projectEnrollments: []` и URI в `reconcilerUris`, пока этот сертификат допущен. При выводе удостоверения удалите его одновременно из `callerUris` и `reconcilerUris`. [Конфигурация Iori](../../internal/apiconfig/vault_projection_authority.go) · [Каталог провижионера](../../internal/vaultprojection/catalog.go)

Приватный `POST /v1/read-vault-project-environments` принимает точную область, идентификатор установки, digest профиля и уникальный ID запроса. Iori сверяет полный снимок подтверждённых App и Env в PostgreSQL с WAL и проверяет их регистрацию в Kaname по точным предкам, редакции модели и версиям ресурсов. В ответ входят ID и версии активных App и Env. Провижионер перечитывает состав Project, ожидающие намерения и эпохи опубликованных версий перед применением политики. Каждое правило проходит отдельную проверку действия субъекта в Kaname. Владелец читает до 32 локально подтверждённых окружений за страницу. Курсор продвигается по проверенным строкам PostgreSQL, включая строки с подтверждённо снятой регистрацией. Число обработанных строк, digest локального снимка и поколение WAL должны совпасть на границах прохода. Инвентарь учитывает предел модели в 50 000 окружений на Project. При неполном снимке проход завершается без применения частичной политики. Размер нативной ACL одного субъекта ограничен 256 КиБ. Защищённый маршрут продолжает проверять права в Kaname на каждом клиентском запросе. [Чтение Project](../../internal/vaultgrant/projection_project_http.go) · [Снимок PostgreSQL](../../internal/store/vault_projection_project_page.go)

В уже настроенных областях очередная сверка подхватывает новые опубликованные версии после подтверждения их регистрации в Kaname. Изменение каталога для новых версий не требуется. Для `Secret.ReadValue` проверяются опубликованные версии, для `Config.Get` со значениями — текущая, для ссылок в `ValidateSpec` и `ReplaceSpec` — точные доступные версии обоих видов. Новые субъекты и Projects текущая поставка добавляет через конфигурацию. После подключения Project его новые приложения и окружения обнаруживаются при очередной сверке. Если проекция ещё готовится, повторите запрос после очередной сверки. Для повторной отправки `ReplaceSpec` сохраните исходный ключ идемпотентности. [Операции Vault](../product/production/api-contract.md) · [Проверка кандидатов](../../internal/vaultprojection/catalog.go)

Читатель и писатель используют отдельные файловые проекции и удостоверения одной редакции поставки. Владельцы проекции ограничены точными PostgreSQL, Vault и mTLS-стыками Iori. В Kind их сетевые правила и материалы входят в закреплённые чарты.

API ограничивает чтение кандидатов сетевыми профилями ACL-контроллера и proxy и точным mTLS-допуском из установочного профиля.

Постоянный ACL-контроллер повторяет сверку актуального каталога. Подтверждённая проекция связана с исходными правами и фактической политикой. При потере ответа следующая сверка сначала устанавливает исход прежней записи, сохраняя область и её журнал.

Во время обновления журнал помечает проекцию ожидающей. Подтверждённая ревизия появляется после чтения фактической политики и повторной проверки исходных прав. При неизвестном исходе изменения Vault ожидающая ревизия блокирует доступ и новую запись проекции. Владелец установки сначала останавливает писателя, устанавливает исход запроса на авторитетном Vault и разрешает существующую запись журнала. После этого он запускает новую сверку. [Протокол применения](../../internal/vaultprojection/journal.go)

Пока ACL для нового намерения ещё не применена, повторите исходную мутацию с тем же `Idempotency-Key` и тем же телом после очередной сверки. CLI сохраняет ключ и проверяет исходное тело в `resume`. [Повтор CLI](../../cmd/iori/vault_write.go)

#### Проекция привязок workload

Читатель доказательств D6 допускает только закреплённые сетевые и mTLS-удостоверения владельца доставки и Guard.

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

Пакеты v12–v78 содержали отдельный `iori-job-effect-owner`. Начиная с v79 исполнитель встроен в `iori-controller`. Контракты `job-ledger.sql`, `job-outcomes.sql`, `job-fence-dispatch.sql` и `job-pod-attempts.sql` остались в поставке. Чарт подготавливает их для CNPG. [Профиль Job](job-effect-owner.md)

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

Штатный API разворачивает закреплённый чарт. До открытия слушателей API сверяет профиль площадки и пин нативного дескриптора Kaname. `CheckRegistration` проверяет точный отпечаток ресурса. [Установка API](api.md#манифест-kubernetes) · [Runbook Kind](openbao-kind.md#профиль-v78-и-граница-проверки)

1. **Миграции.** Чарт запускает конечный init-контейнер `iori-migrate` из пакета кандидата. Он использует отдельную роль и единую блокировку миграций. Сначала проверьте пустую базу, затем переход со схемы предыдущего поддерживаемого бинаря. Приложение использует runtime-роль без владения таблицами и `BYPASSRLS`. До открытия слушателей API сверяет версии и контрольные суммы обязательного для него префикса миграций. Проба готовности повторяет проверку схемы и читает опубликованное контроллером состояние обслуживающего primary. `mutationsReady` отдельно показывает доступность подтверждения на удалённой копии. Каждая защищённая операция выполняет собственную проверку WAL. [Группы миграций](../product/production/implementation.md#2-миграции-и-фиксация)
2. **Публичный HTTPS.** Чарт задаёт вход Iori с TLS и опубликованными схемами. Разрешите `/iori/v1` и общие `/operations/{operation_id}` и `/operations/{operation_id}:cancel` на этом же хосте. Сверьте сертификат, цепочку доверия, схему ошибок и нейтральный `401` с `WWW-Authenticate` для Iori. Для записи проверьте `Idempotency-Key`, транспортный ответ на отказ и получение терминальной операции после удалённого WAL. Закройте внешний доступ к приватному gRPC, `/livez`, `/readyz` и `/metrics`. Автоматизация может использовать только согласованные публичные методы с актуальным Kaname удостоверением. [Контракт HTTP и операций](../product/production/api-contract.md) · [W01–W03 и O08](../product/production/quality.md)
3. **Приватный gRPC контроллера.** Чарт и контроллер сертификатов закрепляют отдельное mTLS-удостоверение и сетевой путь. Контроллер сам опрашивает `InternalControllerService.ListTargets` и `GetTarget`. Оператор читает `GET /iori/v1/environments/{environment_id}/controllerAssignment` и переносит `AssignmentView.lastGeneration` в `expectedGeneration`, включая случай pending. При отсутствии назначений используется `"0"`. В `POST /iori/v1/environments/{environment_id}:assignController` он отправляет эту предпосылку, канонический `controllerSubjectId` и устойчивый `Idempotency-Key` под правом `assignController`. Pending не даёт права на обычные эффекты. Дождитесь проверенного полного `ReportAssignmentBarrier` и повторного чтения актуального active контроллером. Установите защиту поколения и ревизии на каждой границе записи эффекта, включая Kubernetes workload, маршруты и журнал Job. [Назначение и отчётность](../product/production/api-contract.md#операции-контроллера-и-оператора) · [D6](../product/production/integration-contracts.md#d6-назначение-и-подтверждение)
4. **Идентичность workload и доставка.** Контроллер создаёт стабильный ServiceAccount приложения в каждом кластере с `namespace=accountId`, `serviceAccountName=applicationId` и сверяет UID Namespace и SA. Для каждой среды, компонента, ревизии и поколения нужен собственный профиль доставки с точными KV-путями и привязанной к профилю аудиторией проекции Kubernetes. Владелец доставки проверяет привязанный к Pod JWT и получает обычный JWT Kaname с зарегистрированной OAuth-аудиторией. В Vault запрос проходит через защищённый маршрут с доказательством на конкретный Pod и операцию. Kubernetes login Vault относится к отдельному лабораторному профилю. Admission закрывает лишние проекции и подмену профиля. У приложения, тенанта и контроллера нет произвольного `TokenRequest` для управляемого SA. Контроллер выставляет готовый профиль через разрешённые аннотации. Приложению доступны только итоговые файлы или переменные. Проверьте отсутствие синхронизации значений в Kubernetes Secrets. [Профиль и аннотации](../product/production/vault-contract.md#прямая-доставка-значений-в-pod)
5. **Проверка полного пути.** Выдайте отдельные точные права автору, CI, читающему QA и контроллеру. Сначала пройдите валидный сценарий, затем независимые негативные пары. Для CI, у которого есть только `writeSpec`, актуальную предпосылку передаёт уполномоченный читатель. После `ReplaceSpec` сохранённая операция подтверждает запись. Готовность берите из `GetRevisionStatus` для конкретной ревизии и сверяйте с независимым снимком владельцев эффекта. [Пользовательский проход](README.md) · [Приёмка](../product/production/quality.md)

Задайте в runtime DSN `pool_max_conns=12` для начального профиля O05. Это суммарный лимит PostgreSQL на реплику API. При лимите 12 обычный пул получает пять соединений, тяжёлые публичные запросы и приватные отчёты получают по три, служебные пробы получают одно. Для базового профиля нужны минимум четыре соединения. При включённом `runtime.trustedBuildTransition` потребуется минимум пять. Для каждого отдельного логина резервируется одно соединение для проб. Тяжёлые запросы и отчёты получают по трети оставшегося лимита с округлением вниз. Остаток получает обычный пул. Суммарный лимит не превышает двенадцати. Настройки `pool_min_conns` и `pool_min_idle_conns` распределяются пропорционально с округлением вниз. Сравнивайте метрики `iori_db_pool_*` по метке `pool` со значениями `ordinary`, `heavy`, `reports`, `probes` и при отдельном логине `report_probes`. При лимите 12 и двух логинах это 4, 3, 3, 1 и 1 соединение соответственно. [Профиль O05](../product/production/implementation.md#5-целевой-профиль-нагрузки-и-slo)

При запросе `/readyz` API устанавливает идентичность подключения к PostgreSQL и позицию LSN. Для отдельного логина отчётов API сверяет совпадение primary и базы и различие логинов. Затем API возвращает соединения в пул и читает опубликованное состояние по mTLS. Настройки репликации, `fsync` и `full_page_writes` проверяет WAL-контроллер. Контроллер WAL самостоятельно обновляет наблюдение через секунду после завершения предыдущей сверки. При отсутствии свежей публикации для этого primary API возвращает HTTP 503. Если primary подтверждён, но реплика отстаёт, владелец WAL может дождаться следующей фоновой публикации в пределах бюджета запроса. При неподтверждённой позиции он сообщает об отставании, а API возвращает HTTP 200 с `mutationsReady=false`. Общий бюджет пробы составляет одну секунду.

Запрос `readiness` доступен основному клиенту API и зарегистрированному клиенту `proxy` с проверкой URI и ключа. Он не выдаёт разрешений. Каталог заказов использует тот же статус без синтетической транзакции. Только защищённая операция получает самостоятельное подтверждение через `Open` и `Confirm`. Эти вызовы каждый раз проверяют актуальный допуск и состояние репликации.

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
| Эксплуатационный допуск | Целевой профиль из 8 Project, 320 окружений и 240 запросов/с требует отдельной проверки на протяжении 24 часов и 10-минутного пика. Проверки отказа primary, синхронной копии, региона, IAM/Vault и исполнителя подтверждают закрытый отказ, безопасный failover, восстановление и сохранность квитанций. [Ёмкость и SLO](../product/production/implementation.md#5-целевой-профиль-нагрузки-и-slo) |

## 5. Обновить установку или восстановить её

Ниже приведены требования к отдельной процедуре обновления и восстановления площадки. Установка на чистый Kind проверяет первоначальный релиз. Смена ресурсов действующей установки проходит через согласованную версию поставки в CD или непрерывную сверку владельца с сохранением журналов и ограждений. [Граница проверки Kind](openbao-kind.md#профиль-v78-и-граница-проверки)

- **Обновление API.** Сохраните старый образ, рабочую конфигурацию и доказанную границу WAL. Примените совместимую расширяющую миграцию и проверьте параллельную работу N и N−1, прежние квитанции и версии канонизации. Затем продвигайте canary по 5% → 25% → 100% с выдержкой по 15 минут на первых двух долях. Следите за ошибками допуска и фиксации, задержками, синхронным WAL, свежестью отчётов и изоляцией. При регрессии остановите продвижение и верните предыдущий подписанный бинарь на совместимой схеме. [Rollout и миграции](../product/production/implementation.md#4-обновление-приватное-наблюдение-и-поставка-образов)
- **Несовместимая схема.** До изменения выведите прежние реплики из обслуживания, закройте допуск писателей и сохраните согласованный снимок с доказанной границей WAL. Проверка запуска сверяет обязательный префикс конкретного бинаря. Допустимость более поздних миграций для предыдущего бинаря устанавливается приёмкой совместимости. При наличии новых подтверждённых записей возобновляйте обслуживание с бинарём, который понимает эти записи. [Проверка O03](../product/production/quality.md#отказоустойчивость-восстановление-и-ёмкость)
- **Включение правил W3.** Сначала примените миграцию реестра Job и разверните бинарь, который умеет сравнивать квитанции по правилам v1, v2 и v3, сохранив v2 для новых записей. Переключите новые записи на v3, когда каждая обслуживающая реплика и выбранный бинарь отката читают v3. Даже результат `already_current` может впервые сохранить квитанцию с правилом v3. После первого сохранённого результата v3 откат миграции закрыт. Возврат бинаря проходит на расширенной схеме с сохранённым чтением квитанций v3. [Правила повторов](../product/production/api-contract.md#полная-декларация-валидация-и-повторы)
- **Потеря базы или региона.** Остановите приём без доказанного первичного писателя или удалённой копии. Оградите прежний ingress и primary, воспроизведите подтверждённый WAL-префикс в нужной линии и назначьте подтверждающий удалённый поток до возобновления записи. На изолированном восстановлении сверьте Vault версии и маркеры, историю ключей, канонические ID, подтверждённые операции и максимумы ревизий/поколений у владельцев эффекта. При пробеле в доверенной истории оставьте затронутую область закрытой. [Протокол failover и PITR](../product/production/implementation.md#3-доступность-резервирование-и-возврат-записи)
- **Восстановление ingress.** На время PITR закройте допуск новых HTTP-запросов на прежнем ingress, включая запросы в существующих соединениях. Сверьте завершение ранее принятых запросов с журналом маршрута. Закрытие ограждения маршрута допускает обслуживание из ранее опубликованного пула, пока ingress принимает трафик. Откройте восстановленный ingress после допуска нового поколения и проверки фактического пула. [Допуск запроса маршрута](../../internal/routeledger/traffic.go) · [Ограждение маршрута](../../internal/routeledger/postgres.go)
- **Восстановление приложения.** Автор приложения или релиз-инженер читает историю, берёт свежую предпосылку и с новым ключом сохраняет выбранную конфигурацию как новую ревизию. Внешние владельцы сверяют разрешённые immutable версии привязок, runtime, маршрут и Job. Если при смене роли нужна ротация, провижионер закрывает старый профиль и проверяет drain, сохраняя стабильный SA при действующих соседних профилях. [Возврат приложения](README.md) · [Ограждение](../product/production/integration-contracts.md#d6-назначение-и-подтверждение)
