# Как выложить приложение в Iori

Инструкция ведёт от Git-коммита или готового OCI-образа до подтверждённой ревизии в Kubernetes. Команды `iori` и [вариант через HTTP API](#деплой-через-http-api) рассчитаны на работающую установку Iori с подключёнными владельцами зависимостей. Сборка CLI и подготовка кандидата описаны отдельно. [Развёртывание платформы](platform.md) · [Контракт CLI](cli.md)

## 1. Выберите приложение и окружение

Запросите у владельца установки HTTPS-адрес Iori, адрес портала, доверенный JSON профиля Kaname, канонический ID проекта и право на нужное окружение в Kaname. Для `--wait` нужна отдельная выдача на чтение статуса. Для первого деплоя внешние владельцы должны подтвердить регистрацию приложения и окружения. Оператор назначает контроллер на точный Environment.

```bash
unset IORI_TOKEN_FILE
iori profile set demo --api-url "$IORI_API_URL" --portal-url "$IORI_PORTAL_URL" \
  --trust-file "$IORI_TRUST_FILE"
iori auth login --profile demo
export IORI_PROFILE=demo
```

Для нового приложения зарезервируйте приложение и его первое окружение.

```bash
iori app create --project "$PROJECT_ID" --name catalog --env-name staging
```

Сохраните `APP_ID` и `ENV_ID` из квитанции и передайте её провижионеру. Он регистрирует ресурсы в Kaname и подтверждает сначала Application, затем Environment в Iori. Дождитесь подтверждения нужного Environment и выдачи своих прав.

Для существующего приложения возьмите канонический `APP_ID` из портала или найдите его через `iori app list --project "$PROJECT_ID"`. Выберите `ENV_ID` из списка окружений подтверждённого приложения.

```bash
iori env list --app "$APP_ID"
```

Для дополнительного окружения на подтверждённом приложении с правом резервирования выполните следующую команду и передайте её квитанцию провижионеру. Для выкладки в существующее окружение используйте его ID.

```bash
iori env create --app "$APP_ID" --name production
```

Если назначение отсутствует, сохранённая ревизия будет в состоянии `unassigned`. Назначение обслуживает оператор. [Регистрация и порядок вызовов](../product/production/api-contract.md#пользовательский-путь-и-порядок-вызовов)

## 2. Подготовьте образ, конфиг и секрет

Внешний сборщик берёт файлы из точного Git-коммита. В его корне он ищет сначала `Dockerfile`, затем `dockerfile`. Если оба файла отсутствуют, Railpack определяет среду, зависимости и команду запуска по содержимому коммита. Для автоопределения установите Railpack `0.46.1`. Обе ветки используют Docker Buildx со сборщиком, поддерживающим экспорт OCI. [Railpack и BuildKit](https://railpack.com/platforms/running-railpack-in-production)

```bash
scripts/build-project-image.sh "$PROJECT_CHECKOUT" "$GIT_SHA" "$IMAGE_TAG" "$IMAGE_OUTPUT"
```

Укажите локальный checkout, полный SHA коммита, тег для сборки и новый каталог результата. Сборщик использует Python 3.11+ для проверки OCI и записывает `image.oci.tar` и `receipt.json` с коммитом, способом сборки и OCI digest. Опубликуйте архив в настроенном реестре с сохранением digest и сверьте digest публикации с квитанцией. Для декларации используйте полную ссылку вида `registry.example.com/shop/catalog@sha256:…`. Готовый образ из действующего CI можно передать тем же способом. В примере ниже приложение слушает 8080 и отвечает на `GET /healthz`.

Чтобы в локальном терминале или CI одновременно видеть ход сборки и сохранить диагностику, запустите сборщик с текстовым прогрессом. Путь к журналу выводится до запуска. С `pipefail` ошибка сборщика даёт ненулевой код команды. Каталог журнала доступен только текущему пользователю.

```bash
(
  set -o pipefail
  build_log_dir=$(mktemp -d) || exit 1
  printf 'Путь к журналу сборки %s\n' "$build_log_dir/build.log"
  BUILDKIT_PROGRESS=plain scripts/build-project-image.sh \
    "$PROJECT_CHECKOUT" "$GIT_SHA" "$IMAGE_TAG" "$IMAGE_OUTPUT" \
    2>&1 | tee "$build_log_dir/build.log"
)
```

Этот файл предназначен для диагностики у владельца сборки. Журнал в кабинете и CLI описан в [клиентском сценарии сборки](project-file.md#клиентские-логи-сборки-образа). [Режимы прогресса Buildx](https://docs.docker.com/reference/cli/docker/buildx/build/#set-type-of-progress-output---progress)

Для Node.js приложение может закрепить версию в своём репозитории. На отдельном CI-сборщике `IORI_RAILPACK_NODE_VERSION` задаёт совместимый точный релиз в автоматической ветке. Квитанция сохраняет запрошенную и разрешённую версию. [Выбор версии Node.js в Railpack](https://railpack.com/languages/node/#nodejs-1)

Если Railpack не может определить команду запуска, сборщик возвращает код `3` и выводит диагностику планирования. Добавьте в корень `railpack.json` с полем `deploy.startCommand` и соберите новый коммит. [Настройка команды запуска Railpack](https://railpack.com/config/file/#deploy)

Запишите значения в Vault через API Iori под своим удостоверением Kaname. `CONFIG_INPUT` содержит JSON-объект с ключом `LOG_LEVEL`, `SECRET_INPUT` содержит JSON-объект с ключом `CATALOG_API_KEY`. Передавайте значения из защищённых файлов или потока CI. Декларация содержит только ID, версии и имена ключей.

```bash
iori config create --env "$ENV_ID" --name catalog-config --values-file "$CONFIG_INPUT"
iori secret create --env "$ENV_ID" --name catalog-credentials --values-file "$SECRET_INPUT"
```

Возьмите `item.id` и `item.version` из типизированной квитанции каждого Create. Для новой записи проверьте регистрацию в Kaname перед привязкой. Удалите временные файлы ввода после завершения записи. При неопределённом результате сохраните доступ к исходным значениям в их доверенном источнике, чтобы повторить то же намерение. Выдача на привязку проверяется отдельно от выдачи на чтение значений. [Vault CRUD и права](../product/production/vault-contract.md)

Сохраните рабочую декларацию. В примере `IMAGE_REF`, `CONFIG_ID`, `CONFIG_VERSION`, `SECRET_ID` и `SECRET_VERSION` — значения, полученные выше. Команда запускается из корня Iori. `DEPLOY_SPEC` указывает на ваш файл вывода.

```bash
jq --arg image "$IMAGE_REF" \
   --arg config "$CONFIG_ID" --arg config_version "$CONFIG_VERSION" \
   --arg secret "$SECRET_ID" --arg secret_version "$SECRET_VERSION" '
  .components[0].image = $image |
  .components[0].bindings[0].ref = {id: $config, version: $config_version} |
  .components[0].bindings[1].ref = {id: $secret, version: $secret_version}
' docs/deployment/examples/catalog.spec.json > "$DEPLOY_SPEC"
```

[Пример декларации](examples/catalog.spec.json) описывает внутренний web-компонент. Для внешнего HTTPS получите у владельца маршрута ID и версию маршрута данного окружения. Обычный `/healthz` возвращает результат приложения, а принадлежность ответа ревизии проверяет площадка. Добавьте `route: {"id":"…","version":"…"}` в этот компонент. При переносе в другое окружение используйте его маршрут и его версии Vault. [Контракт декларации](../product/production/api-contract.md#полная-декларация-валидация-и-повторы)

## 3. Выложите и проверьте точную ревизию

Для предварительной диагностики можно запустить `iori spec validate --env "$ENV_ID" --spec "$DEPLOY_SPEC"`. Проверка показывает ошибки и ничего не резервирует. Запись проверяет декларацию заново.

```bash
iori deploy --env "$ENV_ID" --spec "$DEPLOY_SPEC" --wait --timeout 10m \
  --intent-file "$INTENT_FILE"
```

CLI получает свежую `writePrecondition` и отправляет декларацию с ключом повтора. Сохраните из вывода ID операции и `revision`. Успешная терминальная квитанция подтверждает сохранение. Для успеха выкладки `--wait` опрашивает статус **этой** ревизии и завершается при `result=ready`. Право на запись, чтение базы и чтение статуса проверяются независимо. [Вызовы и коды выхода CLI](cli.md) · [Критерии готовности](lifecycle.md)

```bash
iori status --env "$ENV_ID" --revision "$REVISION" --watch --timeout 10m
```

Для передачи в QA или сопровождение используйте команду чтения с тем же `ENV_ID` и `REVISION` либо ссылку портала на эту ревизию. Получатель читает статус по своему праву Kaname. [Передача проверки ревизии](../product/production/release-design.md#передача-проверки-ревизии)

Если нужно выложить в production проверенный образ, возьмите тот же digest из подтверждённой staging-ревизии. Подготовьте декларацию с версиями Vault и маршрутом production. Запустите `iori promote --from-env "$ENV_ID" --revision "$REVISION" --env "$PROD_ENV_ID" --spec "$PROD_SPEC" --wait`. Для этой команды нужны чтение истории и статуса источника, чтение базы и запись назначения, а для ожидания ещё и чтение статуса назначения. [Продвижение и rollback](lifecycle.md)

CI получает собственное удостоверение Kaname и передаёт его CLI через `IORI_TOKEN_FILE`. При одном праве `writeSpec` уполномоченный читатель передаёт [файл предпосылки](cli.md#предпосылка-для-ci-с-одним-writespec) для того же окружения. Для нового намерения укажите новый `INTENT_FILE` в защищённом каталоге вне репозитория. Возьмите `revision` из JSON-квитанции и передайте её допущенному наблюдателю.

```bash
iori deploy --env "$ENV_ID" --spec "$DEPLOY_SPEC" \
  --write-precondition-file "$PRECONDITION_FILE" --intent-file "$INTENT_FILE" \
  --output json
```

## 4. Продолжите после отказа или верните конфигурацию

| Наблюдение | Что делать |
|---|---|
| Ответ на сохранение потерян | Сохранённый ID позволяет перечитать квитанцию через `iori operation get --id "$OPERATION_ID"`. Если ID ещё неизвестен, `iori resume --intent-file "$INTENT_FILE" --wait` повторяет исходное тело, предпосылку и ключ. |
| Получен `SPEC_CONFLICT` | Перечитайте текущую декларацию, сравните свои изменения и подготовьте согласованное новое намерение. Используйте новую предпосылку и новый файл намерения. |
| Ожидание истекло, состояние `handoff`, `stale` или `waiting_first_report` | Сохраните номер ревизии. Проверьте её снова через `status --revision`. Для `unassigned` и `fence_plan_changed` передайте окружение и поколение оператору. |
| Зафиксирован сбой или `superseded` | Передайте владельцу окружения ревизию, безопасную диагностику и последний подтверждённый результат. Замещённая ревизия имеет свой конечный исход. Для новой выкладки используйте её собственную квитанцию. |
| Требуется вернуть рабочую конфигурацию | Выберите историческую ревизию того же Environment, проверьте доступность её образов, маршрутов и ссылок Vault. Откат записывает новую декларацию и ждёт новую ревизию. |

```bash
iori spec history --env "$ENV_ID"
```

Сверьте номер с квитанцией прежней успешной выкладки и подставьте его в `PREVIOUS_REVISION`.

```bash
iori spec show --env "$ENV_ID" --revision "$PREVIOUS_REVISION"
iori rollback --env "$ENV_ID" --to "$PREVIOUS_REVISION" --wait --timeout 10m
```

Возврат к прежним настройкам web/worker сохраняет проверенные определения и ключи конечных задач. Если для миграции БД или Job требуется новый запуск, оформите отдельное намерение с новым `runKey`. [Возврат и конечные задачи](../product/production/system-analysis.md#7-конечные-задачи-и-возврат-конфигурации)

Если автоматический возврат обнаружил совпавший ID исторического компонента и текущего Job или недопустимое число компонентов, соберите явную полную декларацию с текущими Job и запустите `iori deploy` со свежей базой. [Правило сборки возврата](cli.md#команды-и-запросы)

## Пример с `railway-example` без Dockerfile

Убедитесь, что `ENV_ID` указывает на доступное окружение с назначенным контроллером, а `ROUTE_ID` и `ROUTE_VERSION` — на настроенный HTTPS-маршрут окружения. `IMAGE_REPOSITORY` содержит адрес репозитория Registry, например `registry.example.com/demo/railway-example`. Для публикации нужны Skopeo и учётные данные Registry, а для деплоя — удостоверение Kaname с правами на окружение. В примере приложению достаточно файлов из образа.

Из корня Iori клонируйте пример и соберите конкретный коммит. Railpack определит Node.js по `package.json`. Здесь выбран Node `24.24.0`, чтобы путь к исполняемому файлу в декларации соответствовал образу. [Коммит примера](https://github.com/pointpu/railway-example/tree/0d73f2efb25eef44ead8eaa629720e101bfd52b9)

```bash
(
  set -euo pipefail
  umask 077
  GIT_SHA=0d73f2efb25eef44ead8eaa629720e101bfd52b9
  BUILD_DIR=$(mktemp -d)
  printf 'Рабочий каталог %s\nЖурнал сборки %s\n' "$BUILD_DIR" "$BUILD_DIR/build.log" >&2
  git clone --no-checkout https://github.com/pointpu/railway-example.git "$BUILD_DIR/source" \
    2>&1 | tee "$BUILD_DIR/build.log"
  BUILDKIT_PROGRESS=plain IORI_RAILPACK_NODE_VERSION=24.24.0 scripts/build-project-image.sh \
    "$BUILD_DIR/source" "$GIT_SHA" "$IMAGE_REPOSITORY:$GIT_SHA" "$BUILD_DIR/image" \
    2>&1 | tee -a "$BUILD_DIR/build.log"

  DIGEST=$(jq -er '.digest' "$BUILD_DIR/image/receipt.json")
  printf 'Публикация OCI\n' | tee -a "$BUILD_DIR/build.log"
  skopeo --override-os linux --override-arch amd64 copy --preserve-digests \
    --digestfile "$BUILD_DIR/published.digest" \
    "oci-archive:$BUILD_DIR/image/image.oci.tar" "docker://$IMAGE_REPOSITORY:$GIT_SHA" \
    2>&1 | tee -a "$BUILD_DIR/build.log"
  PUBLISHED_DIGEST=$(<"$BUILD_DIR/published.digest")
  if [[ "$PUBLISHED_DIGEST" != "$DIGEST" ]]; then
    printf 'Ошибка публикации. Digest в registry расходится с квитанцией.\n' \
      | tee -a "$BUILD_DIR/build.log" >&2
    exit 1
  fi
  printf 'Публикация подтверждена. Digest %s\n' "$PUBLISHED_DIGEST" | tee -a "$BUILD_DIR/build.log"
  IMAGE_REF="$IMAGE_REPOSITORY@$PUBLISHED_DIGEST"

  jq -n --arg image "$IMAGE_REF" --arg route "$ROUTE_ID" --arg version "$ROUTE_VERSION" '
    {schemaVersion: "1", components: [{
      componentId: "web", kind: "web", image: $image, replicas: 3,
      containerPort: 3000, readinessProbe: {port: 3000, path: "/healthz"},
      command: {values: ["/mise/installs/node/24.24.0/bin/node"]},
      args: {values: ["/app/server.js"]}, route: {id: $route, version: $version}
    }]}
  ' > "$BUILD_DIR/railway.spec.json"
  iori spec validate --env "$ENV_ID" --spec "$BUILD_DIR/railway.spec.json"
  iori deploy --env "$ENV_ID" --spec "$BUILD_DIR/railway.spec.json" \
    --intent-file "$BUILD_DIR/deploy-intent.json" --wait --timeout 10m
)
```

В этом примере Skopeo копирует манифест `linux/amd64`. Декларация использует опубликованный digest после сверки с квитанцией сборки. Закрытый `build.log` сохраняет вывод загрузки Git, Railpack, BuildKit, проверки OCI и публикации, включая вывод до ошибки. Сохраните напечатанный каталог для диагностики и повтора деплоя. Если площадка использует защищённый профиль запуска, его владелец привязывает исполняемый файл из OCI к этой ревизии. После `ready` запросите `/` по назначенному HTTPS-адресу. Пример отвечает `Hello, World! 🚂 Running on Railway`. [Публикация образов в Skopeo](https://github.com/podman-container-tools/skopeo/blob/main/docs/skopeo-copy.1.md) · [Профиль запуска](runtime-guard.md)

## Деплой через HTTP API

Этот вариант рассчитан на Bash, `curl`, `jq` и `openssl` и подтверждённое окружение на работающем кандидате. Задайте `IORI_API_URL` как HTTPS-корень без завершающего слэша, `IORI_TOKEN_FILE` как защищённый файл с авторизованным токеном Kaname для Iori, `ENV_ID` и `DEPLOY_SPEC` как готовую декларацию с точными ссылками. Для примера нужны права на чтение базы, запись и чтение статуса. Выполняйте блоки в отдельной Bash-сессии. При сбое сессия остановится, а напечатанный каталог намерения останется для продолжения.

Для первого выпуска тем же HTTP-клиентом можно выполнить подготовительные вызовы. Для каждой записи сохраните отдельный `Idempotency-Key` до отправки. Для резерва сохраните тело, для Vault сохраните ссылку на точный защищённый источник, позволяющий воспроизвести вход. Тело со значениями остаётся в этом источнике и исключается из журнала намерений и артефактов CI. Все успешные ответы на эти записи имеют форму `Operation`.

| Подготовка | Публичный вызов и поля тела |
|---|---|
| Узнать существующие ID | `GET /iori/v1/applications?projectId=…`, затем `GET /iori/v1/environments?applicationId=…` для подтверждённого приложения. |
| Зарезервировать приложение и первое окружение | `POST /iori/v1/applications` с `projectId`, `name`, `initialEnvironmentName`. ID находятся в `response.application.applicationId` и `response.initialEnvironment.environmentId`. |
| Зарезервировать дополнительное окружение | `POST /iori/v1/environments` с `applicationId` и `name`. ID находится в `response.environment.environmentId`. |
| Создать конфиг или секрет своего Environment | `POST /iori/v1/configs` или `POST /iori/v1/secrets` с `environmentId`, `name` и объектом строковых `values`. Для декларации возьмите `response.item.id` и `response.item.version`. |

Передайте квитанции владельцам регистрации и дождитесь подтверждения нужных объектов, как описано в шагах 1 и 2. В дальнейшие команды подставьте ID и версии из квитанций. [Регистрация и прикладные права](../product/production/api-contract.md#методы-клиентов-и-настройки)

Подготовьте функцию и сохраните точное намерение вне рабочего дерева.

```bash
set +x
set -euo pipefail
umask 077

iori_http() {
  local iori_bearer
  iori_bearer=$(<"$IORI_TOKEN_FILE")
  [[ "$iori_bearer" =~ ^[A-Za-z0-9._-]+$ ]] || return 2
  curl -q --silent --show-error --fail-with-body --proto '=https' --max-time 15 \
    --header @<(printf 'Authorization: Bearer %s\n' "$iori_bearer") "$@"
}

iori_state_root="${XDG_STATE_HOME:-$HOME/.local/state}/iori/intents"
mkdir -p "$iori_state_root"
iori_intent_dir=$(mktemp -d "$iori_state_root/api-XXXXXX")
printf '%s\n' "$iori_intent_dir"

iori_env_url="$IORI_API_URL/iori/v1/environments/$ENV_ID"
iori_http "$iori_env_url" > "$iori_intent_dir/base.json"
jq -e '.writePrecondition | strings | select(length > 0)' \
  "$iori_intent_dir/base.json" > /dev/null

iori_http -X POST -H 'Content-Type: application/json' \
  --data-binary @"$DEPLOY_SPEC" "$iori_env_url:validateSpec" | jq -e '.valid == true'

jq --slurpfile spec "$DEPLOY_SPEC" '{writePrecondition, spec: $spec[0]}' \
  "$iori_intent_dir/base.json" > "$iori_intent_dir/request.json"
openssl rand -hex 16 > "$iori_intent_dir/idempotency-key"
printf '%s\n' "$iori_env_url" > "$iori_intent_dir/environment-url"
```

Выполните запись. При таймауте с неизвестным исходом восстановите функцию `iori_http`, задайте ранее напечатанный `iori_intent_dir` и повторите только этот блок с той же установкой, окружением и исходным субъектом. При подтверждённом конфликте подготовьте новое намерение по шагу 4.

```bash
iori_env_url="$IORI_API_URL/iori/v1/environments/$ENV_ID"
[[ "$iori_env_url" == "$(<"$iori_intent_dir/environment-url")" ]]
iori_http -X POST -H 'Content-Type: application/json' \
  -H "Idempotency-Key: $(<"$iori_intent_dir/idempotency-key")" \
  --data-binary @"$iori_intent_dir/request.json" "$iori_env_url:replaceSpec" \
  > "$iori_intent_dir/receipt.json"

jq -e 'select(.done == true and (.response.revision | type == "string")) |
  {operationId: .id, revision: .response.revision}' "$iori_intent_dir/receipt.json"
```

Квитанция доступна по `GET /operations/{operation_id}` на том же хосте. Статус берётся отдельным вызовом с номером ревизии. Повторяйте чтение с учётом `Retry-After`, пока `result` равен `wait` и действует ваш дедлайн. Блок показывает состояние на `evaluatedAt`. Для решения об успехе в автоматизации используйте `ready` с положительным остатком `freshUntil − evaluatedAt − RTT`. `attempt_failed` и `superseded` требуют разбора.

```bash
iori_revision=$(jq -er '.response.revision' "$iori_intent_dir/receipt.json")
iori_http "$iori_env_url/status?revision=$iori_revision" |
  jq '{revision, desiredRevision, state, result, evaluatedAt, freshUntil}'
```

[Контракт HTTP](../product/production/api-contract.md) · [OpenAPI](../product/production/openapi-v1.yaml) · [Развёртывание платформы](platform.md)
