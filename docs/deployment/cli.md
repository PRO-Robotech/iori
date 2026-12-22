# CLI Iori

Проверить состояние по тем же ID можно в [браузерной консоли](browser.md). Команды `create app`, `create env` и `events` используют те же обработчики, что `app create`, `env create` и `get events`. Выданную команду подтверждения плана можно выполнить без изменений.

Укажите в `IORI_BUNDLE` абсолютный путь к проверенному распакованному пакету той же версии, что установлена на площадке. На компьютере клиента начните со справки поставляемого CLI.

```sh
"$IORI_BUNDLE/bin/iori" version
"$IORI_BUNDLE/bin/iori" version --client -o json
"$IORI_BUNDLE/bin/iori" admin attach --help
```

### Подсказки по Tab

В Bash подключите автодополнение на время текущего сеанса. Вызовите `iori` из той же поставки.

```bash
export PATH="$IORI_BUNDLE/bin:$PATH"
source <(iori completion bash)
```

Введите `iori get dat` и нажмите Tab. Bash дополнит строку до `iori get databases `. Также можно дополнить `iori create a` до `iori create app ` или `iori events --fo` до `iori events --for `. В приглашении `iori>` после `iori admin attach console` подсказки уже включены. Наберите `get dat` и нажмите Tab. Если есть несколько вариантов, например после `get app`, консоль покажет `app` и `apps`. Для выполнения команды нажмите Enter.

Подсказки используют только встроенные названия команд и ресурсов. Они работают без обращения к API, чтения профиля и перечисления ваших приложений. Ввод пароля, кода подтверждения и содержимого файла через `put` остаётся приватным. В интерактивной консоли доступны команды `workload` и `web`. Для регистрации, подтверждения почты и восстановления доступа подсказки доступны в локальном терминале через `iori admin attach auth`.

### Как разобраться в сбое

Выполните `describe env/ENV_ID`. При известной ошибке в конце вывода появятся команды, которые можно скопировать в `iori>`. Например, после неудачной проверки работоспособности компонента консоль предложит посмотреть сохранённое описание конкретной ревизии, журналы приложения за последние 15 минут и историю действий. При ошибке маршрута она предложит журнал ingress. Все команды в этом блоке читают данные и требуют обычных прав пользователя на соответствующий ресурс.

Сверяйте номер ревизии и время сбоя. Журнал за интервал может включать несколько ревизий. Если образ поступил из внешнего реестра без сборки в Iori, журнал сборки может быть пустым. В этом случае сверьте имя, digest и доступность образа в указанном реестре. Команда `describe` не загружает журналы автоматически.

### Справка

До входа откройте справку по командам установленной консоли через `iori project grant --help`, `iori workload get --help`, `iori workload grant --help`, `iori workload revoke --help` или `iori web check --help`. Справка доступна без профиля и подключения к кластеру. Для выполнения этих команд откройте `iori admin attach --port PORT console` и войдите под своей учётной записью. В приглашении консоли вводите команды без префикса `admin`.

Команда `version` работает без профиля и подключения к сети. Сверьте `clientVersion.gitCommit` с `sourceRevision` из `release.json` проверенного пакета. В приглашении `iori>` выполните `version` ещё раз. В консоли вывод относится к бинарнику в Pod `admin`. Если идентификаторы различаются, для подключения возьмите клиент из пакета установленной ревизии. У локальной сборки без метки выпуска вместо идентификатора отображается `development`.

Для входа через Pod следуйте [инструкции подключения к admin](#работа-через-iori-admin-0). В приглашении `iori>` вводите команды без пути к бинарнику. При прямом доступе к HTTPS API используйте [клиентский профиль](#профиль-и-вход). Формы запросов определены в согласованных [Protobuf](../../proto/kacho/cloud/iori/v1/iori_service.proto), [OpenAPI](../product/production/openapi-v1.yaml) и [контракте API](../product/production/api-contract.md).

## Короткий маршрут пользователя в admin

1. Возьмите клиент из комплекта установленной версии. Оператор площадки предоставляет канал к `iori-admin-0` и браузерный callback. Новый пользователь регистрируется и подтверждает адрес кодом из письма. При обрыве используйте `verify-email` с полученным кодом. Вариант с `--resend` запрашивает новое письмо. Две команды `recover` нужны только для сброса пароля. На изолированном Kind есть отдельный режим `register --test-mailbox` для тестового адреса. [Вход, подтверждение и восстановление](kaname-cli-quickstart.md#вход-через-установленный-iori-admin-0) · [Регистрация в Kind](#регистрация-и-вход)

   ```bash
   "$IORI_BUNDLE/bin/iori" admin attach --port 17240 auth register
   "$IORI_BUNDLE/bin/iori" admin attach --port 17240 auth verify-email
   "$IORI_BUNDLE/bin/iori" admin attach --port 17240 auth verify-email --resend
   "$IORI_BUNDLE/bin/iori" admin attach --port 17240 auth recover
   "$IORI_BUNDLE/bin/iori" admin attach --port 17240 auth recover --complete
   ```

2. Откройте `"$IORI_BUNDLE/bin/iori" admin attach --port 17240 console`. Дальше вводите команды в `iori>` без префикса `iori`. Пройдите оба браузерных входа одним пользователем и подтвердите MFA. Выберите ID из фактической выдачи. Для одного выданного окружения с известным ID можно сразу перейти к его чтению.

   ```console
   auth login --acr 2
   auth login --registration --acr 2
   auth status
   get accounts -o name
   get projects --account account/ACCOUNT_ID -o name
   context use --account account/ACCOUNT_ID --project project/PROJECT_ID
   context current -o name
   get apps
   context use --app app/APP_NAME
   get envs
   ```

   При прямом доступе на проект вместо списка по аккаунту выполните `get projects -o name` и `context use --project project/PROJECT_ID`. Если приложение ещё не создано, выполните `create app --name api --env-name staging --plan` и скопируйте команду подтверждения из плана. Для отдельного нового окружения существующего приложения используйте план и подтверждение `apply -f`. [Создание приложения](#создание-приложения-и-федерации-из-выбранного-проекта) · [Первый запуск из манифеста](#первый-запуск-нового-окружения-из-манифеста) · [Notes с PostgreSQL](#notes-с-postgresql-из-консоли-admin)

3. Прочитайте состояние, журналы и события. После выбора приложения вместо `env/ENV_ID` в командах чтения ниже можно указать `env/ENV_NAME`. `help`, `get --help` и `help top` работают в той же консоли. [Обращение к окружению по имени](#обращение-к-окружению-по-имени)

   | Что проверить | Команды в `iori>` |
   |---|---|
   | Приложение и окружение | `get app/APP_ID`, `describe app/APP_ID`, `get env/ENV_ID`, `describe env/ENV_ID` |
   | Назначение, ревизия и статус | `get assignment --env env/ENV_ID`, `get revisions --env env/ENV_ID -o wide`, `status env/ENV_ID --revision N` |
   | Журналы | `logs env/ENV_ID --since 5m`, `logs env/ENV_ID -f`, `logs env/ENV_ID --source ingress`, `logs env/ENV_ID --source build`, `logs env/ENV_ID --source db --database REQUEST_ID` |
   | HTTP, журналы и ресурсы | `describe env/ENV_ID --observability --resources`, `top env/ENV_ID --since 15m`, `top env/ENV_ID --resources -o wide` |
   | Действия в окружении | `events --for env/ENV_ID -o wide` показывает аудит Iori |
   | PostgreSQL | `get databases --env env/ENV_ID -o wide`, `describe database/SOURCE_ID --env env/ENV_ID`, `top database/SOURCE_ID --env env/ENV_ID` |
   | Согласование миграции PostgreSQL | `database migration preview --env env/JOB_ENV_ID`, затем ручное подтверждение выбранного отпечатка. [Проверка цели и подтверждение](#подтверждение-миграции-postgresql) |

   В таблице базы `REQUEST ID` передаётся в `logs --database` и `workload grant --database`. Ссылка `database/SOURCE_ID` подходит для `get`, `describe` и `wait`. [Диагностика PostgreSQL](#доступ-приложения-к-postgresql)

4. Выполните нужное действие с точным Env и ревизией. Подготовьте файл через `put spec.yaml` и завершите ввод отдельной строкой с точкой. Проверьте квитанцию и состояние её ревизии.

   | Действие | Команда или последовательность в `iori>` |
   |---|---|
   | Первый запуск нового окружения | `apply -f first.yaml --plan`, затем команда `apply -f first.yaml --confirm-grant …` из плана |
   | Первая выкладка в уже созданном пустом окружении | `apply env/ENV_ID -f spec.yaml --if-empty --wait --intent-file first.intent.json` |
   | Обновление | `spec export env/ENV_ID`, затем `apply env/ENV_ID -f update.json --if-revision N --wait --intent-file update.intent.json`. Подставьте ревизию из экспорта и передайте полную исправленную декларацию. |
   | Откат | `rollback --env ENV_ID --to PREVIOUS_REVISION --wait --intent-file rollback.intent.json` сохраняет новую ревизию из истории. |
   | Продвижение | `promote --from-env SOURCE_ENV_ID --revision READY_REVISION --env ENV_ID --spec target.yaml --wait --intent-file promote.intent.json` выкладывает полную декларацию назначения с привязкой к готовой исходной ревизии. |
   | Остановка и запуск | `stop env/ENV_ID --revision RUNNING_REVISION` и `start env/ENV_ID --revision STOPPED_REVISION` для окружения с одним обычным `worker` или `web` без явного `route`. Команды ждут соответственно `suspended` и `ready`. |
   | Копирование окружения с первым запуском | `copy env/SOURCE --revision N --to app/APP_ID --name env-copy --reuse-image --copy-command --plan`. Проверьте исходную ревизию и запустите команду подтверждения из плана. |
   | Поэтапное копирование | `copy env/SOURCE --revision N --to app/APP_ID --name env-copy --reserve-only` или `copy app/SOURCE --from-env env/SOURCE_ENV --revision N --to project/PROJECT_ID --name app-copy --env-name dev --reserve-only`. Завершите регистрацию и подключите зависимости назначения. |
   | Удаление только незавершённой резервации окружения | `delete env/DRAFT_ID --app app/APP_ID --if-revision 0 --confirm env/DRAFT_ID`. Только создатель незавершённой резервации дополнительного Env без подтверждения, ревизии, назначения и объектов Vault может освободить имя. |
   | Удаление остановленного дополнительного worker | `delete env/ENV_ID --app app/APP_ID --if-revision STOPPED_REVISION --confirm env/ENV_ID`. Требуются действующий регистрационный вход с ACR 2 и подтверждённая остановка окружения без зависимостей. После удаления имя можно использовать для нового Env. |

   При обрыве первого запуска повторите подтверждённую команду `apply -f` в исходном сеансе. Для отдельной выкладки используйте `resume --intent-file FILE --wait`. Если сеанс завершён, прочитайте напечатанную квитанцию через `operation get --id OPERATION_ID`. [Копирование](#копирование-окружения-или-приложения) · [Повторное использование освобождённого имени](#удаление-незавершённой-резервации-окружения)

5. Для командного доступа действуйте под учётной записью с нужными правами. Сохраните адрес для приглашения через `put address`. После принятия приглашения проверьте активное членство и выдайте доступ к выбранному ресурсу. Для отзыва используйте ID привязки из `get grants --project PROJECT_ID`. [Командный доступ и отзыв](#командный-аккаунт-и-доступ-коллеги-к-проекту)

   ```console
   member invite --account account/ACCOUNT_ID --email-file address
   project grant --project project/PROJECT_ID --confirm project/PROJECT_ID
   grant create --account ACCOUNT_ID --project PROJECT_ID --user USER_ID --role iori.observer --app APP_ID --env ENV_ID
   grant revoke BINDING_ID --project PROJECT_ID --confirm BINDING_ID
   ```

   Встроенный путь Kaname охватывает вход, каталог, приглашение и выдачи, необходимые для Iori. Общие административные операции выполняются в Kaname. Для Secret и Config используйте отдельный `auth login --vault --acr 2`. По завершении введите `exit`.

### Обращение к окружению по имени

Выберите проект через `context use --project project/PROJECT_ID`. Возьмите имя приложения из колонки `NAME` команды `get apps` и выберите его через `context use --app app/APP_NAME`. После этого `get envs` показывает окружения выбранного приложения. Например, для приложения `api` и окружения `staging` в приглашении `iori>` используйте:

```console
context use --app app/api
get envs
get env/staging
describe env/staging
logs env/staging -f
top env/staging --resources
get events --for env/staging
get revisions --env env/staging
```

CLI ищет только точное имя в доступном каталоге выбранного приложения. Если подходящего окружения нет или найдено несколько совпадений, проверьте `context current` и `get envs`. Для точечного доступа к окружению используйте `env/ENV_ID` из квитанции или выдачи, без выбора приложения. Ссылки с префиксами `ien-` и `iap-` трактуются как ID соответствующего ресурса. Журналы с `-f` продолжают чтение по найденному ID.

Выбор аккаунта или проекта и открытие новой консоли сбрасывают выбранное приложение. В Bash и консоли Tab подсказывает `context use --app` и типы ресурсов по встроенному списку. Имена доступны в выводе `get apps` и `get envs`.

## Профиль и вход

### Локальная сборка и профиль оператора

Для вызовов клиентского CLI нужен доступный HTTPS API Iori и действующее удостоверение Kaname для этой установки. В CLI доступны `profile set`, `auth login`, `app create`, `app list`, `env create`, `env list`, `spec validate`, `spec history`, `spec show`, `audit list`, `deploy`, `resume`, `rollback`, `promote`, `operation get`, `status` и команды Secret и Config из раздела Vault. Серверное чтение истории проверено через HTTPS и PostgreSQL. На чистом Kind с пакетом `0a8926d0` через консоль admin проверены `status --watch`, `promote` и готовность обоих окружений после переноса.

Для разработки из корня репозитория можно отдельно собрать `./iori` командой `GOWORK=off go build -mod=readonly -trimpath -o ./iori ./cmd/iori`. Клиентские примеры ниже используют бинарник из пакета.

Оператор предоставляет профиль `${XDG_CONFIG_HOME:-$HOME/.config}/iori/profiles/demo.json`. Замените значения в примере на согласованные для своей установки. Относительные `pemFile` и `caFile` разрешаются от каталога профиля. При отсутствии `caFile` используются системные корневые сертификаты.

```json
{
  "apiUrl": "https://iori.example.org",
  "portalUrl": "https://portal.example.org",
  "issuer": "https://kaname.example.org",
  "audience": "https://iori.example.org",
  "portalClientId": "uoc_iori_portal",
  "registration": {
    "portalUrl": "https://registration.example.org",
    "portalClientId": "kaname-registration-client"
  },
  "vault": {
    "portalUrl": "https://vault-portal.example.org",
    "audience": "https://openbao.example.org",
    "portalClientId": "uoc_iori_vault_portal"
  },
  "serviceAccountClients": {"sak_iori_ci": "sva_iori_ci"},
  "keys": [{"id": "kaname-signing-key", "algorithm": "EdDSA", "pemFile": "kaname-signing.pub"}]
}
```

Для профиля CI достаточно согласованной пары `serviceAccountClients`. Укажите `portalClientId` для файлового удостоверения пользователя. Храните профиль и ключи в каталогах, которые не могут изменять другие пользователи. Передайте CLI путь к файлу уже выданного access token с правами `0600` или `0400`.

```sh
export IORI_PROFILE=demo
export IORI_TOKEN_FILE=/path/to/kaname-access-token
"$IORI_BUNDLE/bin/iori" spec validate --env "$ENVIRONMENT_ID" --spec spec.json
"$IORI_BUNDLE/bin/iori" deploy --env "$ENVIRONMENT_ID" --spec spec.json
"$IORI_BUNDLE/bin/iori" spec history --env "$ENVIRONMENT_ID"
```

Используйте подтверждённое окружение и разрешённую неизменяемую ссылку на OCI-образ в `spec.json`. `deploy` выводит квитанцию записи Iori и сообщает путь журнала в stderr. В интерактивном режиме сохраните предложенную перед запросом команду `operation get --id IOR_ID`, чтобы прочитать квитанцию после потери ответа, даже если файл намерения недоступен. Для раннего локального среза ожидание готовности проверяется с тестовым источником статуса. [Проверка локального API](platform.md#локальная-проверка-dl01)

Команда `"$IORI_BUNDLE/bin/iori" create app --project "$KANAME_PROJECT_ID" --name web --env-name staging` резервирует приложение и его первое окружение. Команда `"$IORI_BUNDLE/bin/iori" create env --app "$APPLICATION_ID" --name production` добавляет окружение у подтверждённого приложения. Если опустить имя, Iori предложит имя на основе ID. Формы `app create` и `env create` выполняют те же операции с теми же флагами. В консоли admin используйте `help create` или `create app --help`.

При настроенном регистрационном профиле CLI сохраняет намерение, резервирует ID в Iori, регистрирует ресурсы в Kaname и подтверждает их в Iori. Для нового приложения с настроенной федерацией CLI также подключает его сервисную учётную запись. При успешном завершении вы получаете итоговую квитанцию подтверждения окружения. Без регистрационного профиля команда завершается квитанцией резервирования. В настроенном профиле `--reserve-only` позволяет остановиться после резервирования, выдать права на точные ID и продолжить через `"$IORI_BUNDLE/bin/iori" resume --intent-file PATH`. Подробности приведены в [первом сценарии через admin](#первый-project-app-и-environment) и в [описании восстановления](#намерение-и-восстановление-квитанции).

После подтверждения Environment для web и worker запросите первое назначение командой `"$IORI_BUNDLE/bin/iori" env assign --env "$ENVIRONMENT_ID" --controller "$CONTROLLER_SUBJECT_ID" --expected-generation 0`. Укажите ID ServiceAccount контроллера из Kaname. Для следующего назначения передайте текущее поколение из состояния назначения. Квитанция с `result=requested` фиксирует новое поколение. Контроллер продолжает работу с ним в состоянии `pending_barrier`. Если ответ потерялся, `"$IORI_BUNDLE/bin/iori" resume --intent-file PATH` повторит точный запрос или прочитает сохранённую операцию.

### Профиль и браузерный вход

```sh
unset IORI_TOKEN_FILE
"$IORI_BUNDLE/bin/iori" profile set demo --api-url https://iori.example.org \
  --portal-url https://portal.example.org --trust-file /path/to/operator-profile.json
"$IORI_BUNDLE/bin/iori" auth login --profile demo
export IORI_PROFILE=demo
```

`--api-url` задаёт точный HTTPS origin API. CLI добавляет `/iori/v1` к методам Iori, а общий `OperationService.Get` вызывает через `/operations/{id}` на том же origin. `--portal-url` задаёт точный HTTPS origin доверенного портала. Профиль выбирается по `--profile`, затем `IORI_PROFILE`, затем имени `default`. Каждый вызов записи требует явный ID цели из команды или доверенного файла намерения. Профиль не задаёт окружение по умолчанию. Смена профиля не меняет цель сохранённого намерения.

Проверка TLS включает имя сервера и цепочку системных CA либо утверждённый PEM из профиля `--ca-file PATH`. Корневые сертификаты и привязку доверенного issuer Kaname к профилю предоставляет оператор. CLI передаёт удостоверение только настроенному origin и не переносит его при перенаправлении. Профиль хранит адреса и параметры доверия. Секрет confidential-клиента принадлежит серверу портала.

Для `auth login --registration` нужен блок `registration` с отдельными адресом портала и OAuth-клиентом. Для `auth login --vault` нужен блок `vault` со своими адресом, аудиторией и клиентом. Возьмите эти публичные значения у оператора. В Pod `admin` они уже настроены.

Для нового профиля `--trust-file` указывает на защищённый операторский JSON с теми же полями доверия, что в примере выше. Относительные пути к CA и открытым ключам разрешаются от каталога этого файла. При обновлении профиля команда может взять параметры из имеющегося файла. `--no-browser` выводит URL портала и код подтверждения для открытия вручную. Браузеру нужен доступ к loopback CLI. Удалённый сеанс позволяет задать фиксированный порт через `--no-browser --callback-port PORT` и доставить callback туда по отдельному локальному каналу. Явный `IORI_TOKEN_FILE` продолжает выбирать файловый режим.

### Как найти проект, приложение и окружение

В обычном терминале сначала выберите профиль. Для каталога проектов войдите в Iori и в регистрационный портал под одним пользователем. На каждом шаге выберите одну строку из вывода `-o name` и передайте её целиком следующей команде. Родительские флаги `get` принимают такие ссылки и обычные ID из таблицы. Для всего доступного каталога проектов выполните `get projects -o name` без `--account`. [Настройка профиля](#профиль-и-браузерный-вход)

```sh
export IORI_PROFILE=demo
"$IORI_BUNDLE/bin/iori" auth login --acr 2
"$IORI_BUNDLE/bin/iori" auth login --registration --acr 2
"$IORI_BUNDLE/bin/iori" auth status
"$IORI_BUNDLE/bin/iori" get accounts -o name
"$IORI_BUNDLE/bin/iori" get projects --account account/ACCOUNT_ID -o name
"$IORI_BUNDLE/bin/iori" get apps --project project/PROJECT_ID -o name
"$IORI_BUNDLE/bin/iori" get app/APP_ID -o wide
"$IORI_BUNDLE/bin/iori" describe app/APP_ID
"$IORI_BUNDLE/bin/iori" get envs --app app/APP_ID -o name
"$IORI_BUNDLE/bin/iori" get env/ENV_ID
"$IORI_BUNDLE/bin/iori" describe env/ENV_ID
"$IORI_BUNDLE/bin/iori" get revisions --env env/ENV_ID -o name
```

Команда `describe app/APP_ID` показывает проект, аккаунт, регистрацию и все видимые окружения приложения. Возьмите из столбца `RESOURCE` нужную ссылку `env/ENV_ID` и передайте её в `describe`, `status`, `logs` или `top`. Для записи используйте ту же ссылку.

```sh
iori apply env/ENV_ID -f spec.yaml --if-empty --wait --intent-file first.intent.json
iori get revisions --env env/ENV_ID
iori deploy env/ENV_ID -f updated.yaml --if-revision 1 --wait --intent-file update.intent.json
```

Первый вызов создаёт ревизию только в пустом окружении. Перед обновлением подставьте актуальный номер вместо `1`. Обе команды сохраняют декларацию целиком. Укажите все нужные компоненты, связи и ранее принятые заказы PostgreSQL. Сокращение `-f` равнозначно `--filename` и `--spec`. Укажите ровно одно окружение и один файл. При потере ответа на обновление выполните `iori resume --intent-file update.intent.json --wait` в том же профиле. Если другой пользователь уже изменил декларацию, прочитайте новую ревизию и проверьте изменения до следующей записи.

Ссылки можно копировать и при создании ресурсов. Например, в консоли после `get accounts -o name` передайте выбранную строку в `project create --account account/ACCOUNT_ID --name notes`. Затем используйте `app create --project project/PROJECT_ID --name api --env-name dev` и `env create --app app/APP_ID --name stage`. В командах `project grant` и `grant revoke` тип ссылки в `--confirm` должен совпадать с целью. Обычные ID и ссылки на ту же цель дают один и тот же запрос.

Для приглашения подойдёт `member invite --account account/ACCOUNT_ID --email-file address`. Когда коллега примет приглашение, проверьте его через `get member/USER_ID --account account/ACCOUNT_ID`. Для выдачи прав передайте `--user member/USER_ID`, для отзыва укажите `grant revoke grant/BINDING_ID --project project/PROJECT_ID --confirm grant/BINDING_ID`. Для оператора укажите также исходные `--account account/ACCOUNT_ID --app app/APP_ID --env env/ENV_ID`.

В [консоли admin](#работа-через-iori-admin-0) профиль уже установлен. Выполните оба входа по инструкции консоли. Команды `get` и `auth status` одинаковы в обоих режимах. Команда `"$IORI_BUNDLE/bin/iori" get --help` показывает весь каталог. Для форм конкретного ресурса, обязательных ID и примеров используйте `"$IORI_BUNDLE/bin/iori" get RESOURCE --help` или `-h`, например `"$IORI_BUNDLE/bin/iori" get grants --help`. В консоли вводите `get --help` или `get RESOURCE --help` без пути к бинарнику.

* `auth status` локально проверяет удостоверения. В колонках `SESSION` и `LOCAL STATUS` видны результаты для Iori, регистрации и Vault. Проверенная сессия получает статус `verified`, время окончания указано по UTC. Для отсутствующего основного входа команда возвращает код `3` и подсказку. При несовпадении пользователей повторите дополнительный вход под текущим пользователем. Права на конкретный ресурс и отзыв доступа проверяет сервер при запросе.
* `get accounts` показывает ID и названия аккаунтов текущего пользователя из `GET /iam/v1/me`. Для одного аккаунта используйте `"$IORI_BUNDLE/bin/iori" get account ACCOUNT_ID`. Команда `"$IORI_BUNDLE/bin/iori" get projects --account ACCOUNT_ID` запрашивает проекты выбранного аккаунта и проверяет принадлежность каждой строки ответа.
* `get projects` сверяет пользователя через `GET /iam/v1/me` и читает видимые ему страницы `GET /iam/v1/projects` в Kaname. Если доступ выдан непосредственно на проект и имя аккаунта недоступно, таблица показывает ID аккаунта. В JSON в этом случае `accountName` пуст. Выбор проекта сам по себе не выдаёт прав. Если приложений ещё нет, начните с [создания первого приложения](#первый-project-app-и-environment).
* `describe env ENV_ID` показывает регистрацию, сохранённую ревизию, состояние компонентов и доступное следующее действие. Для незавершённой регистрации найдите исходный файл намерения и продолжите через `resume`. Для подтверждённого окружения без декларации появится подсказка о первой выкладке. После выкладки CLI запрашивает статус именно прочитанной ревизии. Состояние `superseded` означает, что за это время уже приняли другую ревизию. В поле `Desired revision` указан её номер.
* HTTPS-адрес в `describe` появляется у готового web-компонента после проверки актуального отчёта и маршрута, если адрес совпал в последнем наблюдении и подтверждении. Это адрес из статуса Iori. Запрос к самому приложению выполняется отдельно. Если сервер отклонит чтение статуса, CLI сообщит об отказе и не выведет частичную сводку.
* Колонка `REGISTRATION` сообщает состояние регистрации ресурса. В `get env` поля `SPEC` и `REVISION` относятся к сохранённой декларации. После выкладки команда `status` показывает фактическое состояние ревизии.

После выкладки передайте ту же ссылку на окружение командам статуса, логов и HTTP-метрик. В примере `17` — номер ревизии из `describe`. Для просмотра логов и метрик нужны соответствующие права в этом окружении.

```sh
"$IORI_BUNDLE/bin/iori" status env/ENV_ID --revision 17 -o table
"$IORI_BUNDLE/bin/iori" logs env/ENV_ID --since 5m
"$IORI_BUNDLE/bin/iori" top env/ENV_ID
```

Для команд `get` по умолчанию выводится таблица. Вариант `-o wide` добавляет сведения о родительских ресурсах или времени изменения. Формат `-o name` даёт по одной ссылке на строку. Для аккаунтов, проектов, приложений, окружений, секретов и конфигураций эту ссылку можно передать обратно, например `"$IORI_BUNDLE/bin/iori" get env/ENV_ID`. Для назначения контроллера используйте `"$IORI_BUNDLE/bin/iori" get assignment --env env/ENV_ID`, для ревизии — `"$IORI_BUNDLE/bin/iori" get revision/N --env env/ENV_ID` с той же ссылкой на окружение. Используйте `-o json` для автоматизации. Ответ `get env -o json` содержит только метаданные окружения, состояние и при наличии номер ревизии. Содержимое декларации и ключ предварительной проверки записи исключены.

Для списков приложений, окружений, секретов и конфигураций CLI читает одну страницу. Когда есть продолжение, в терминале появляется подсказка. Возьмите `nextPageToken` из JSON и повторите тот же запрос с `--page-token TOKEN`. Старые формы `app list` и `env list` по умолчанию выводят JSON.

```sh
"$IORI_BUNDLE/bin/iori" get apps --project PROJECT_ID --page-size 20 -o json
"$IORI_BUNDLE/bin/iori" get apps --project PROJECT_ID --page-size 20 --page-token TOKEN -o json
"$IORI_BUNDLE/bin/iori" get secrets --env ENV_ID
"$IORI_BUNDLE/bin/iori" get configs --env ENV_ID
"$IORI_BUNDLE/bin/iori" get secret SECRET_ID -o wide
"$IORI_BUNDLE/bin/iori" get config CONFIG_ID -o json
"$IORI_BUNDLE/bin/iori" get databases --env ENV_ID -o wide
"$IORI_BUNDLE/bin/iori" get databases --env ENV_ID -o name
"$IORI_BUNDLE/bin/iori" get database/SOURCE_ID --env ENV_ID -o json
```

Для Secret и Config выводятся метаданные, включая версию. Значения доступны только через отдельные [команды чтения](#vault-и-чтение-метаданных) с записью в защищённый файл. При работе со значениями используйте [вход для Vault](#браузерный-вход-для-vault).

В `get databases` одна строка соответствует принятой заявке PostgreSQL в текущей декларации. `REQUEST ID` берётся из `databaseRequests[].id`, `SOURCE ID` возвращает сервер для регистрации источника, `CLASS` задаёт класс обслуживания. Для чтения одной заявки передайте с тем же `--env` строку `database/SOURCE_ID` из `-o name` или используйте `get database SOURCE_ID --env ENV_ID`. Команда `workload grant` принимает `--database database/SOURCE_ID` или `--database REQUEST_ID`.

Формат `-o wide` добавляет ID окружения и номер текущей ревизии. Формат `-o json` выводит объект заявки с полями `requestId`, `class`, `sourceId`. У списка эти объекты находятся в массиве `databases`. Обе команды читают одну текущую декларацию окружения и не принимают параметры пагинации. Если в доступной декларации нет указанного `SOURCE_ID`, одиночное чтение завершится с кодом `5`. Если для принятой заявки нет однозначной цели регистрации, команда сообщит об ошибке каталога. Строка в каталоге сама по себе не подтверждает готовность PostgreSQL или доступ приложения.

Для состояния отдельной базы передайте `REQUEST_ID` из таблицы или `database/SOURCE_ID` из `get databases --env ENV_ID -o name`.

```sh
"$IORI_BUNDLE/bin/iori" describe database primary --env env/ENV_ID
"$IORI_BUNDLE/bin/iori" describe database/SOURCE_ID --env env/ENV_ID -o json
"$IORI_BUNDLE/bin/iori" wait --for=condition=Ready database/SOURCE_ID --env env/ENV_ID --timeout 10m
```

Команды требуют текущего права `readEnvironment`. Они связывают ответ с заявкой выбранного окружения. `describe` показывает фазу, причину и следующее действие. `Pending` показывает подтверждённый этап ожидания ресурсов, публикации привязки или PostgreSQL. `Failed` показывает подтверждённый окончательный отказ владельца. `Ready` означает свежую проверку SQL владельцем этой базы. Проверка доступа самого приложения выполняется отдельно под его workload identity. При `Unknown` поле `reason` различает отсутствие или недоступность источника состояния, отсутствие активного назначения и неподтверждённое либо просроченное наблюдение. При смене назначения во время чтения API просит повторить запрос. Если источник состояния не настроен, передайте оператору окружение, ID заявки, ID источника и причину.

`wait` показывает изменения причины в stderr и опрашивает состояние до свежего `Ready`, окончательного отказа или дедлайна. Команда закрепляет идентификатор источника, а принятые обновления декларации того же заказа допускаются. Код `0` означает подтверждение готовности, `7` — подтверждённый отказ, `9` — дедлайн без подтверждения, `10` — отсутствие настроенного источника или неподтверждённые данные владельца, требующие проверки оператором. `--timeout 0` запрашивает состояние один раз. `Ctrl-C` завершает локальное ожидание с кодом `130`. Формат JSON следует [публичному контракту](../product/production/openapi-v1.yaml).

При ошибке `DATABASE_REQUESTS_IMMUTABLE` сохраните все показанные пары `REQUEST ID` и `CLASS` в следующей декларации, затем повторите `"$IORI_BUNDLE/bin/iori" spec validate --env ENV_ID --spec iori.yaml`.

В табличном выводе `auth status` после основного входа могут появиться подсказки `auth login --registration --acr 2` и `auth login --vault --acr 2`. Первый вход нужен для каталога и регистрации ресурсов. Второй понадобится при работе со значениями секретов и конфигураций. Войдите под тем же пользователем. При `account-mismatch` сравните идентификаторы в колонке `ACCOUNT` или поле `accountId` в JSON. Повторите вход для нужной сессии и выберите тот же аккаунт, что в строке Iori. CLI показывает только проверенные идентификаторы аккаунтов одного пользователя. При `subject-mismatch` идентификатор чужого аккаунта скрыт. Это предупреждение о разных контекстах сеансов. Доступ к проекту может быть выдан напрямую. Без `--account` код `0` у `auth status` означает успешную проверку основного удостоверения. Доступ к выбранному проекту проверяется при запросе.

Перед выдачей прав выполните `auth status --account account/ACCOUNT_ID`. Можно передать и сам `ACCOUNT_ID`. Команда проверяет локальные удостоверения и сохраняет текущий выбор аккаунта. Если удостоверение выдано для другого аккаунта, CLI возвращает код `3` и подсказывает, какой вход повторить. Статус `account-claim-absent` означает, что в удостоверении нет идентификатора аккаунта. В таком случае проверку доступа выполняет сервер. Для просмотра своих аккаунтов используйте `get accounts`.

К одному Pod `admin` одновременно подключается один сеанс. Приглашённый коллега может воспользоваться собственным профилем CLI или подключиться после освобождения консоли. Перед выходом сохраните ID операций и выданных прав. Проверьте членство через `get member/USER_ID --account account/ACCOUNT_ID`. Пока приглашение имеет статус `PENDING`, дождитесь его принятия. Если CLI подтвердил, что запрос на выдачу прав ещё не отправлялся, после перехода в `ACTIVE` повторите ту же команду с тем же журналом. При неизвестном результате отправки сначала сверьте права через `get grants --project PROJECT_ID -o wide`.

При отказе `describe env ENV_ID` сопоставьте ID компонента и причину с номером ревизии. Для `IMAGE_UNAVAILABLE` проверьте импорт и доступ к образу. Для `BINDING_NOT_AVAILABLE` проверьте разрешения на привязку и наличие нужной версии. Если указана команда `"$IORI_BUNDLE/bin/iori" status --env ENV_ID --revision N`, выполните её с показанным номером. Тогда последующее обновление окружения не переключит диагностику на другую ревизию.

### Создание проекта в Kaname

Для первого приложения подойдёт личный проект `default`. Если нужна отдельная область для команды, после двух входов выберите аккаунт из `get accounts`. Подставьте его ID вместо `ACCOUNT_ID`. В примере `store` — имя нового проекта, `store.intent.json` — новый файл в вашем закрытом рабочем каталоге.

```sh
"$IORI_BUNDLE/bin/iori" get accounts
"$IORI_BUNDLE/bin/iori" project create --account ACCOUNT_ID --name store --intent-file store.intent.json
"$IORI_BUNDLE/bin/iori" get projects --account ACCOUNT_ID
"$IORI_BUNDLE/bin/iori" get project PROJECT_ID -o json
```

Успешная команда показывает `succeeded`, ID проекта `prj…`, ID аккаунта и ID операции Kaname `iop…`. Подставьте полученный `prj…` в последнюю команду. Для автоматизации `-o json` возвращает квитанцию с `operationId`, `projectId` и `result`, а `-o name` выводит `project/prj…`. Видимость в списке и права на следующий шаг проверяются отдельно. Создание проекта не выдаёт контроллеру доступ к создаваемым приложениям.

| Что произошло | Что делать |
|---|---|
| Ответ прервался после получения ID операции | Выполните `"$IORI_BUNDLE/bin/iori" project status --operation IOP_ID`. В прежнем сеансе также можно повторить `project create` с исходным файлом. Kaname проверит право автора прочитать операцию, даже если список доступных аккаунтов уже изменился. |
| Код `10` и сообщение о неизвестном исходе без ID | Посмотрите `"$IORI_BUNDLE/bin/iori" get projects --account ACCOUNT_ID` и сохраните журнал для сверки. Совпадение имени само по себе не подтверждает вашу операцию. Не отправляйте вторую заявку до выяснения исхода. |
| Имя занято, код `6` | Проверьте список. Для другого проекта выберите новое имя и новый файл намерения. |
| Нет права создать проект, код `4` | Используйте доступный проект либо обратитесь к владельцу аккаунта. После подтверждённого отказа для новой попытки нужен отдельный файл. |

Если не указывать `--intent-file`, CLI выбирает файл в каталоге состояния по профилю, адресам сервисов, пользователю, аккаунту и имени проекта. Повтор команды с теми же параметрами и журналом не отправляет второй запрос создания. Возобновление выполняет сама команда `project create`. В `admin attach` журнал находится в каталоге сеанса и удаляется при его закрытии. До выхода сохраните ID операции и ресурса. При появлении проверенного ID CLI сразу печатает команду чтения операции в stderr.

#### Если прервалось соединение

Заново подключитесь к `admin` и выполните основной и регистрационный входы под тем же пользователем. Для аккаунта, приглашения или проекта подставьте ID `iop…` из подсказки. Для операции самого Iori подставьте её ID `ior…`. Используйте одну подходящую команду.

```text
account status --operation IOP_ID
member status --operation IOP_ID
project status --operation IOP_ID
operation get --id IOR_ID
get grant/BINDING_ID --project PROJECT_ID
get databases --env ENV_ID
```

Для проверки выданных прав нужен ID привязки `BINDING_ID`. Список `get databases` показывает заявки в принятой декларации. Готовность PostgreSQL и точную версию регистрации источника по нему определить нельзя.

`project status` один раз читает `GET /operations/{iop…}`. CLI сверяет автора, тип операции и реквизиты проекта. Повторной заявки на создание нет. Для автоматизации укажите `-o json`. При коде выхода `0` проверьте `status`. Значение `pending` означает, что следует повторить чтение позже. При `succeeded` проверьте `result.projectId` и `result.accountId`. При `failed` команда показывает квитанцию отказа и возвращает код ошибки. При неподтверждённом ответе квитанции нет.

В новом сеансе файл с прежним именем не содержит прежнюю операцию. Повторный `create` может отправить новую заявку. Если подтверждённого `iop…` нет, посмотрите `get projects --account ACCOUNT_ID` и дождитесь сверки исхода. Для App и Env чтение по `ior…` позволяет проверить уже принятый запрос, но не восстанавливает удалённый журнал федерации.

### Интерактивный вход

`"$IORI_BUNDLE/bin/iori" auth login` открывает браузерный вход через `iori-portal`. Портал использует зарегистрированный confidential-клиент Kaname, `authorization_code`, отдельный PKCE S256 и точно утверждённый HTTPS callback. При первом `login_required` портал переводит браузер на `/login` издателя Kaname и строит новый запрос авторизации для той же CLI-сессии. Для указанного `--acr` Kaname выдаёт удостоверение требуемого или более высокого уровня. Если текущий уровень ниже, завершите повышение уровня у Kaname и запустите новую церемонию. [Установка портала](platform.md#портал-браузерного-входа) · [OAuth-церемония Kaname](https://github.com/PRO-Robotech/kaname/blob/979a77fc8f713938e019e0b34ee5e5b16e853ab3/docs/content/api/oauth-ceremony.mdx#L14-L44)

1. CLI заранее открывает временный listener на `127.0.0.1`, создаёт случайный путь и генерирует одноразовые `state` и PKCE verifier. Он передаёт порталу по HTTPS challenge S256, state и точный callback `http://127.0.0.1:<порт>/<путь>`. Портал принимает только литеральный loopback с одним явным портом и допустимым случайным путём. Удалённый хост, userinfo, query, fragment и расширение пути отклоняются. Проверенный адрес сохраняется в транзакции без возможности подмены при возврате.
2. Браузер открывает HTTPS URL доверенного портала. Портал защищает собственную церемонию с Kaname отдельными OAuth state, PKCE и защитой подтверждения от CSRF. После входа и при необходимости повышения ACR он проверяет канонического субъекта, согласованную аудиторию выбранного портала и актуальность сессии. Пользователь явно подтверждает CLI-сессию в браузере по показанным аккаунту, назначению и коду сеанса, совпадающему с выведенным в терминале. Сам факт входа в Kaname завершает только аутентификацию.
3. Возврат на loopback несёт только краткоживущий одноразовый код моста и `state`. CLI проверяет listener, точный путь и state. Код связан с транзакцией, state, challenge, callback, проверенным субъектом, клиентом и аудиторией. CLI погашает код через HTTPS у исходного портала с исходным verifier. Портал погашает код атомарно. Токен доступа передаётся только в защищённом ответе на погашение. Код, verifier и токен исключены из журналирования. Пароль, OTP, access и refresh token через loopback не передаются.
4. CLI получает `Bearer` Kaname для того же субъекта и нужной аудитории и хранит его в защищённом хранилище профиля. CLI сохраняет срок и проверенные идентификаторы исходного субъекта и OAuth-клиента. Конфигурация проекта содержит только ссылки на профиль. Если портал вернул `503` на OAuth callback после неоднозначного обмена, остановите ожидающую команду и снова запустите `"$IORI_BUNDLE/bin/iori" auth login` с теми же параметрами. Новый вход получает собственный код и PKCE. При истечении или отзыве удостоверения пользователь повторяет вход. D1 отдельно отвергает удалённый или изменённый callback, неподтверждённый браузером вход, несоответствие state/verifier и второе погашение. [Одноразовые коды и токены Kaname](https://github.com/PRO-Robotech/kaname/blob/979a77fc8f713938e019e0b34ee5e5b16e853ab3/docs/content/api/oauth-ceremony.mdx#L96-L124)

Портал обязан подтвердить, что закреплённый Kaname выдаёт принимаемое Iori удостоверение с нужной аудиторией, тем же субъектом и ожидаемым поведением отзыва. CLI применяет тот же доверенный профиль проверки канонического субъекта и клиента, что и для файлового входа. Kaname остаётся владельцем OTP, step-up и отзыва. Одноразовый OAuth-код при неизвестном результате обмена не посылается снова. Это условия живой приёмки D1 для браузерного входа. [Контракты D1 и D2](../product/production/integration-contracts.md)

#### HTTP-контракт портального моста

Портал по HTTPS обслуживает отдельный `/cli/v1`. Каждый его профиль закрепляет origin Iori, issuer Kaname, точные `client_id` и `aud`, допустимые уровни ACR и публичные ключи проверки access token. Выдаваемая аудитория задаётся регистрацией confidential-клиента в Kaname. Портал проверяет профиль выданного токена до погашения кода, CLI проверяет токен при получении, Iori проверяет при обращении.

| Маршрут портала | Вход и исход |
|---|---|
| `POST /cli/v1/sessions` | JSON `{apiOrigin, callback, state, codeChallenge, acr?}`. Challenge использует S256. Портал проверяет, что `apiOrigin` разрешён профилем, а `acr` принадлежит его словарю. Возвращает `201 {sessionId, verificationUrl, userCode, expiresAt}`. Время — UTC RFC 3339. CLI проверяет origin `verificationUrl` перед открытием. |
| `GET /cli/v1/sessions/{sessionId}` и `POST /cli/v1/sessions/{sessionId}:approve` | Браузер проходит Kaname OAuth и явное подтверждение. Форма POST передаёт решение и одноразовый CSRF-токен своей браузерной транзакции. На согласии портал возвращает `303` только на сохранённый loopback с `code` и `state`. На отказе сессия терминально закрывается, код отсутствует. |
| `POST /cli/v1/sessions/{sessionId}:redeem` | JSON `{code, codeVerifier}`. Один успех `200 {accessToken, expiresAt}`. Проверяются approval, токен Kaname, привязка `sessionId`, verifier и срок. Погашение атомарно. Клиентский секрет хранится на сервере портала. Портальный мост использует access token и отбрасывает refresh token Kaname. По истечении access token CLI проходит новую церемонию. |

Сессия действует до 5 минут, выданный код — до 60 секунд и в пределах срока сессии. ID и коды криптографически случайны. После пяти неуспешных погашений сессия закрывается. Портал ограничивает создание сессий и даёт `429` с `Retry-After`. Ошибка формы даёт `400`, просроченный, неизвестный или непригодный code — нейтральный `404`, недоступность обязательной проверки — `503`. Успешные и ошибочные ответы сессии запрещают кэширование. Callback и страницы входа запрещают передачу referrer. Токены, callback code, verifier и CSRF исключаются из URL-журналов и диагностики. При `insufficient_user_authentication` CLI показывает допустимый ACR из challenge. Пользователь повторяет `"$IORI_BUNDLE/bin/iori" auth login --acr ACR` с новой церемонией, а сохранённую мутацию продолжает по тому же намерению под той же парой субъект/клиент.

### Федеративная учётка приложения

Оператор может включить выпуск учётки workload при `"$IORI_BUNDLE/bin/iori" app create`. Для этого в доверенном профиле CLI задаются портал Kaname и открытый ключ издателя целевого Kubernetes.

```json
{
  "registration": {
    "portalUrl": "https://registration.example.org",
    "portalClientId": "kaname-registration-client",
    "workloadFederation": {
      "clusterId": "kind-iori",
      "oidcIssuer": "https://kubernetes.example.org",
      "publicKeyFile": "kubernetes-issuer.pub",
      "vaultAudience": "urn:iori:vault:workload",
      "ttlSeconds": 2592000
    }
  }
}
```

`publicKeyFile` содержит SPKI PEM и разрешается относительно файла профиля. Издатель и ключ должны совпадать с учётными данными кластера. Аудитория берётся из установленного профиля доставки workload, а срок укладывается в политику Kaname.

Войдите через `"$IORI_BUNDLE/bin/iori" auth login` и `"$IORI_BUNDLE/bin/iori" auth login --registration --acr 2` под одним пользователем. После подтверждения приложения и его первого окружения CLI создаёт учётку Kaname с именем `iori-<applicationId>` и выпускает ключ `FEDERATED` для точного `system:serviceaccount:<accountId>:<applicationId>` и одной аудитории. Приложение использует штатную пару имени Namespace и ServiceAccount. Дополнительные среды этого приложения используют ту же нативную идентичность.

CLI сохраняет ID обеих операций Kaname в журнале до опроса. После завершения выдачи он вызывает `ApplicationService.EnrollWorkloadIdentity` в Iori и сохраняет ID этой операции. Для продолжения используйте `"$IORI_BUNDLE/bin/iori" resume --intent-file PATH` под тем же пользователем. Журнал сохраняет исходные ключи идемпотентности, публичные ID операций, учётки и ключа, срок действия и дайджест запроса.

| Ответ Kaname | Действие CLI |
| --- | --- |
| Операция принята | Опрос по сохранённому ID. Перезапуск продолжает опрос. |
| Отказ в доступе до принятия запроса | После восстановления прав выполните `"$IORI_BUNDLE/bin/iori" resume` с тем же журналом. |
| Ответ потерян до получения ID | CLI фиксирует неопределённый исход и останавливается. Сохраните журнал для сверки с оператором Kaname. Повторная отправка может создать дубликат. |
| Kaname подтвердил откат выпуска `FEDERATED` | CLI разрешает одну принятую замену под тем же ServiceAccount. Сначала он проверяет исходную операцию по ID и сверяет её с журналом. Перед отправкой сохраняет координаты отменённой операции и отметку о начале новой. Повторный откат останавливает регистрацию. |

Проверка отката относится только к выпуску ключа. [Контракт ответа Kaname](../product/production/kaname-adapter.md#откат-выдачи-федеративного-ключа) определяет, когда повторная отправка безопасна.

Для Kind включите профиль Helm `api.cliLogin.registration` и задайте в материалах Iori API `runtime.workloadEnrollment` с тем же `clusterId` и `vaultAudience`:

```json
{
  "clusterId": "kind-iori",
  "vaultAudience": "https://openbao.prt-openbao.svc.cluster.local:8200/workload",
  "kanameRestOrigin": "https://kaname.prt-kaname.svc.cluster.local:9098",
  "kanameRestCaFile": "/var/run/iori/api/kaname-ca.crt"
}
```

API читает ID регистрационного OAuth-клиента из существующей квитанции его Helm-инициализации. Bearer проверяется на аудиторию issuer Kaname. Файл CA нужен для двух точных чтений на внутреннем REST-порту Kaname. Выдача конфигурации Pod отдельно проверяет живую федерацию и действующую ACL. [API привязки](../product/production/api-contract.md#методы-клиентов-и-настройки)

### Браузерный вход для Vault

Для установки с `protected-oauth` оператор добавляет секцию `vault` в доверенный JSON профиля.

```json
{
  "vault": {
    "portalUrl": "https://vault-portal.example.org",
    "audience": "https://openbao.example.org",
    "portalClientId": "uoc_iori_vault_portal"
  }
}
```

У Vault-портала собственный HTTPS origin, зарегистрированный confidential-клиент Kaname и выделенная аудитория OpenBao. Оба портала доверяют одному издателю Kaname. Для обоих входов CLI использует ключи и CA из профиля. Значения секции должны совпадать с настройками установки. [Профиль установки Vault](api.md#прямой-профиль-vault)

```sh
"$IORI_BUNDLE/bin/iori" auth login --profile demo
"$IORI_BUNDLE/bin/iori" auth login --vault --profile demo
```

Завершите оба входа под одним пользователем Kaname. Второй вход проверяет исходный JWT для одной точной аудитории OpenBao и сохраняет его отдельно в `${XDG_STATE_HOME:-$HOME/.local/state}/iori/credentials/vault/demo.token` с правами `0600`. CLI передаёт пару удостоверений только при совпадении канонического субъекта. После истечения срока повторите вход для соответствующего удостоверения. Завершите второй вход перед операциями со значениями Secret и Config и перед проверкой или выкладкой деклараций с KV-привязками. Iori API требует Vault-удостоверение для этих операций. Для обоих входов доступны `--acr` и `--no-browser`.

### CI

`IORI_TOKEN_FILE` явно выбирает файл с действующим токеном доступа Kaname. Файл передаёт механизм рабочего задания или защищённая конфигурация оператора. Для клиентских проверок D1 фиксирует профиль проверяемых access token, доверенный issuer, ключи проверки, аудиторию Iori и отображение проверенных claims на канонические ID субъекта и клиента. CLI перечитывает файл для новой попытки, проверяет этот профиль и использует `Authorization: Bearer`. Iori выполняет собственную авторитетную проверку, включая отзыв и текущее право. Токен и содержимое файла исключены из аргументов, результатов и диагностики. При заданном файле ошибка удостоверения завершает вызов. Интерактивное окно, переключение к личному профилю, запрос пароля и выбор окружения в CI отсутствуют. Смена токена для продолжения намерения сохраняет канонические ID субъекта и клиента и требует актуального права на операцию.

Один из способов наполнения файла — федерация CI с Kaname через SA `trustedSubjects[]` и обмен `jwt-bearer`. Оператор задаёт допустимые издатель, субъект и аудиторию. При обращении к значению CLI передаёт обычный JWT Kaname того же субъекта для выделенной аудитории. Iori выпускает отдельное доказательство операции, объекта и версии. Защищённый маршрут проверяет это доказательство, актуальное право Kaname и применённую ACL, затем предъявляет Vault исходный JWT. Для человека действует та же схема под его собственным удостоверением. [Федеративный обмен Kaname](https://github.com/PRO-Robotech/kaname/blob/979a77fc8f713938e019e0b34ee5e5b16e853ab3/docs/content/api/tokens.mdx#L676-L705) · [Доступ к Vault](../product/production/vault-contract.md)

Для установок с `protected-oauth` в файловом режиме укажите `IORI_VAULT_TOKEN_FILE` и `IORI_VAULT_AUDIENCE`. CLI читает действующий OAuth JWT Kaname из защищённого файла и проверяет одну точную аудиторию через ключи выбранного профиля. При отдельном человеческом OAuth-клиенте задайте `IORI_VAULT_CLIENT_ID`. Явные переменные `IORI_VAULT_*` имеют приоритет над браузерным удостоверением Vault. Основной и Vault JWT должны принадлежать одному каноническому субъекту. Для CI используйте штатную выдачу Kaname на зарегистрированную аудиторию и доставку файла средствами задания. [Профиль установки Vault](api.md#прямой-профиль-vault)

CLI передаёт второй токен при создании, обновлении и удалении Secret или Config, чтении их значений и при `ReplaceSpec` с настроенным Vault-удостоверением. Для `ValidateSpec` достаточно основного токена, если клиент полностью распознал и проверил декларацию и ни у одного компонента нет привязок. При наличии привязок, неизвестных полей или непроверенной схемы клиент сохраняет проверку второго удостоверения. Это включает проверку KV-привязок в `deploy`, `resume`, `rollback` и `promote`. Метаданные, статус и чтение операции используют основной токен.

В консоли `admin` при создании, обновлении и удалении Secret или Config клиент может продолжить тот же запрос после временного сбоя в пределах 115 секунд. Перед каждой попыткой он заново проверяет владельца, удостоверение и параметры сохранённой операции. Для создания и обновления он также сверяет исходный файл и HMAC входных значений. При удалении повторяет DELETE без тела с исходными идентификатором объекта, `expectedVersion` и ключом идемпотентности. Изменение данных или отзыв права останавливают запись. После выхода из временной консоли её файлы удаляются. Во внешнем CLI для продолжения используйте `resume --intent-file` с исходным файлом.

При выполнении команд выдачи, проверки и отзыва прав приложения CLI сверяет операции регистрации, действующую федерацию workload, окружение и метаданные объекта. При ответе HTTP 429 с причиной RATE_LIMITED клиент ждёт указанный сервером интервал Retry-After и повторяет только этот GET. Если интервал отсутствует, некорректен или превышает остаток времени чтения, CLI возвращает ошибку. При чтении квитанции федерации и её текущего состояния допустим также повтор после HTTP 503 с причиной DEPENDENCY_UNAVAILABLE.

Обе причины делят общий предел в два повтора на GET с минимальными задержками 200 и 600 мс. Ответ Iori должен содержать retryable=true и nextAction=retry_same_request. Перед каждым запросом CLI заново проверяет пользователя и идентификатор OAuth-клиента. Повторы чтения не распространяются на операции выдачи и отзыва прав в Kaname.

Обработка HTTP 429 распространяется на обычные GET команд `app list`, `env list`, `spec history`, `spec show`, `audit list`, `operation get`, `status` с любым режимом ожидания и `web check` для чтения состояния в Iori. CLI закрепляет субъект и OAuth-клиента до первого запроса и проверяет их перед каждым повтором. В пределах общего дедлайна чтения разрешены до двух повторов с положительным `Retry-After` и указанием сервера `retry_same_request`. Если удостоверение изменилось и принадлежит другой паре, клиент прекращает запрос. Например, при откате клиент может повторить чтение окружения или исторической ревизии. Повтор сохраняет исходный адрес и параметры. Автоматического повтора записи ReplaceSpec нет. Если CLI уже вывел путь к сохранённому намерению, продолжайте через `"$IORI_BUNDLE/bin/iori" resume --intent-file <путь>`. Это сохранит базовую ревизию, условие записи и ключ идемпотентности.

После принятия запроса `workload grant` подтверждение занимает до 60 секунд в пределах срока входа. При задержке применения права клиент читает только исходную привязку. Успех требует статуса `ACTIVE` и отметки `materializedAt`. Если клиент сообщил ID привязки, добавьте `--binding` с этим ID к исходной команде для проверки без повторного создания.

## Работа через iori-admin-0

Запускайте `"$IORI_BUNDLE/bin/iori"` из комплекта, которым установлен Pod `iori-admin-0`. Версии клиента и Pod должны совпадать. Для интерактивного терминала клиент запрашивает отдельный режим с подсказками. При несовпадении версий старая консоль может завершиться с кодом `2` ещё до приглашения `iori>`.

Чтобы лично проверить путь нового пользователя, выполните [регистрацию и вход](#регистрация-и-вход), затем [создайте проект и зарезервируйте в нём приложение с окружением](#первый-project-app-и-environment). Затем [запустите фоновое приложение](#первый-запуск-worker-в-kind) и прочитайте состояние той же ревизии. Держите консоль открытой до окончания регистрации приложения.

Консоль использует временный профиль установки. Оператор площадки открывает канал до `prt-iori/iori-admin-0` и обеспечивает маршрут от браузера к локальному порту callback. Пользователь подключается клиентом и входит своим аккаунтом Kaname. Kubernetes-удостоверение и команды `kubectl` остаются у оператора. Команды Iori выполняются непосредственно в Pod. [Настройки Pod и TLS-имена](../../deploy/iori/README.md#пользовательская-консоль-в-iori-admin-0)

Браузер открывает четыре адреса из установленных профилей. Три разных HTTPS-имени Iori обслуживают API, вход registration и вход Vault на `443`. В Kind имя издателя Kaname — `kaname.prt-kaname.svc.cluster.local` на `9096`. В TLS эти имена используются как SNI на `prt-envoy/public-gw`, а адрес сервиса `prt-envoy/public-gw-envoy` служит сетевой точкой входа. Пользователь доверяет CA площадки и открывает исходные DNS-имена из ссылок, которые печатает CLI. Для Kind доступ браузера к Envoy готовит оператор по [инструкции проверки шлюза](../../deploy/kind-mvp/prerequisites/README.md#приёмка-после-последнего-helm-install).

### Регистрация и вход

В профиле Kind группа операторов может открыть локальный канал только к `iori-admin-0`. Ей достаточно `get` этого Pod и `get/create` для `pods/portforward`. Консоль слушает только loopback внутри Pod. Оператор открывает два порта на loopback доверенной машины пользователя на время сеанса. Порт `17240` обслуживает подключение CLI, а `48123` принимает callback браузерного входа.

```bash
kubectl -n prt-iori port-forward --address 127.0.0.1 pod/iori-admin-0 17240:17240 48123:48123
```

В другом терминале зарегистрируйте пользователя, подтвердите почту и отдельным подключением запустите его консоль.

```bash
"$IORI_BUNDLE/bin/iori" admin attach --port 17240 register --email USER_EMAIL
"$IORI_BUNDLE/bin/iori" admin attach --port 17240 console
```

Для приёмки на изолированном Kind с Mailpit выберите отдельный режим регистрации.

```bash
"$IORI_BUNDLE/bin/iori" admin attach --port 17240 register --test-mailbox
```

Введите пароль в терминале. Pod `admin` выберет новый случайный адрес в домене `kaname-helm.test`, зарегистрирует пользователя через публичный вход Kaname и дождётся письма по HTTPS. Он проверит отправителя и единственного адресата, затем предъявит код обычному обработчику подтверждения. После успеха команда покажет адрес для входа. Выбрать адрес в этом режиме или читать другие письма из консоли нельзя. Канал в Mailpit из рабочей станции открывать не требуется.

При регистрации клиент скрывает ввод пароля и кода. Пароль и код подтверждения передаются по защищённому каналу в процесс регистрации. Kaname создаёт личный Account и Project `default`. Для перехода к консоли дождитесь завершения регистрации.

Для первого входа откройте [страницу Kaname](https://kaname.prt-kaname.svc.cluster.local:9096/login) и войдите с подтверждённым адресом. Выберите «Подключить приложение», настройте аутентификатор, введите шесть цифр и сохраните резервные коды. Все три портала требуют ACR 2 или выше. Если прежняя сессия браузера осталась на уровне 1, повысьте уровень в Kaname и запустите команду входа заново.

Если приложение-аутентификатор недоступно, войдите с паролем и на шаге второго фактора выберите «Использовать резервный код». Введите один из сохранённых при подключении кодов. После успешного входа этот код больше не действует. Не передавайте коды через аргументы CLI или журналы.

Если вы забыли пароль и имеете доступ к своему почтовому ящику, нажмите «Забыли пароль?», запросите код и укажите код из последнего письма и новый пароль дважды. После смены пароля снова войдите и подтвердите второй фактор. Смена пароля не отключает второй фактор. Автоматическое чтение письма в профиле Kind доступно только для подтверждения адреса в момент регистрации. Для созданного таким способом тестового адреса консоль не выдаёт код сброса пароля.

В терминале Linux консоль показывает распознанные команды, флаги и публичные идентификаторы. Стрелки влево и вправо перемещают курсор, Home и End переносят его к началу и концу строки. Звёздочка закрывает остаток строки с первого скрытого аргумента, в том числе адресом почты, токеном страницы или произвольным именем. Ввод данных для `put` скрыт. Для многострочной вставки дождитесь следующего приглашения перед вводом новой команды. Консоль не сохраняет историю команд.

В приглашении `iori>` вводите команды без пути к бинарнику, по одной строке. Консоль сама включает режим входа через браузер на вашем компьютере и задаёт порт обратного вызова `48123`. На Pod одновременно работает один сеанс. Его лимит в 30 минут действует с момента подключения и включает время входа. При завершении сеанса временные файлы удаляются. `help` перечисляет доступные команды. Для каждого входа откройте показанный HTTPS URL в браузере, проверьте аккаунт, назначение и код подтверждения, затем подтвердите сеанс на странице портала. Браузер автоматически доставит callback CLI через подготовленный канал. Выполните оба входа под одним пользователем.

```text
help
auth login --acr 2
auth login --registration --acr 2
```

После входа проверьте `auth status` и `get projects`. Команда `help` показывает доступные действия. Для первого приложения откройте `help app create`. Для дополнительного окружения используйте `env create --help`.

В интерактивном сеансе при принятом резервировании CLI подсказывает команду выдачи недостающих прав по ID из квитанции и имя журнала для `resume`. Сначала убедитесь, что проект, родительское приложение и операция ваши. Для самостоятельной выдачи используйте учётную запись владельца или администратора проекта уже при резервировании. Kaname проверяет права, а Iori сверяет автора квитанции. Другой владелец не сможет завершить эту операцию под своей учётной записью. Ввод через канал автоматизации сохраняет прежний формат квитанции.

Явный `--intent-file` удобен, когда в сеансе несколько операций. Без него консоль создаёт закрытый журнал для каждой мутации App, Env, декларации, секрета или конфигурации в каталоге этого сеанса. Скопируйте путь из строки `Iori intent file` или используйте имя файла без каталога. Оба варианта принимаются `resume --intent-file PATH` в исходном сеансе.

### Командный аккаунт и доступ коллеги к проекту

Этот раздел нужен для совместной работы. Для первого приложения одного пользователя переходите к [созданию проекта](#первый-project-app-и-environment). Примеры выполняются в консоли `iori-admin-0`. В локальном CLI запускайте `"$IORI_BUNDLE/bin/iori"` с теми же аргументами и выберите тот же профиль. Подставляйте фактические ID из ответов. Для приглашения и изменения прав войдите под одним пользователем через `auth login --acr 2` и `auth login --registration --acr 2`.

**1. Владелец выбирает командный аккаунт.** Если у команды уже есть аккаунт и проект, возьмите строку из `get accounts -o name` и передайте её в `get projects --account account/ACCOUNT_ID`. Для нового аккаунта выберите свободное имя в формате DNS-метки.

```text
account create --name store-team --intent-file team.json -o json
get accounts -o name
get projects --account account/ACCOUNT_ID -o wide
```

После `succeeded` скопируйте `result.accountId` и `result.defaultProjectId`. У разных аккаунтов могут быть проекты с одинаковым именем `default`. Сверьте оба ID. Для доступа к другому проекту этого же аккаунта выберите его `prj…` в таблице.

**2. Владелец приглашает одного человека.** Введите `put address`, затем адрес коллеги одной строкой и точку на отдельной строке. Подготовленный файл доступен только в этом сеансе.

```text
member invite --account ACCOUNT_ID --email-file address --intent-file invite.json -o json
```

В локальном CLI можно передать `--email EMAIL` вместо `--email-file FILE`. Учитывайте, что значение аргумента может остаться в истории команд. Квитанция и журнал запроса не содержат адрес. Запишите `operationId` и после успеха возьмите `USER_ID` из `result.userId`. Поле `result.membershipId` обозначает связь с аккаунтом.

**3. Приглашённый подтверждает адрес.** При `PENDING` откройте письмо Kaname, завершите подтверждение до истечения приглашения и войдите со своей учётной записью. Если приглашение истекло, владелец должен отправить новое приглашение с новым файлом намерения. Повторная отправка кода подтверждения сама по себе срок не продлевает. При `ACTIVE` можно сразу войти и проверить `get accounts`.

**4. Владелец проверяет членство и открывает выбранный проект.** Возьмите `ACCOUNT_ID` и `USER_ID` из квитанции приглашения и прочитайте текущее состояние.

```text
get member USER_ID --account ACCOUNT_ID
get member/USER_ID --account ACCOUNT_ID -o json
```

Пока состояние `PENDING`, дождитесь подтверждения и повторите `get member`. После `ACTIVE` можно выдать доступ. JSON содержит поля `membershipId`, `accountId`, `userId` и `state`. Формат `-o wide` добавляет к таблице ID членства, а `-o name` возвращает `member/USER_ID`. При повторном чтении по этой ссылке укажите тот же `--account ACCOUNT_ID`.

Команда `grant create` с ролью `iam.project.view` даёт право увидеть один проект. Для чтения приложений, изменения окружений и доступа к секретам нужны отдельные права. Перед созданием выдачи CLI повторно проверяет активное членство. Kaname обрабатывает проверку и выдачу двумя запросами.

```text
grant create --account ACCOUNT_ID --project PROJECT_ID --user USER_ID --role iam.project.view --intent-file view.json
get grants --project project/PROJECT_ID -o wide
get grant/BINDING_ID --project project/PROJECT_ID
```

Сверьте `ACTIVE`, роль `iam.project.view`, получателя `user/USER_ID` и единственную цель `iam.project/PROJECT_ID`. Сохраните идентификатор привязки `acb…`. В отдельном сеансе коллега проверяет `get project PROJECT_ID` и `get projects --account ACCOUNT_ID`. Вторая команда должна показывать только доступные ему проекты. Видимость у получателя может появиться позже завершения операции Kaname.

Если Iori уже зарегистрировал проект и у коллеги есть только `iam.project.view`, команда `get apps --project PROJECT_ID -o json` вернёт `{"applications":[]}`. Список отфильтрован по доступу к каждому приложению. Когда у Iori ещё нет доступа к проекту, тот же запрос может вернуть `404 TARGET_NOT_FOUND`. Проверьте выдачи читателю регистрации и контроллеру с помощью `get grants --project PROJECT_ID` в сеансе владельца.

**5. Владелец разрешает диагностику одного окружения.** Для простой навигации по проекту достаточно предыдущего шага. Если коллеге нужно видеть состояние приложения, выберите одну подтверждённую пару приложения и окружения в этом проекте.

```text
get apps --project PROJECT_ID
get envs --app APP_ID
grant create --account ACCOUNT_ID --project PROJECT_ID --user USER_ID --role iori.observer --app APP_ID --env ENV_ID --intent-file observe.json
get grants --project PROJECT_ID -o wide
```

Проверьте отдельную запись `ACTIVE` с ролью `iori.observer`, тем же получателем и обеими целями. Сохраните её идентификатор. В своей сессии коллега проверяет доступ следующими командами.

```text
get app/APP_ID
get envs --app APP_ID
get env/ENV_ID -o wide
describe env/ENV_ID
get assignment --env ENV_ID
logs env ENV_ID --source ingress
top env/ENV_ID
```

Если у коллеги только эти две роли, в списке окружений видна выбранная строка. Команды `get env/ENV_ID -o json` и `describe env/ENV_ID -o json` возвращают `specState=restricted`. Декларация скрыта. Для `describe` клиент отдельно читает актуальный статус. Роль не даёт прав на изменение, чтение истории деклараций, содержимого Secret и Config, журналов приложения, сборки или БД. Открыть другое окружение по его идентификатору тоже нельзя.

**Доступ оператора к существующему окружению.** Автор использует свои связанные сеансы Iori и Kaname с ACR 2 для операций Kaname. До выдачи CLI сверяет Project с Account, активное членство другого пользователя и адрес подтверждённых App и Environment в Iori. Kaname отдельно проверяет право выдачи. Проверка членства и создание выдачи выполняются отдельными запросами.

```text
grant create --account ACCOUNT_ID --project PROJECT_ID --user USER_ID --role iori.operator --app APP_ID --env ENV_ID --intent-file operator.json
get grants --project PROJECT_ID -o wide
```

В выдаче должна быть одна цель `iori.environment/ENV_ID`. Аргумент `--app` проверяет родителя окружения. Передайте коллеге `ENV_ID` для прямого обращения командами `get env/ENV_ID`, `status --env ENV_ID` и `deploy --env ENV_ID --spec FILE`. Роль позволяет работать с декларациями, статусом и журналами окружения, а также с его Secret и Config в пределах установленных прав Kaname. Навигация по Project и App, использование образов из управляемого репозитория и дополнительная регистрация требуют своих разрешений.

**Проверка выдачи только на Env.** В свежей консоли получателя выполните основной браузерный вход и используйте ссылку, которую передал автор выдачи.

```text
auth login --acr 2
get env/ENV_ID -o name
describe env/ENV_ID
status env/ENV_ID
get envs --app app/APP_ID
```

Первые три чтения обращаются к одному выданному окружению. Список окружений по родительскому App проверяет отдельное право и при такой выдаче возвращает отказ. После отзыва повторите точное чтение `get env/ENV_ID` в сеансе получателя. При отсутствии дополнительных выдач API скрывает окружение. Для этого пути можно выбрать отдельный сценарий `--scenario env-grant` в Kind harness.

```bash
python3 -B "$IORI_PACKAGE/deploy/iori/tests/accept_openbao_kind.py" \
  --context "$IORI_CONTEXT" --package "$IORI_PACKAGE" \
  --registry "$IORI_BOOTSTRAP_REGISTRY" --scenario env-grant
```

Сценарий регистрирует Test App и два подтверждённых Env. Он проверяет выдачу и отзыв роли на одном Env, точные чтения по его ссылке и отказ доступа к соседнему Env и каталогам.

Сохраните готовую команду отзыва и идентификатор операции создания из результата. При `-o json` они находятся в `revokeCommand` и `operationId`. Повтор команды создания с исходным файлом намерения читает ту же операцию. Если текущая запись уже отозвана, CLI сообщает её состояние. Новый запрос на дублирующую активную выдачу обрабатывает Kaname.

**6. Владелец отзывает конкретную выдачу.** Проверьте привязку перед подтверждением.

```text
get grant/BINDING_ID --project PROJECT_ID -o wide
grant revoke BINDING_ID --project PROJECT_ID --confirm BINDING_ID --intent-file revoke.json
get grant/BINDING_ID --project PROJECT_ID
```

Ожидается `REVOKED`. Обычный список выдач может скрыть отозванную запись. У каждой роли свой `BINDING_ID`. Для удаления диагностического доступа отзовите `iori.observer`, затем проверьте в сеансе коллеги `get env/ENV_ID` и `top env/ENV_ID`. При отсутствии других выдач это окружение станет недоступным, а навигация по проекту сохранится. Для закрытия самого проекта отзовите и `iam.project.view` по её ID, используя отдельный файл намерения. Повторите `get project PROJECT_ID` в сеансе коллеги. Если это был единственный источник доступа, проект должен исчезнуть из его доступного каталога. Членство в самом аккаунте сохраняется.

Командную выдачу `iori.operator` можно отозвать после переподключения к консоли под тем же пользователем. Возьмите готовую команду из результата создания или укажите проверенные Account, Project, App и Environment вручную.

```text
get grant/BINDING_ID --project PROJECT_ID -o wide
grant revoke BINDING_ID --account ACCOUNT_ID --project PROJECT_ID --app APP_ID --env ENV_ID --confirm BINDING_ID
```

CLI сверяет адрес в Iori и текущую привязку Kaname. Для отзыва подходит активная прямая выдача другому пользователю на один выбранный Environment, если Kaname указывает вошедшего пользователя как её автора. Те же условия применяются к ранее выданным напрямую правам с такой конфигурацией. Kaname повторно проверяет право отзыва. Автор может отозвать выдачу после выхода получателя из Account. Для повторного чтения текущего состояния достаточно ID привязки из `get grant`.

<a id="доступ-к-согласованию-миграций-postgresql"></a>

**Согласование миграций одной базы PostgreSQL.** Владелец может выдать другому активному участнику аккаунта роль `iori.database_migrator` на одну базу. Автор работает под связанными пользовательскими сеансами Iori и Kaname. Для Kaname требуется ACR 2. В `--env` укажите окружение с заказом базы, а в `--database` вставьте полную ссылку из каталога этого окружения.

```text
get databases --env env/DB_ENV_ID -o name
grant create --role iori.database_migrator --account ACCOUNT_ID --project PROJECT_ID --app APP_ID --env DB_ENV_ID --database database/SOURCE_ID --user member/USER_ID --intent-file migrator.json
get grants --project project/PROJECT_ID -o wide
get grant/BINDING_ID --project project/PROJECT_ID
```

В выдаче в исходном Project проверьте `ACTIVE`, роль `iori.database_migrator`, получателя `user/USER_ID` и единственную цель `iori.database/SOURCE_ID`. CLI сверяет подтверждённые App и Environment, заказ базы в Iori и текущее членство получателя. Kaname проверяет право автора на создание и отзыв. Право на согласование миграции привязано к этой базе. Для запуска Job под ServiceAccount используйте отдельную выдачу `iori.workload_use`.

Для отзыва возьмите готовую команду из результата создания или введите её под исходным автором с теми же координатами базы. Повтор с исходным файлом намерения читает результат сохранённой операции. Для ранее отозванной привязки `get grant` показывает `REVOKED`.

```text
grant revoke grant/BINDING_ID --account ACCOUNT_ID --project PROJECT_ID --app APP_ID --env DB_ENV_ID --database database/SOURCE_ID --confirm grant/BINDING_ID --intent-file revoke-migrator.json
get grant/BINDING_ID --project project/PROJECT_ID
```

**Восстановление.** Пока CLI ждёт Kaname, сохраните появившуюся команду проверки. Она содержит идентификатор операции или привязки и выводится перед ожиданием даже с `-o json`. В обычном терминале она попадает в stderr, а в подключённой консоли видна перед квитанцией. В том же сеансе повторите исходную команду с тем же файлом намерения. CLI читает результат принятой операции без повторной отправки. Без явного `--intent-file` он выбирает файл по пользователю, профилю и параметрам запроса. При повторном входе в новый сеанс консоли сохранённые файлы недоступны. Используйте `account status --operation IOP_ID`, `member status --operation IOP_ID` или `get grant/BINDING_ID --project PROJECT_ID` под исходным пользователем. Команда `member status` показывает состояние на момент завершения приглашения. Для текущего состояния используйте `get member USER_ID --account ACCOUNT_ID`. Если номер операции не получен, сначала проверьте список аккаунтов, выдачи или получение письма у коллеги. Новая отправка приглашения может изменить срок его действия и отправить ещё одно письмо.

### Первый Project, App и Environment

В установленной консоли адресаты сервисных выдач заданы автоматически. В отдельном операторском профиле для чтения таких выдач укажите `registration.projectGrantAccounts.readerId` и `registration.projectGrantAccounts.controllerId` из той же установки. Оба значения — публичные ID Kaname вида `sva…`. Gateway и CLI сверяют их с назначением роли. Произвольные сервисные аккаунты проекта в список Iori не входят.

Для первого запуска в отдельном проекте используйте ID аккаунта из `get accounts`. Если вы уже создали `store` по [инструкции создания проекта](#создание-проекта-в-kaname), пропустите команду `project create` и возьмите ID из той же квитанции.

```text
auth status
get accounts
project create --account ACCOUNT_ID --name store --intent-file store.intent.json
get projects --account ACCOUNT_ID
get project PROJECT_ID -o json
```

Дождитесь `succeeded`. Сохраните `operationId` и `projectId` из квитанции. При разрыве связи [проверьте исходную операцию](#если-прервалось-соединение). Сверьте в таблице и в JSON один и тот же `prj…`, имя `store` и свой `accountId`. Личный проект `default` подходит для отдельного запуска, если вы с самого начала выбрали его. Kaname проверяет права владельца или администратора выбранного проекта.

#### Создание приложения и федерации из выбранного проекта

В приглашении `iori>` войдите обоими способами под одним пользователем и выберите проект из `get projects -o name`. Для отдельного терминала добавьте `iori` к командам и используйте профиль с включённой регистрацией и федерацией нагрузки.

```console
auth login --acr 2
auth login --registration --acr 2
get projects -o name
context use --project project/PROJECT_ID
app create --name api --env-name staging --plan
```

Проверьте аккаунт, проект, имена и шесть точных выдач в плане. Два `iam.project.view` адресованы установленным сервисам регистрации и контроллера. Для зарезервированных App и Env план запрашивает `iori.operator` для текущего пользователя, `iori.controller` для установленного контроллера на Env и обе роли образов `iori.image_user` и `iori.image_publisher` для текущего пользователя на App. Скопируйте строку `app create --name api --env-name staging --confirm-grant …` целиком. Действующие точные выдачи проверяются и используются повторно. Остальные запрашиваются от вашего имени. Владелец или администратор проекта должен иметь право на эти выдачи и резервирование.

CLI подтверждает регистрацию App и первого Env, проверяет действующую федерацию этой нагрузки и сообщает фактическое состояние назначения контроллера поколения 1. Состояние `pending_barrier` означает, что назначение ещё вводится в действие. Готовность компонента проверяется при первой выкладке.

1. Выполните команду `context use --app app/…` из результата регистрации.
2. Выполните `image import --source REGISTRY:PORT/iori/imports/NAME@sha256:DIGEST` с закреплённой ссылкой из разрешённого реестра. Сохраните `image` из ответа. [Публикация образа](#публикация-готового-образа)
3. Введите `put worker.yaml` и вставьте [декларацию worker](#первый-запуск-worker-в-kind), используя полученный `image`. Затем выполните приведённую в результате регистрации команду `apply env/… -f worker.yaml --if-empty --wait`. Проверяйте готовность конкретной ревизии, которую возвращает `apply`.

После обрыва повторите исходную команду с `--confirm-grant` в той же консоли. Сохраните строку `Iori reservation operation ior…`, как только она появится. В новой консоли заново войдите тем же пользователем с теми же OAuth-клиентами. Если создание прервалось на этапе выдач, проверьте их с `project grant --project PROJECT_ID --plan --reservation RESERVATION_OPERATION_ID`. Пока результат выдачи неизвестен, дождитесь подтверждения конкретной операции. После активирования выдач выполните `resume --operation RESERVATION_OPERATION_ID` и проверьте `get assignment --env env/ENV_ID`. Если исходное окружение не было назначено, используйте точную команду назначения из поэтапного маршрута ниже. При конфликте имени сначала выполните `get apps` в выбранном проекте и найдите квитанцию исходной резервации.

#### Поэтапная регистрация приложения

Подставляйте ID выбранного проекта вместо `PROJECT_ID`, включая `--confirm`.

```text
project grant --project PROJECT_ID --confirm PROJECT_ID
app create --project PROJECT_ID --name web --env-name staging --reserve-only --intent-file first-app.intent.json
```

Чтобы найти выдачу без квитанции, запросите список доступных вам назначений Iori в выбранном проекте. Сверьте имя роли, получателя и цели. В широком формате дополнительно видны ID роли, вид цели и ID проекта. Пустой список означает, что у вас нет видимых назначений поддерживаемых типов. Другие роли Kaname и выдачи приложению на чтение Secret и Config сюда не входят.

```text
get grants --project PROJECT_ID
get grants --project PROJECT_ID -o wide
get grants --project PROJECT_ID -o name
```

Возьмите ID из таблицы или `bindingId` из `grants[]` квитанции. Для точного чтения используйте тот же проект. Вывод `-o name` уже содержит префикс `grant/`.

```text
get grant BINDING_ID --project PROJECT_ID
get grant/BINDING_ID --project PROJECT_ID -o json
```

Сверьте ID роли, тип и ID получателя, цели и состояние. Команда показывает запись Kaname для этого проекта и допускает только виды выдач, используемые Iori. Состояние `ACTIVE` относится к конкретной записи. Для проверки фактического доступа выполните нужное чтение от имени получателя. Команда не перечисляет другие роли пользователя.

При выполнении `project grant` интерактивная консоль показывает команду `get grant/acb… --project prj…` для каждого принятого назначения ещё до общей квитанции. Если связь прервалась, войдите под тем же пользователем и проверьте каждую запись. При потере ID посмотрите `get grants --project PROJECT_ID -o wide` и сверьте роль, получателя и все цели. Пустой список не подтверждает, что запрос отклонён. Пока исход неизвестен, не отправляйте выдачу повторно. Команда `project status` предназначена только для создания проекта.

Первая выдача назначает `iam.project.view` только читателю регистрации и установленному контроллеру. Успешный JSON `project grant` содержит `grants[]` с `operationId` Kaname, `bindingId`, `projectId`, `roleId`, `subjectId` и `targets[]` с отдельными `type` и `id`. Сверьте Project и оба установленных ServiceAccount. ID контроллера также понадобится для `env assign`. Повтор **той же** команды в текущей консоли проверяет уже принятую операцию или читает подтверждённую выдачу по `bindingId`. Квитанция фиксирует принятую выдачу. Фактическое право появляется после её материализации. Если после отправки отсутствуют и ID операции, и ID выдачи, проверьте точную выдачу в Kaname перед новой попыткой. [Роли регистрации и контроллера](../../deploy/kaname/README.md#выдачи)

Возьмите `RESERVATION_OPERATION_ID` из `.operation.id` квитанции `app create`. Проверьте адрес в `.operation.response.application` и `.operation.response.initialEnvironment`. Из этих объектов возьмите `applicationId` и `environmentId`. Вторая команда `project grant` сверяет эту серверную квитанцию с текущим пользователем, Account и выбранным Project. Она выдаёт `iori.operator` исходному пользователю на эти App и Env, `iori.controller` установленному контроллеру только на этот Env, а `iori.image_user` и `iori.image_publisher` этому же пользователю только на этот App. Права на репозиторий начинают действовать после регистрации приложения.

```text
project grant --project PROJECT_ID --confirm PROJECT_ID --reservation RESERVATION_OPERATION_ID
resume --intent-file first-app.intent.json
get assignment --env ENVIRONMENT_ID
```

Для только что зарегистрированного окружения ожидаются `not_requested` и поколение `0`. Возьмите ID контроллера из подсказки после `resume` или из первой квитанции выдачи. Для web и worker отправьте `env assign` перед сохранением декларации. Для обычного одиночного Job схемы 1 сначала сохраните ревизию 1 и проверьте квитанцию. Если поколение уже положительное, проверьте существующую запись через `get assignment` и не повторяйте команду создания.

```text
env assign --env ENVIRONMENT_ID --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --intent-file first-assignment.intent.json
get assignment --env ENVIRONMENT_ID -o wide
```

Убедитесь, что `GENERATION` равен `1` и `CONTROLLER ID` совпадает с выбранным. При `pending_barrier` запрос принят и контроллер готовит назначение. Проверяйте той же командой чтения до `active`. Перед сменой контроллера `-o wide` показывает текущее активное поколение отдельно от последнего запрошенного. Для JSON укажите `-o json` и проверьте строку `lastGeneration`. После переподключения это чтение доступно без прежнего файла намерения.

Для назначения после записи Job укажите `--expected-spec-revision 1`. При смене ревизии до назначения сервер вернёт `ASSIGNMENT_CONFLICT`. Прочитайте `get assignment` и текущую декларацию перед новым решением. Если потерян ответ, команда `resume` повторяет исходное назначение с тем же условием и ключом.

Когда консоль впервые подтверждает регистрацию, она подсказывает `env assign` с ID окружения и установленного контроллера. Для первого App подсказка появляется после подтверждения федерации. Параметр `--expected-generation 0` защищает от перезаписи уже существующего назначения. Повторять назначение с новым номером автоматически нельзя.

`resume` регистрирует App и Env в Kaname с регистрационным токеном текущего пользователя, подтверждает их в Iori основным токеном и продолжает настроенную федерацию workload. Сверьте `.operation.id`, точный `.operation.response.address` и `result` со значением `confirmed` или `already_confirmed`. Квитанция назначения возвращает `generation` и `result=requested`. Контроллер обрабатывает назначение и готовит барьер. По квитанции назначения можно подтвердить принятие запроса, а состояние ревизии проверяется отдельно. При неоднозначном ответе повторите `resume --intent-file PATH` с исходным журналом в том же сеансе. При истечении удостоверений пройдите вход снова тем же пользователем и теми же OAuth-клиентами. Для чтения известной операции Iori используйте `operation get --id OPERATION_ID`.

**Если консоль закрылась после резервирования App или Env**, возьмите `.operation.id` из первой квитанции. Снова откройте консоль `admin`. Войдите под тем же пользователем, с тем же аккаунтом и теми же OAuth-клиентами. Для регистрации приложения с федерацией потребуется подтверждение второго фактора.

```text
auth login --acr 2
auth login --registration --acr 2
auth status
operation get --id RESERVATION_OPERATION_ID -o json
```

Сверьте адрес и автора резервации. При недостающих правах завершите описанную выше выдачу прав на эту же резервацию. Затем выполните в новой консоли

```text
resume --operation RESERVATION_OPERATION_ID
operation get --id CONFIRMATION_OPERATION_ID -o json
```

Команда продолжает регистрацию App и Env или отдельного Env. В ответе `.operation.id` теперь содержит ID подтверждения. В `.operation.response.address` должны остаться те же аккаунт, проект, приложение и окружение. Повторное обращение с ID резервации должно вернуть то же подтверждение. У `--operation` отдельный режим, несовместимый с `--intent-file`, `--wait` и `--timeout`. Для команд развёртывания по-прежнему сохраняйте исходный журнал.

Если потерян ответ Kaname, повторите `resume --operation RESERVATION_OPERATION_ID` под тем же пользователем. Сначала Iori проверит завершённую привязку. Если привязки ещё нет, Iori сверит исходную операцию создания ServiceAccount и текущую запись Kaname. После утраты журнала Iori может найти их по приложению и метке резервации. Один сеанс получает право продолжить выпуск федеративного ключа. Если Kaname уже выпустил ключ, CLI прочитает его исходную операцию и продолжит привязку без повторной выдачи.

Если исходную операцию нельзя подтвердить однозначно, сохраните ID резервации, ID запроса и имеющийся журнал. При наличии исходного сеанса используйте `resume --intent-file NAME` именно в нём. В новой консоли проверьте оба входа, активный аккаунт и права пользователя. После восстановления доступа повторите команду с тем же ID резервации. При отсутствии подтверждения Iori остановится до следующего внешнего изменения. Создание нового приложения не восстановит уже зарезервированное.

Если во время регистрации связь оборвалась, сохраните текущий сеанс и исходный журнал. В диагностике `stage=application` или `stage=environment` указывает ресурс. Фаза `register-*` относится к Kaname, `confirm-*` — к подтверждению в Iori. При `retry=true` повторите `resume` по тому же файлу. CLI сверит исходную резервацию, адрес и пользователя. Если фаза `register` прервалась до получения версии, Kaname получит точный повтор для того же дочернего ресурса и заново проверит права. При подтверждении в Iori используются сохранённая версия Kaname и тот же ключ. При `retry=false` разберите причину до повторной операции. Не повторяйте выпуск удостоверения workload, если результат его создания неизвестен. ID резервации и ID подтверждения различаются. Для проверки результата регистрации нужен ID подтверждения.

В первые секунды после создания ServiceAccount в Kaname право чтения может ещё применяться. Если GET возвращает `404` или `503`, клиент сверяет сохранённую операцию создания с точной учётной записью, приложением и пользователем. Только после подтверждения он повторяет чтение до четырёх раз в пределах 15 секунд. Выдачу ключа разрешает успешное чтение ServiceAccount с действующими правами пользователя. Пока эта проверка не пройдена, клиент не отправляет POST для выдачи ключа.

Если после подтверждения окружения не удалось подключить учётную запись приложения, CLI сообщает этап `stage=workload`. Фаза с префиксом `federate-` относится к выдаче или проверке учётной записи и ключа в Kaname. Если Kaname принял запрос и ID операции неизвестен, сначала требуется его восстановление. Фаза `enroll-` относится к записи федерации в Iori. При `retry=true` повторите `resume` с тем же файлом намерения. Журнал сохраняет прежние подтверждения, привязку к пользователю и ключ идемпотентности. CLI выводит итоговую квитанцию окружения после успешной записи федерации.

### Второе окружение

При создании второго Environment укажите в выдаче родительское приложение. Квитанция операции должна принадлежать вошедшему пользователю в том же Account и Project. На новое окружение выдаются только `iori.operator` пользователю и `iori.controller` контроллеру. Права на образы относятся к общему приложению. В этом примере первое назначение для web или worker запрашивается после регистрации. Для одного обычного Job выполните его после сохранения ревизии 1.

```text
env create --app APP_ID --name production --reserve-only --intent-file second-env.intent.json
project grant --project PROJECT_ID --confirm PROJECT_ID --reservation SECOND_ENV_OPERATION_ID --app APP_ID
resume --intent-file second-env.intent.json
env assign --env SECOND_ENV_ID --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --intent-file second-assignment.intent.json
```

### Первый запуск нового окружения из манифеста

Войдите через `iori admin attach --port PORT console` и выполните `auth login --acr 2` и `auth login --registration --acr 2` одним пользователем. Выберите проект через `context use --project project/PROJECT_ID`. Возьмите имя подтверждённого приложения из `get apps` и точную ссылку на уже доступный приложению образ с digest. Справка доступна через `apply --help`.

В консоли используйте `put first.yaml`. Введите манифест и завершите его отдельной точкой. В примере у приложения `api` появится новое окружение `staging`. Подставьте свою ссылку на образ вместо `PUBLISHED_IMAGE`.

```text
put first.yaml
apiVersion: iori.kacho.cloud/v1
kind: EnvironmentDeployment
metadata:
  application: api
  name: staging
spec:
  schemaVersion: "1"
  components:
    - componentId: worker
      kind: worker
      replicas: 1
      image: PUBLISHED_IMAGE
      command:
        values: ["/bin/sleep"]
      args:
        values: ["3600"]
.
```

```console
apply -f first.yaml --plan
```

Проверьте Account, Project, App и компоненты. План показывает две выдачи на новое окружение. `iori.operator` получает вошедший пользователь, `iori.controller` получает установленный ServiceAccount. Для согласия скопируйте целиком напечатанную команду `apply -f first.yaml --confirm-grant …`. Подтверждение связано с пользователем, контекстом, контроллером и содержимым манифеста. После изменений перед подтверждением получите новый план. При недоступном образе или зависимости ответ Iori содержит причину с этапом проверки. Владелец проекта может проверить требуемые права через напечатанную команду `project grant --plan`.

Команда подтверждает регистрацию и ждёт подтверждённого `ready` первой ревизии. Для `web` и `worker` она запрашивает поколение назначения 1 перед сохранением ревизии. Для декларации схемы 1 с одним обычным Job без заявок PostgreSQL она сначала сохраняет ревизию 1 и проверяет квитанцию пользователя. Перед назначением контроллера CLI печатает подтверждённые ID операции, окружения и номер ревизии в `stderr`, в том числе при `-o json`. В `stdout` остаётся итоговый JSON. Назначение поколения 1 привязано к этой ревизии. Пока сервер принимает назначение, конкурирующая запись новой ревизии даёт конфликт. Позднее изменение ревизии не отменяет квитанцию назначения. В этом случае CLI восстанавливает её и сообщает об изменившейся декларации. Готовность прежнего Job нужно проверять по его ревизии и `runKey`. Для `databaseMigration` используйте поэтапную подачу с отдельным одобрением владельца базы. `--timeout` задаёт общий срок ожидания, по умолчанию 10 минут. После успеха используйте напечатанный ID окружения в `describe env/ENV_ID` и `logs env/ENV_ID`. В JSON выдаются ID окружения и операции, номер сохранённой ревизии и полученный статус. Ошибка ожидания может возникнуть после фиксации ревизии. В этом случае проверьте её через напечатанную команду `status`.

При потере ответа повторите ту же команду с подтверждением в текущей консоли. Журнал сохраняет точные запросы и квитанции. Если ответ на выдачу Kaname пропал, CLI продолжит после проверки точной активной привязки или после получения результата по сохранённому ID операции. При неизвестном результате проверьте напечатанный план выдач. Отсутствие строки в списке выдач оставляет исход неизвестным.

После выхода из консоли её журнал удаляется. Сохраните напечатанные ID операций отдельно. В новом сеансе войдите тем же пользователем и прочитайте `operation get --id OPERATION_ID`. Для сохранённой ревизии проверьте `status env/ENV_ID --revision 1`. Для незавершённой регистрации проверьте точные выдачи через `project grant --project PROJECT_ID --plan --reservation RESERVATION_OPERATION_ID --app APP_ID` и используйте `resume --operation RESERVATION_OPERATION_ID` после подтверждения выдач. Состояние назначения проверяется через `get assignment --env env/ENV_ID`. Если для обычного Job сохранилось назначение до первой декларации, остановитесь. Сверьте ID окружения, квитанции операций, `get assignment --env env/ENV_ID` и статус ревизии. Пока результат неизвестен, сохраняйте исходное имя окружения и `runKey`. У уже занятого имени новый запуск останавливается на конфликте. Для обновления готового окружения используйте обычный `apply env/ENV_ID -f spec.yaml --if-revision N --wait`.

### Удаление незавершённой резервации окружения

Создатель может освободить имя дополнительного окружения с действующим правом `reserveEnvironment` на приложении и входом `auth login --acr 2` через исходный профиль. Подходит резервация, которую Iori ещё не подтвердил, без сохранённой ревизии, назначения контроллера и объектов Vault. Для первого окружения приложения и подтверждённых окружений API вернёт `ENVIRONMENT_NOT_DRAFT`.

В пользовательской консоли подставьте ID приложения из `get apps -o name` и ID окружения из квитанции `EnvironmentReservationReceipt`. Её можно перечитать командой `operation get --id RESERVATION_OPERATION_ID -o json`. В локальном терминале добавьте перед каждой командой `iori`.

```text
delete env/OLD_ENV_ID --app app/APP_ID --if-revision 0 --confirm env/OLD_ENV_ID
env create --app app/APP_ID --name staging --reserve-only --intent-file staging-new.intent.json
```

Проверьте новый `.response.environment.environmentId` в выводе `env create` и продолжите обычную регистрацию с `resume --intent-file staging-new.intent.json`. Если ответ на удаление потерян, повторите ту же команду с прежним ID окружения. Успешный повтор вернёт исходную операцию удаления. Для нового резерва используйте новый файл намерения. Старый файл относится к прежнему ID.

Iori хранит квитанции по прежнему ID и закрывает чтение и подтверждение этого окружения. Если в Kaname для прежнего ID уже существовали регистрация или точечный grant, они остаются на прежнем ID. Новое окружение получает свой ID. Привязки, нацеленные на приложение или проект, действуют в соответствии со своей исходной областью.

### Удаление остановленного окружения

Для этой ветви нужны согласованные версии Iori и Kaname с включённым точечным снятием регистрации Env. Обычный профиль без этого контракта поддерживает удаление незавершённой резервации по `--if-revision 0`. [Контракт удаления](../product/production/api-contract.md)

Проверяйте возможность удаления **до остановки**. Команды ниже применимы только к отдельно созданному окружению с одним `worker` без связей с Vault, PostgreSQL, маршрутами или другими компонентами за всю его историю. Удаление первого окружения приложения, самого приложения и web-сервиса Notes с базой пока не поддерживается. Остановка не снимает этих ограничений.

Если Iori вернул `ENVIRONMENT_HAS_DEPENDENCIES`, сохраните окружение и данные. Посмотрите текущее состояние через `describe env/ENV_ID`. Этот вывод отражает текущую ревизию и сам по себе не доказывает отсутствие зависимостей в истории.

Для подходящего дополнительного окружения войдите как его создатель через основной и регистрационный профили одного пользователя с ACR 2.

```console
auth login --acr 2
auth login --registration --acr 2
status env/ENV_ID
stop env/ENV_ID --revision RUNNING_REVISION --intent-file stop.intent.json
status env/ENV_ID --revision STOPPED_REVISION
delete env/ENV_ID --app app/APP_ID --if-revision STOPPED_REVISION --confirm env/ENV_ID
```

Подставьте ревизию с `suspended`, полученную после остановки. Команда возвращает успех после совпавшей квитанции снятия регистрации Kaname. До этого имя занято, а окружение закрыто на запись. При сбое повторите ту же команду с прежними ID и ревизией. После успеха используйте `env create --app app/APP_ID --name NAME --intent-file recreate.intent.json` с новым файлом намерения. Новая регистрация получает новый ID, а права для него оформляются штатными выдачами.

### Как продолжить выдачу прав после разрыва консоли

Войдите в Iori тем же пользователем через основной вход и вход для регистрации. Сохраните исходные Project и ID операции резервирования. Для второго окружения также нужен ID его родительского App.

При резервировании сохраните ID из строки `Iori reservation operation`. Он должен совпасть с `operation.id` в квитанции. Перед выдачей прав CLI сверяет пользователя, аккаунт, проект, родительский ресурс и оба профиля входа. Для нового приложения он также проверяет кластер и параметры доверия к федеративной учётной записи. У второго окружения уже есть родительское приложение, поэтому повторная регистрация этой учётной записи не требуется.

Если `project grant` сообщил о несовпадении, проверьте `auth status` и `operation get --id RESERVATION_OPERATION_ID`. Вернитесь к исходному профилю и проверьте выбранный проект. При смене параметров федерации сообщите оператору ID операции. Повторно создавать приложение или окружение для исправления входа не нужно.

```text
get grants --project PROJECT_ID -o wide
project grant --project PROJECT_ID --plan
project grant --project PROJECT_ID --reservation APP_OPERATION_ID --plan
project grant --project PROJECT_ID --reservation ENV_OPERATION_ID --app APP_ID --plan
```

Выберите один вариант `--plan`, соответствующий исходной команде. План использует тот же список видимых записей, что и `get grants`. В каждой строке указаны роль, тип и ID получателя и полный набор целей. У двух выдач `iam.project.view` разные ID ServiceAccount. Выдача оператору может охватывать одновременно App и Environment исходной резервации. Сверьте строки `ACTIVE` с ожидаемыми получателями и целями. Известную запись можно проверить командой `get grant/BINDING_ID --project PROJECT_ID`.

Если вы точно знаете, что конкретный шаг ещё не отправлялся, используйте напечатанную для него команду. В ней уже указаны точный проект, подтверждение проекта, тот же набор аргументов резервирования, имя роли и ID получателя. Для контроллера второго окружения команда выглядит так.

```text
project grant --project PROJECT_ID --confirm PROJECT_ID --reservation ENV_OPERATION_ID --app APP_ID --resume iori.controller/CONTROLLER_SUBJECT_ID
```

Команда повторно читает видимые записи. При точном совпадении с `ACTIVE` она перечитывает эту запись по ID и показывает её. При новой выдаче возвращается обычная квитанция `grants[]` для одного шага. При `PENDING` или видимом `REVOKED` команда сообщает ID записи для проверки. `SESSION_RECORD` означает, что у текущего сеанса уже есть журнал шага. В этих случаях новый запрос на выдачу не отправляется.

`NOT_VISIBLE` означает, что точная запись пока не видна. Это оставляет исход прежней попытки неизвестным. Обрыв может произойти между приёмом запроса Kaname и получением идентификаторов, а отсутствие строки о начале выдачи в терминале тоже не подтверждает, что шаг остался неотправленным. Если исход неизвестен, дождитесь подтверждения через `get grants` или точное чтение известной записи. Запускайте продолжение только для шага, про который известно, что он ещё не отправлялся. Для восстановления после полной потери ответа при отсутствии записи потребовался бы способ получить исход по стабильному ключу запроса в Kaname.

Права на каждую запись по-прежнему проверяет Kaname при вызове с токеном вошедшего пользователя. Выдачи по резервированию можно продолжить от имени исходного пользователя той же резервации, с теми же Account, Project и App для второго окружения.

### Публикация готового образа

В профиле с подключённым внешним издателем войдите в основной портал с ACR 2 или выше. Используйте исходную ссылку на одиночный манифест Linux/amd64 из закреплённого реестра поставки. Введите команду после подтверждения регистрации приложения. Если приложение уже выбрано через `context use --app`, параметр `--app` можно опустить. Ссылка `--app app/NAME` ищет точное доступное имя в выбранном проекте. По точному ID можно вызвать импорт без выбранного контекста.

```text
image import --source REGISTRY:PORT/iori/imports/NAME@sha256:DIGEST
image import --app app/NAME --source REGISTRY:PORT/iori/imports/NAME@sha256:DIGEST
image import --app app/APP_ID --source REGISTRY:PORT/iori/imports/NAME@sha256:DIGEST
```

Если в поставляемой консоли настроен пример с заметками, выполните `image import --example notes`. Команда использует выбранный App и точную закреплённую ссылку `iori/imports/notes@sha256:…` этой установки. В поставке Kind имя `iori/imports/notes` закреплено за проверенным примером внутри образа издателя. Для собственного образа выберите другое имя репозитория. Для другого доступного приложения укажите `--app app/NAME` или `--app app/APP_ID`. Для собственного образа или при отсутствии настроенного примера используйте `--source` с разрешённой закреплённой ссылкой. [Пример приложения с заметками и PostgreSQL](../../examples/config-secret-postgres/README.md#проверка-из-консоли-iori)

Каждый запрос проверяет право `publishImageRepository` на App. Внешний издатель вычисляет репозиторий по подтверждённому адресу, сохраняет digest, подписывает образ и проверяет результат в Zot. Издатель получает только исходную ссылку и ID приложения. Токен реестра и закрытый ключ подписи доступны исключительно в задании издателя.

Консоль ждёт до четырёх минут. При HTTP 503 по проверенному TLS-соединению она повторяет тот же запрос с тем же ID приложения и исходным digest. Допускается до трёх повторов с интервалом в секунду в пределах общего срока. Ответ 202 сохраняет остаток попыток. При потере ответа повторите ту же команду. Только подтверждённый ответ содержит `image` со ссылкой вида `zot.prt-zot.svc.cluster.local:5000/iori/apps/ACCOUNT_ID--APP_ID@sha256:DIGEST`. Используйте её в описании компонента. Проверка `useImageRepository` при записи спецификации независима от разрешения публикации.

### Первый запуск worker в Kind

Этот пример использует Alpine из реестра поставки и одно новое окружение без сохранённых ревизий. Понадобятся `PROJECT_ID`, `APP_ID` и `ENVIRONMENT_ID` из предыдущих шагов. Проверьте основной вход через `auth status`. В этом примере у worker нет привязок. Для проверки и выкладки такой декларации отдельный вход в Vault не требуется.

```text
get apps --project PROJECT_ID
get envs --app APP_ID
image import --app APP_ID --source 172.18.0.1:30555/iori/imports/alpine@sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395
```

В первой таблице найдите приложение, во второй — его окружение. Проверьте `confirmed` у обоих. Скопируйте значение `image` из ответа импорта. У него должен быть адрес репозитория приложения в Zot и тот же digest. Подставьте этот адрес вместо `PUBLISHED_IMAGE`. Введите `put worker.yaml` и дождитесь приглашения для содержимого файла. Последняя точка вводится отдельной строкой.

```text
put worker.yaml
schemaVersion: "1"
components:
  - componentId: app
    kind: worker
    replicas: 1
    image: PUBLISHED_IMAGE
    command:
      values: ["/bin/sleep"]
    args:
      values: ["3600"]
.
```

```text
spec validate --env ENVIRONMENT_ID --spec worker.yaml
deploy --env ENVIRONMENT_ID --spec worker.yaml --intent-file worker.intent.json --wait --timeout 10m
describe env ENVIRONMENT_ID
```

Перед `deploy` проверьте `valid: true`. Интерактивная консоль показывает команду чтения операции до запроса записи. После квитанции она показывает подтверждённые ID операции и номер ревизии, в том числе при запуске без `--wait`. Если связь прервётся, войдите снова под тем же пользователем, выполните `operation get --id IOR_ID` и возьмите `N` из подтверждённой квитанции для `status --env ENVIRONMENT_ID --revision N`. В `describe` ожидаются та же ревизия, состояние `ready` и компонент `app` вида `worker`. Публичный адрес фоновому процессу не нужен. Для сверки состояния конкретной ревизии подставьте её номер вместо `N`.

```text
status --env ENVIRONMENT_ID --revision N
get revisions --env ENVIRONMENT_ID -o wide
get revision N --env ENVIRONMENT_ID -o json
```

`get revisions` показывает сохранённые ревизии от новых к старым. Используйте `-o wide` для digest и ID окружения. В `-o json` список находится в массиве `revisions`, а чтение одной ревизии возвращает объект. `-o name` выдаёт `revision/N`, который можно передать в `get revision/N --env ENVIRONMENT_ID` с тем же окружением.

Обе команды используют право чтения истории спецификации. В выводе только номер, время сохранения, а в расширенных форматах также ID окружения и digest. Для чтения самой декларации используйте `spec show --env ENVIRONMENT_ID --revision N`. Список автоматически читает до 100 страниц за одну минуту. При превышении ограничения или сбое страницы команда завершится с ошибкой до вывода. Для ручного чтения страниц доступна `spec history --env ENVIRONMENT_ID`.

Если ожидание закончилось раньше запуска, сначала проверьте `status`. При неопределённом результате отправки используйте `resume --intent-file worker.intent.json` в этом сеансе. Пользовательскую базу данных и HTTPS-маршрут этот пример не проверяет.

### Доступ приложения к одному Secret или Config

Зарегистрируйте приложение, запишите его `APP_ID` и `ENV_ID`. Перед работой со значениями выполните `auth login --vault --acr 2` и подтвердите вход в браузере тем же пользователем и с тем же активным аккаунтом. Проверьте состояние Vault через `auth status`. Создайте ресурс через `secret create` или `config create`, затем выполните `confirm-registration` с ID исходной операции. Для выдачи используйте основной и регистрационный входы с ACR 2. В каждой команде укажите один зарегистрированный объект.

```text
workload grant --app APP_ID --env ENV_ID --secret SECRET_ID
workload grant --app APP_ID --env ENV_ID --config CONFIG_ID
```

Для первого сеанса с журналом можно заменить `--app APP_ID` на `--app-intent first-app.intent.json`. Тогда команда потребует именно ту регистрацию, которую подтвердил этот журнал. Вместе эти параметры не используются.

**После повторного входа** откройте новую консоль в `admin`. Тем же пользователем выполните `auth login --acr 2` и `auth login --registration --acr 2`. Найдите приложение через `get apps --project PROJECT_ID` и окружение через `get envs --app APP_ID`. Используйте `--app APP_ID`. Файлы, токены и ключи из старого сеанса переносить не нужно.

Консоль запрашивает текущую привязку, сверяет исходную квитанцию Iori, обе операции Kaname, действующий ServiceAccount, выдачу и срок федеративного ключа. Если за время проверки привязка сменилась, команда останавливается. Получатель определяется по регистрации приложения. Установочная роль `iori.workload_use` допускает использование на точной цели. Версию и ключ данных задаёт декларация компонента. Право человека писать спецификацию и использовать указанный ресурс проверяется отдельно.

После того как Kaname примет запрос, интерактивная консоль покажет команду `workload grant --app … --env … --binding …` с выбранным объектом. Сохраните её сразу, пока консоль ждёт подтверждения. При обрыве войдите тем же пользователем и выполните сохранённую команду целиком. Параметр `--binding` позволяет проверить конкретную привязку без новой выдачи.

Если соединение прервалось до получения `bindingId`, войдите тем же пользователем в обе сессии с ACR 2. В консоли `admin` выполните команду для нужного объекта. Она запрашивает только уже существующее право.

```text
workload get --app app/APP_ID --env env/ENV_ID --secret secret/SECRET_ID
workload get --app app/APP_ID --env env/ENV_ID --config config/CONFIG_ID
workload get --app app/APP_ID --env env/ENV_ID --database REQUEST_ID
```

Iori определяет текущий федеративный ServiceAccount приложения и проверяет, что объект относится к указанному окружению. Для PostgreSQL возьмите `REQUEST ID` из `get databases --env env/ENV_ID`. Шлюз ищет среди видимых прав Kaname только выдачу этого пользователя, сервисного аккаунта и объекта в выбранном проекте. После полного просмотра страниц консоль повторно запрашивает конкретное право по ID и ждёт его применения. При успехе JSON содержит `bindingId`, `serviceAccountId`, `target` и `status` со значением `ACTIVE`. Для базы дополнительно проверяется версия регистрации. Успешная выдача права сама по себе не подтверждает доступность PostgreSQL.

Код выхода 5 означает, что подходящего активного или ожидающего права не видно. Если ответ на создание потерян, повторите чтение после завершения операции. При коде 6 найдено несколько совпадений. Передайте `--binding grant/BINDING_ID` из исходной квитанции. Команда не создаёт новое право и не отзывает существующее.

Чтобы перепроверить существующую выдачу, передайте известный ID. Для отзыва укажите тот же объект и ID привязки. Выполняйте отзыв, пока исходная регистрация действует. После нового входа ID активной привязки можно восстановить через `workload get`. После истечения или замены удостоверения потребуется проверка и отзыв через Kaname.

```text
workload grant --app APP_ID --env ENV_ID --secret SECRET_ID --binding SECRET_BINDING_ID
workload grant --app APP_ID --env ENV_ID --config CONFIG_ID --binding CONFIG_BINDING_ID
```

Для одной регистрации приложения в обеих квитанциях должен совпадать `serviceAccountId`. У каждого объекта свой `bindingId`. Запишите оба ID. При увеличении числа реплик повторите команды с `--binding`. Они читают существующие привязки. Ожидайте те же ID, цели и статус `ACTIVE`. Команда без `--binding` запрашивает выдачу права.

После проверки приложения замените его декларацию на версию без ссылок на эти значения, если хотите сохранить работоспособность при следующем запуске. Затем отзовите права и проверьте каждый исходный ID.

```text
workload revoke --app APP_ID --env ENV_ID --secret SECRET_ID --binding SECRET_BINDING_ID
workload revoke --app APP_ID --env ENV_ID --config CONFIG_ID --binding CONFIG_BINDING_ID
workload grant --app APP_ID --env ENV_ID --secret SECRET_ID --binding SECRET_BINDING_ID
workload grant --app APP_ID --env ENV_ID --config CONFIG_ID --binding CONFIG_BINDING_ID
```

В квитанциях отзыва проверьте статус `REVOKED`. Каждое последующее чтение должно указать исходный ID и вернуть `Kaname revoked the exact workload grant`. Ошибка входа, недоступный сервер или неизвестный ID не подтверждают отзыв. Отзыв препятствует новой выдаче. Значения, уже переданные запущенному процессу, остаются в его распоряжении до замены Pod. Если значение нужно вывести из использования, ротируйте его и проверьте завершение старых реплик.

### Доступ приложения к PostgreSQL

Скопируйте ссылку на базу из `get databases --env ENV_ID -o name` или ID принятой заявки из `get databases --env ENV_ID`. Сохраните команду проверки с `--binding`, которую консоль напечатает до завершения начальной выдачи. После обрыва откройте новую консоль, войдите тем же пользователем через `auth login --acr 2` и `auth login --registration --acr 2` и выполните сохранённую команду.

```text
get databases --env env/ENV_ID
describe database/SOURCE_ID --env env/ENV_ID
wait --for=condition=Ready database/SOURCE_ID --env env/ENV_ID
top database/SOURCE_ID --env env/ENV_ID
logs env/ENV_ID --source db --database database/SOURCE_ID
```

Скопируйте строку `database/SOURCE_ID` из `get databases --env env/ENV_ID -o name`. Её можно передать в `describe`, `wait`, `top`, `logs --source db` и `workload get|grant|revoke` с тем же окружением. Для журналов и прав также подходит `REQUEST_ID` из декларации. При передаче ссылки CLI сверяет её с принятым заказом через `GetEnvironment`. Для чтения только журналов без доступа к декларации передавайте `REQUEST_ID`.

```text
workload grant --app app/APP_ID --env env/ENV_ID --database database/SOURCE_ID
workload grant --app app/APP_ID --env env/ENV_ID --database database/SOURCE_ID --binding grant/BINDING_ID
```

Команда с `--binding` только читает данные. Она сверяет текущую заявку и удостоверение рабочей нагрузки в Iori, проверяет применение исходной привязки Kaname и восстанавливает `databaseVersion` из точной регистрации PostgreSQL в Kaname. Если пользователю доступно текущее назначение контроллера, консоль также сверяет его до и после чтения версии. Проверка возможна до первого назначения. Для ссылки на базу используйте пару `target.id` и `databaseVersion` из результата.

Если привязка применена, но Kaname не подтвердил версию, результат содержит `status: ACTIVE` и `databaseVersionStatus: unavailable`. Причина выводится в диагностике. Если после проверки нужна ссылка на базу, запросите её у владельца для того же `target.id` и проверьте декларацию через `spec validate --env ENV_ID --spec FILE`. Для автоматизации проверяйте наличие `databaseVersion` отдельно от `status`.

### Подтверждение миграции PostgreSQL

Используйте отдельное окружение того же приложения с сохранённой декларацией одного Job с `databaseMigration`. В ней укажите исходное окружение заказа PostgreSQL, `requestId` и точную `registeredVersion`. Для согласования войдите под своим пользователем. Нужны `writeSpec` на окружение Job и `migrateDatabase` на точный объект `iori_database:SOURCE_ID`. Эти команды используют обычный вход в Iori.

1. Просмотрите цель в `admin`. Передавайте окружение Job. Если App выбран через `context use --app app/NAME`, можно указать имя Job Env, например `env/migration`.

   ```console
   database migration preview --env env/JOB_ENV_ID
   ```

   Сверьте ID окружения, ревизию, `runKey`, digest декларации и образа, а также исходный Env, заявку, `database/SOURCE_ID` и версию регистрации базы. `-o json` возвращает те же данные и передаёт `revision` десятичной строкой.

2. После проверки вручную подставьте полный `TARGET DIGEST` из просмотра, включая префикс `sha256:`. CLI показывает ID решения и точный Job Env до отправки запроса. При успехе сохраните квитанцию с временем выдачи и истечения.

   ```console
   database migration approve --env env/JOB_ENV_ID --target-digest sha256:DIGEST
   ```

   Для запуска тех же команд в локальном терминале добавьте `iori` перед командой. Квитанция относится к разрешению для одной проверенной цели с ограниченным сроком. Состояние выполнения проверяйте отдельно через `status --env env/JOB_ENV_ID --revision N` с ревизией из просмотра.

3. При потере ответа повторите запрос в той же установке под тем же пользователем и аккаунтом. Подставьте исходные Job Env, digest и напечатанный `DECISION_ID`. Повтор сохраняет исходное время истечения. Если решение просрочено или сервер сообщает о конфликте, повторите просмотр актуальной цели перед новым решением.

   ```console
   database migration approve --env env/JOB_ENV_ID --target-digest sha256:DIGEST --decision-id DECISION_ID -o json
   ```

### Notes с PostgreSQL из консоли `admin`

Начните с [регистрации и входа](#регистрация-и-вход). Войдите в Iori и в Kaname для регистрации под одним пользователем с ACR 2. Для первого прохода используйте свой Account. Понадобится предложение `postgres-small`. Все команды ниже выполняйте в одной консоли `iori>`. Подставляйте полученные ID без угловых скобок. `ENV_ID` всегда обозначает исходное окружение с базой, `JOB_ENV_ID` — второе окружение с миграцией.

1. Выберите проект из `get projects -o name`. Если своего проекта ещё нет, [создайте его](#создание-проекта-в-kaname). Выполните план создания приложения.

   ```console
   context use --project project/PROJECT_ID
   app create --name notes --env-name staging --plan
   ```

   Сверьте аккаунт, проект и получателей прав. Выполните строку `app create … --confirm-grant …` из вывода. Сохраните `APP_ID` и `ENV_ID`. Выберите приложение, проверьте активное назначение поколения 1 и сохраните `CONTROLLER ID` как `CONTROLLER_SUBJECT_ID`. При `pending_barrier` повторите чтение. Для продолжения с уже созданным App нужны действующая федерация и подтверждённое пустое окружение `staging`. [Регистрация приложения и выбор контекста](#создание-приложения-и-федерации-из-выбранного-проекта)

   ```console
   context use --app app/APP_ID
   get assignment --env env/ENV_ID -o wide
   context current -o name
   ```

   Выберите образ до сохранения заказа. Для Notes из комплекта выполните следующий блок. Для своего OCI выполните импорт и `spec render` для этапа `order` по отдельной инструкции, затем вернитесь к `apply env/ENV_ID -f order.yaml --if-empty`. Для шагов 5 и 6 используйте команды `spec render` из той же инструкции. [Свой образ из Git или OCI](#свой-образ-notes-из-git-или-oci)

   ```console
   image import --example notes
   spec render notes env/staging --stage order -o yaml --out-file order.yaml
   ```

   Генератор готовит одну заявку `notes-db` и приостановленный компонент. Выполните напечатанную команду `apply env/ENV_ID -f order.yaml --if-empty`. Получите точный `SOURCE ID` заказа и дождитесь подтверждения базы у её владельца.

   ```console
   get databases --env env/staging -o wide
   wait --for=condition=Ready database/SOURCE_ID --env env/ENV_ID
   ```

2. Войдите через `auth login --vault --acr 2`. Введите `put notes-config.json`, затем `{"marker":"demo-v1"}` и точку на отдельной строке. Введите `put notes-secret.json` и передайте JSON-объект с одним строковым полем `write_token`. Для значения сгенерируйте в менеджере паролей 64 случайных шестнадцатеричных символа. Приложение принимает от 32 до 256 байт в формате Bearer. Завершите ввод точкой на отдельной строке. Сохраните токен для проверки записи. Подставьте в команды подтверждения ID соответствующих операций создания.

   ```console
   config create --env env/ENV_ID --name notes-config --values-file notes-config.json
   secret create --env env/ENV_ID --name notes-writer --values-file notes-secret.json
   config confirm-registration --operation CONFIG_OPERATION_ID
   secret confirm-registration --operation SECRET_OPERATION_ID
   ```

3. Сверьте точные ID созданных ресурсов в этом окружении. Запросите три отдельные выдачи действующему ServiceAccount приложения под исходным пользователем. При неопределённом результате используйте `workload get` с теми же координатами. [Проверка и восстановление выдачи](#доступ-приложения-к-одному-secret-или-config)

   ```console
   get configs --env env/staging -o name
   get secrets --env env/staging -o name
   workload grant --app app/APP_ID --env env/ENV_ID --config config/CONFIG_ID
   workload grant --app app/APP_ID --env env/ENV_ID --secret secret/SECRET_ID
   workload grant --app app/APP_ID --env env/ENV_ID --database notes-db
   ```

4. Для `notes-db` дождитесь `ACTIVE` и получения `databaseVersion`. При `databaseVersionStatus: unavailable` [восстановите версию регистрации](#доступ-приложения-к-postgresql) до продолжения. Право `iori.workload_use` относится к ServiceAccount. Согласование миграции проверяет право человека на эту базу в Kaname. Используйте действующее право владельца или [выдайте участнику `iori.database_migrator` на `database/SOURCE_ID`](#доступ-к-согласованию-миграций-postgresql) в исходном окружении базы. Право пользователя проверит `database migration preview` в окружении Job.

   Создайте второе окружение того же App. Возьмите `JOB_OPERATION_ID` из `.operation.id` ответа на `env create`. После `resume` запишите `JOB_ENV_ID` из подтверждённого окружения. Команду назначения из подсказки `resume` отложите до сохранения Job.

   ```console
   env create --app APP_ID --name migration --reserve-only --intent-file migration-env.intent.json
   project grant --project PROJECT_ID --confirm PROJECT_ID --reservation JOB_OPERATION_ID --app APP_ID
   resume --intent-file migration-env.intent.json
   get assignment --env env/JOB_ENV_ID
   ```

   Ожидаются `not_requested` и поколение `0`. При первом назначении Iori выбирает тип нагрузки из уже сохранённой декларации. Если пустому окружению уже назначен контроллер, возьмите новое окружение и другое имя файла намерения.

5. Подготовьте единственный Job. Проверьте в файле или в выводе без `--out-file` тот же образ Notes, аргумент `migrate` и ссылку `databaseMigration` на `ENV_ID`, `notes-db` и полученную версию. Сохраните декларацию без `--wait`, чтобы вернуться в консоль для согласования. Затем запросите первое назначение. Точные команды с ID выводит генератор.

   ```console
   spec render notes env/JOB_ENV_ID --stage migration --database-env env/ENV_ID --out-file migration.yaml
   apply env/JOB_ENV_ID -f migration.yaml --if-empty
   env assign --env env/JOB_ENV_ID --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --expected-spec-revision 1
   get assignment --env env/JOB_ENV_ID -o wide
   ```

   Дождитесь `active` поколения 1. Сверьте в предварительном просмотре окружения, источник базы, версию, ревизию, образ и `runKey`. Скопируйте полный `TARGET DIGEST` с префиксом `sha256:`. При потере ответа сохраните напечатанный ID решения для [повтора подтверждения](#подтверждение-миграции-postgresql).

   ```console
   database migration preview --env env/JOB_ENV_ID
   database migration approve --env env/JOB_ENV_ID --target-digest sha256:DIGEST -o json
   status env/JOB_ENV_ID --revision JOB_REVISION -o wide
   logs env/JOB_ENV_ID --source app --since 15m
   ```

   `JOB_REVISION` берите из предварительного просмотра. Квитанция `approve` разрешает запуск. Дождитесь успешного завершения Job этой ревизии. Найдите в журнале `iori-notes migration committed`. Если вывод пока пуст, повторите `logs` через несколько секунд. Укажите окружение миграции `JOB_ENV_ID`. Журнал веб-приложения в `ENV_ID` хранится отдельно. При отказе запросите `status env/JOB_ENV_ID --revision JOB_REVISION -o wide` и `get events --for env/JOB_ENV_ID -o wide`. Сверьте ревизию, состояние попытки и причину отказа с ответом `approve`. Если предварительный просмотр отклонён, сверьте активный аккаунт, `writeSpec` на окружении Job и `migrateDatabase` на `database/SOURCE_ID`.

   Для точной проверки запишите `issuedAt` из JSON-квитанции `approve`. Запросите `status env/JOB_ENV_ID --revision JOB_REVISION -o json`. В `lastVerified.components` должен быть только `migrate` с `state=succeeded` и с дайджестом заказанного образа. Время `jobCompletedAt` должно попадать между `issuedAt` и `lastVerified.observedAt`. Для сравнения двух журналов задайте одни и те же границы в секундах Unix. Возьмите целую часть `issuedAt` как `START` и целую часть `observedAt` плюс одну секунду как `END`. Дождитесь этого момента.

   ```console
   logs env/JOB_ENV_ID --source app --start START --end END --limit 100 -o json
   logs env/ENV_ID --source app --start START --end END --limit 100 -o json
   ```

   В первом ответе найдите `iori-notes migration committed` в `stderr` Pod с префиксом `iori-job-`. В журнале `staging` за этот интервал строки быть не должно. Если Vector ещё доставляет ранние записи, повторите чтение того же окна. Согласование миграции повторять не нужно.

6. Вернитесь к исходному окружению. Генератор закрепляет текущие версии Config и Secret. Для конкретных сохранённых версий используйте `--config-version N` и `--secret-version N`. Дождитесь валидации и возьмите `ORDER_REVISION` из напечатанной команды `apply`.

   ```console
   spec render notes env/ENV_ID --stage application --config config/CONFIG_ID --secret secret/SECRET_ID --out-file notes.yaml
   apply env/ENV_ID -f notes.yaml --if-revision ORDER_REVISION --wait
   web check --env ENV_ID --component app --expect-marker demo-v1
   ```

   Ожидайте ответ `/readyz` по HTTPS. В Kind адрес доступен из внутренней сети. Приложение проверяет возможность читать собственную таблицу. Для проверки записи выполните `put notes-token`, введите только значение `write_token` и завершите его точкой на отдельной строке. Первая команда создаст и прочитает заметку. Передайте её `noteRef` второй команде и сравните `noteId` и `noteRef`.

   ```console
   web check --env ENV_ID --component app --expect-marker demo-v1 --notes-token-file notes-token
   web check --env env/ENV_ID --component app --expect-marker demo-v1 --note-ref NOTE_REF
   get revisions --env env/ENV_ID -o wide
   describe env/ENV_ID --observability --since 5m
   logs env/ENV_ID --source ingress --since 5m
   logs env/ENV_ID --source db --database notes-db --since 5m
   top env/ENV_ID --since 5m
   top database/SOURCE_ID --env env/ENV_ID --since 5m
   ```

   Сохраните `noteRef` как `NOTE_REF` и значение `revision` как `APP_REVISION`. Для новой установки это обычно ревизия 2. Успешная проверка возвращает `httpStatus` 200 и `markerMatched` со значением `true`. Флаг `--expect-marker` сравнивает публичную метку из ответа `/readyz`. При несовпадении команда останавливается до записи заметки. Секрет записи нужен только при создании. Дальше используйте `--note-ref`, чтобы читать ту же запись по ID и проверять контрольную сумму текста.

7. Обновите публичную метку. Введите `put notes-config-v2.json`, затем строку `{"marker":"demo-v2"}` и точку на отдельной строке. В этих командах `CONFIG_ID` относится к `notes-config`, созданному на шаге 2. Первый вариант имеет версию 1.

   ```console
   config update --config CONFIG_ID --expected-version 1 --values-file notes-config-v2.json --intent-file notes-config-v2.intent.json
   get config/CONFIG_ID -o json
   spec export env/ENV_ID
   ```

   Убедитесь, что Config получил версию 2. Ревизия работающего приложения остаётся `APP_REVISION`, пока вы не примените новую декларацию. Скопируйте полный JSON из `spec export` без строк подсказки. В массиве `components` у компонента `app` найдите элемент `bindings` с `envName` равным `APP_MARKER`. Поменяйте только его `ref.version` со строки `"1"` на `"2"`. Сохраните обе ссылки на БД, привязку секрета, образ и заявку `notes-db`. Введите `put notes-update.json`, вставьте весь исправленный JSON и завершите ввод точкой на отдельной строке.

   ```console
   apply env/ENV_ID -f notes-update.json --if-revision APP_REVISION --wait --intent-file notes-update.intent.json
   web check --env env/ENV_ID --component app --expect-marker demo-v2 --note-ref NOTE_REF
   get revisions --env env/ENV_ID -o wide
   ```

   Сохраните ID операции, который консоль показывает перед отправкой `apply`. Если вывод прервался и журнал доступен в исходном сеансе, продолжите сохранённое намерение под тем же пользователем и Account. Сохраните `notes-update.json` до получения квитанции. CLI использует исходную декларацию, если квитанция ещё не записана в журнал.

   ```console
   resume --intent-file notes-update.intent.json --wait
   ```

   Если сеанс admin завершился, войдите в той же установке под тем же пользователем и Account. Выполните `operation get --id IOR_ID` с сохранённым ID. Возьмите `N` из квитанции для `status --env ENV_ID --revision N`. Если операция ещё не найдена, исход записи неизвестен. Пока запрос может выполняться, повторяйте чтение операции.

   Если исходная запись получила конфликт ревизий, прочитайте текущую декларацию через `spec export env/ENV_ID`, сверьте изменения и подготовьте обновление на основе этой ревизии. Для нового запроса укажите её номер в `--if-revision` и выберите новый файл намерения. В принятой ревизии ожидайте `markerMatched` со значением `true`, те же `noteId` и `noteRef`.

8. Верните первую версию приложения. Подставьте записанную на шаге 6 ревизию с работающим web-компонентом. Первая ревизия заказа без приложения для этого не подходит.

   ```console
   rollback --env ENV_ID --to APP_REVISION --wait --intent-file notes-rollback.intent.json
   web check --env env/ENV_ID --component app --expect-marker demo-v1 --note-ref NOTE_REF
   get revisions --env env/ENV_ID -o wide
   get events --for env/ENV_ID -o wide
   ```

   Откат создаёт новую ревизию с прежней декларацией. Проверьте, что снова подтверждается `demo-v1` и возвращается прежняя заметка. При последовательном первом проходе это ревизия 4. Для диагностики сверяйте фактические номера из `get revisions`. После остановки и повторного запуска проверяйте запись той же командой чтения. [Проверка Notes из консоли](../../examples/config-secret-postgres/README.md#проверка-из-консоли-iori)

Все три этапа `spec render` выводят YAML по умолчанию и принимают `-o json`. Для просмотра декларации используйте команду без `--out-file`. Повтор с тем же файлом допускается при совпадении содержимого. После изменения версии или исходной ревизии укажите новый файл.

### Свой образ Notes из Git или OCI

Выполните регистрацию, создайте приложение и выберите его в контексте. Дождитесь активного назначения в исходном пустом окружении `staging`. [Начало маршрута Notes](#notes-с-postgresql-из-консоли-admin)

Контейнер должен принимать аргумент `migrate`, работать с привязками Notes и обслуживать `/readyz` на порту 8080. Для Git проектный CI собирает и публикует одиночный OCI-манифест Linux/amd64 в разрешённом реестре установки. Путь `iori/imports/notes` закреплён за встроенным образом. Для своего используйте, например, `iori/imports/notes-ci`. [Исходники Notes](../../examples/config-secret-postgres/README.md) · [Сборка и публикация в CI](project-file.md#собрать-приложение-из-git)

Для образа из CI или готового OCI выполните один и тот же импорт под выбранным приложением. Подставьте `REGISTRY:PORT` из `IORI_BOOTSTRAP_REGISTRY` установки и точный digest опубликованного манифеста.

```console
context current -o name
image import --source REGISTRY:PORT/iori/imports/notes-ci@sha256:DIGEST -o json
```

Сохраните значение `image` из ответа как `PUBLISHED_IMAGE`. Проверьте имя `zot.prt-zot.svc.cluster.local:5000/iori/apps/ACCOUNT_ID--APP_ID` и тот же `sha256:DIGEST`. Выполните `order` в шаге 1 общей инструкции, примените заказ и дождитесь PostgreSQL. После выдачи прав и подготовки второго окружения выполните `migration` в шаге 5. После успешного завершения Job выполните `application` в шаге 6. Остальные команды берите из общей инструкции.

```console
spec render notes env/staging --stage order --image PUBLISHED_IMAGE -o yaml --out-file order.yaml
spec render notes env/JOB_ENV_ID --stage migration --database-env env/ENV_ID --image PUBLISHED_IMAGE --out-file migration.yaml
spec render notes env/ENV_ID --stage application --image PUBLISHED_IMAGE --config config/CONFIG_ID --secret secret/SECRET_ID --out-file notes.yaml
```

Передайте одну и ту же ссылку на всех трёх шагах. Прямую ссылку на источник, тег, чужой репозиторий или другой дайджест после сохранения заказа CLI отклонит. В этом случае сверьте `context current -o name` и `spec show --env ENV_ID --revision ORDER_REVISION`. Проверьте результат повторного импорта той же версии, прежде чем создавать Job.

### Файлы, Vault, деплой и управление ревизиями

Введите `put spec.yaml`, вставьте один YAML-документ декларации и завершите точкой на отдельной строке. Консоль читает ввод в память со скрытым эхом в Linux TTY, затем сохраняет новый файл с ограниченными правами в каталоге сеанса. Для команды Iori укажите относительный путь `spec.yaml`. Для JSON используйте имя с расширением `.json`. Таким способом можно передать отдельный `target.yaml` для продвижения и защищённый `values.json` для операций Vault.

Если имя уже занято, `put` сохраняет исходный файл и возвращает приглашение консоли. Введите `put spec-v2.yaml`, вставьте исправленный текст и укажите новое имя при выполнении команды. Точка в первой строке отменяет создание файла. В обоих случаях вход и журналы операций сохраняются в текущем сеансе. При обрыве ввода или превышении лимита 256 КиБ сеанс закрывается, чтобы остаток приватного текста не попал в командную строку.

Для защищённых операций Vault выполните отдельный вход тем же пользователем и подтвердите другой портал в браузере. При необходимости используйте его в той же консоли вместе с основным и регистрационным входами. Сохранённые удостоверения относятся к разным аудиториям. [Команды Secret и Config](#vault-и-чтение-метаданных)

```text
auth login --vault --acr 2
spec validate --env ENVIRONMENT_ID --spec spec.yaml
deploy --env ENVIRONMENT_ID --spec spec.yaml --wait --intent-file first-deploy.intent.json
status --env ENVIRONMENT_ID --revision REVISION
```

Используйте разрешённый неизменяемый digest образа и правильный целевой Env. `deploy` возвращает `.operation.id` и `revision`, а `--wait` проверяет `result=ready` именно для этой ревизии. При потере ответа в новом сеансе используйте показанную перед отправкой команду `operation get --id IOR_ID`. Если Iori ещё не показывает операцию, её исход остаётся неизвестным. Повторите запрос чтения, если первая запись ещё может выполняться. Для отката выберите нужную запись `spec history` и проверьте её через `spec show`. Откат сохраняет новую ревизию по истории. Для продвижения исходная ревизия должна иметь `ready`, а целевой Env должен быть зарегистрирован, назначен и доступен этому пользователю. Подготовьте его полную декларацию с согласованными компонентами и неизменяемыми digest.

Для обновления существующего окружения получите полную текущую декларацию в JSON и запишите номер ревизии из отдельной строки диагностики.

```text
spec export env/ENVIRONMENT_ID
```

Внесите изменения в JSON в своём редакторе. В консоли выполните `put update.json`, вставьте исправленную декларацию и завершите точкой на отдельной строке. При прямом запуске CLI используйте `iori spec export env/ENVIRONMENT_ID --out-file ./update.json`, чтобы сразу создать приватный файл для редактора. Существующий файл с другим содержимым сохраняется. Выберите новое имя для следующего экспорта.

```text
spec validate --env env/ENVIRONMENT_ID --spec update.json
apply env/ENVIRONMENT_ID -f update.json --if-revision EXPORTED_REVISION --wait --intent-file update.intent.json
```

Подставьте номер текущей ревизии, из которой получили декларацию. Если за время правки появилась новая ревизия, `apply` вернёт конфликт. Получите свежую декларацию и перенесите правку на неё перед новой попыткой. Для чтения исторической декларации укажите `spec export env/ENVIRONMENT_ID --revision N`. У команды экспорта действуют существующие права чтения текущей декларации или истории. Проверьте статус новой ревизии, указанной в квитанции `apply`.

```text
spec history --env ENVIRONMENT_ID
spec show --env ENVIRONMENT_ID --revision PREVIOUS_REVISION
rollback --env ENVIRONMENT_ID --to PREVIOUS_REVISION --wait --intent-file rollback.intent.json
promote --from-env SOURCE_ENV_ID --revision READY_REVISION --env TARGET_ENV_ID --spec target.yaml --wait --intent-file promote.intent.json
```

Для просмотра событий аудита окружения используйте основной вход пользователя с правом `readAudit` на этом Env. Команды `events` и `get events` показывают время, действие, результат и принятую операцию. Справка доступна через `events --help`. Широкий формат добавляет идентификаторы запроса и события, клиента, субъекта и поколение назначения. JSON использует тот же ответ, что `audit list`. При наличии `nextPageToken` подставьте его в следующий запрос к тому же окружению.

```text
events --for env/ENVIRONMENT_ID -o wide
events --env env/ENVIRONMENT_ID --page-size 20 -o json
events --env env/ENVIRONMENT_ID --page-size 20 --page-token NEXT_PAGE_TOKEN -o json
```

Закончив работу, введите `exit`. Консоль удаляет временный профиль, удостоверения, переданные файлы и журналы этой сессии. Сохраните нужные публичные ID и номера ревизий заранее. Оператор завершает локальный канал callback. Браузерную сессию завершайте в Kaname по правилам площадки.

### Остановка и запуск обычного приложения

`stop` и `start` работают с подтверждённым окружением, в котором объявлен один `worker` или `web` без явного `route`. Команды читают текущую спецификацию и сохраняют её с исходной предпосылкой записи. Параметр `--revision` дополнительно требует совпадения с известной текущей ревизией. У пользователя должны быть права читать декларацию, изменять её и читать статус.

```text
iori status env/ENVIRONMENT_ID
iori stop env/ENVIRONMENT_ID --revision RUNNING_REVISION --intent-file stop.intent.json
iori spec show --env ENVIRONMENT_ID --revision STOPPED_REVISION
iori status env/ENVIRONMENT_ID --revision STOPPED_REVISION
iori start env/ENVIRONMENT_ID --revision STOPPED_REVISION --intent-file start.intent.json
```

Обе команды по умолчанию ждут ревизию из квитанции. `stop` завершается после наблюдения `suspended`, когда контроллер применил ноль реплик, а независимый наблюдатель подтвердил отсутствие Pod и нулевой масштаб Deployment и его ReplicaSet. Декларация сохраняет заданное `replicas`, образ, параметры, привязки и запросы баз данных. У встроенного HTTPS сохраняются адрес и сертификат, а backend недоступен до запуска. Данные в памяти и файловой системе Pod имеют время жизни Pod. `start` снимает `suspended`, использует сохранённое число реплик и ждёт `ready`.

С `--wait=false` команда возвращает квитанцию сохранения. Если соединение оборвалось после отправки, используйте `iori resume --intent-file stop.intent.json --wait` в исходном защищённом сеансе или профиле. Возобновление использует первоначальную ревизию, предпосылку и ключ запроса. Если локального файла уже нет, проверьте напечатанный ID операции через `iori operation get --id IOR_ID` и возьмите номер принятой ревизии из квитанции. Повтор команды на уже сохранённом состоянии возвращает `already_current` без новой ревизии.

Для приёмки Kind начните с обычных worker и web, развёрнутых штатным CLI с двумя репликами. Для каждого сохраните текущий номер ревизии, UID Deployment и UID Pod. Остановите приложение обычным пользователем, проверьте `suspended`, ноль Pod с меткой окружения и сохранённые `replicas: 2` в декларации. Для web сравните тот же HTTPS-адрес и сертификат и убедитесь, что запрос не достигает прежнего приложения. Повторите `resume` и сравните ID операции и ревизию. Если доступен тестовый прокси, один раз потеряйте ответ на принятый `ReplaceSpec`, затем проверьте тот же сценарий `resume`. После `start` проверьте `ready`, две новые реплики на прежнем Deployment и возвращение приложения по тому же HTTPS-адресу.

### Копирование окружения или приложения

`copy` берёт одну сохранённую ревизию и создаёт отдельную резервацию. У копии окружения свой ID. В пределах того же App окружения используют общую федеративную учётку и репозиторий образов. `copy app` создаёт новый App со своей учёткой и первым Env из указанного источника. Для остальных окружений повторите `copy env` с новым App в `--to`. Копирование сохраняет выбранную структуру workload. Значения Vault, данные PostgreSQL, выдачи Kaname, история и наблюдения остаются у источника.

#### Новое окружение с первым запуском

В admin войдите под одним пользователем через `auth login --acr 2` и `auth login --registration --acr 2`. Выберите проект назначения через `context use --project project/PROJECT_ID`. Для коротких имён выберите приложение источника через `context use --app app/SOURCE_APP_NAME`. `--to app/DEST_APP_NAME` обращается к приложению в выбранном проекте. В обоих местах можно передать точные ID.

```console
get revisions --env env/staging
copy env/staging --revision 5 --to app/api --name staging-copy --reuse-image --copy-command --plan
```

Замените `5` номером выбранной ревизии. Предпросмотр проверяет её digest и показывает проект, приложение и имя назначения, переносимые компоненты с версиями образов и две новые выдачи только на Env назначения. `--reuse-image` разрешает перенести закреплённый образ, если репозиторий подходит для приложения назначения. `--copy-command` явно разрешает взять `command` и `args` из исходной ревизии. Их текст остаётся в декларации. При необходимости задайте свои `image`, `command` и `args` через `--connections FILE`. Для Job укажите в этом файле новый `runKey`. Структура компонентов, реплики, порты и readiness-пробы берутся из выбранной ревизии.

Скопируйте команду `copy … --confirm-grant PLAN`, напечатанную в плане. Она ещё раз проверит доступ к исходной ревизии, зарезервирует Env, выдаст `iori.operator` текущему пользователю и `iori.controller` установленному контроллеру и зарегистрирует окружение. Для `web` и `worker` назначение предшествует записи декларации. Для одного обычного Job схемы 1 без заявок PostgreSQL команда сначала сохраняет ревизию 1 и проверяет её квитанцию, затем запрашивает первое назначение. Запись декларации защищена предпосылкой пустого Env. Успех означает подтверждённый `ready` ревизии 1 в окружении назначения. После успеха проверьте напечатанный ID через `describe env/ENV_ID`.

При потере ответа повторите подтверждённую команду в этом сеансе. При изменении исходной ревизии, приложения назначения или параметров копии получите новый план. При конфликте имени сверяйте исходную резервацию через `get envs --app app/APP_ID` и ID операции. Сохраните имя до выяснения результата. После закрытия консоли перечитайте сохранённую квитанцию через `operation get --id OPERATION_ID`. Для незавершённой регистрации используйте печатаемую подсказку `project grant --plan` и `resume --operation` после проверки выдач.

Для Secret, Config, заявок PostgreSQL и явных маршрутов используйте поэтапное копирование ниже. Оно даёт ID нового Env до создания его зависимостей. Для запуска из приостановленной ревизии сначала подготовьте копию через `copy --into` и затем используйте штатный `start`. Миграционный Job требует [поэтапного копирования и нового согласования](#копирование-миграционного-job). Команды `copy --plan` и `copy --confirm-grant` направят к этому сценарию.

#### Подготовка окружения или приложения по этапам

В примерах показан прямой клиент. В `admin attach console` вводите те же команды без `iori`. Команды `project grant` выполняются в установленной консоли с основным и регистрационным входами одного пользователя. Нужен доступ к метаданным и истории источника. Iori и Kaname отдельно проверяют права на создание, назначение и выкладку по новому адресу.

```text
iori get envs --app app/APP_ID -o name
iori get revisions --env env/SOURCE_ENV
iori copy env/SOURCE_ENV --revision SOURCE_REVISION --to app/APP_ID --name staging-copy --reserve-only --intent-file copy.intent.json -o json
```

Из результата сохраните `destination.environmentId` и `reservationOperationId`. Для копии целого приложения укажите целевой проект и первую декларацию явно. Подготовьте проект штатной сервисной выдачей, если она требуется в установке.

В команде `copy app/APP_NAME --from-env env/ENV_NAME` имя окружения ищется внутри указанного исходного приложения. Для `copy env/SOURCE --into env/DEST` оба коротких имени относятся к приложению в контексте. Если окружения принадлежат разным приложениям, используйте точный ID для адреса за пределами выбранного приложения.

```text
project grant --project PROJECT_ID --confirm PROJECT_ID
copy app/SOURCE_APP --from-env env/SOURCE_ENV --revision SOURCE_REVISION --to project/PROJECT_ID --name app-copy --env-name staging --reserve-only --intent-file copy-app.intent.json -o json
```

Для резервации Env укажите `--app APP_ID` в команде выдачи. Для резервации App опустите этот флаг. Затем завершите регистрацию. `NEW_ENV` берётся из квитанции этой резервации. В примере с обычным web контроллер назначается до выкладки. Для одного обычного Job схемы 1 и для миграционного Job сначала сохраните декларацию, затем запросите первое назначение. Выполните только регистрацию из следующего блока и перейдите к примеру для нужного Job ниже.

```text
project grant --project PROJECT_ID --confirm PROJECT_ID --reservation RESERVATION_OPERATION_ID --app APP_ID
resume --intent-file copy.intent.json
env assign --env env/NEW_ENV --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --intent-file copy-assignment.intent.json
get assignment --env env/NEW_ENV
```

Дождитесь `active`. Для нейтрального workload внутри одного App подтвердите перенос проверенных `command` и `args` и допустимого образа. `copy --into` проверит собранную декларацию в новом Env и сохранит файл с правами `0600`. В консоли файл остаётся в текущем сеансе. Свободный текст команды и аргументов остаётся в файле. Проверьте, что исходная декларация использует Vault для секретов, прежде чем выбирать `--copy-command`.

```text
iori copy env/SOURCE_ENV --revision SOURCE_REVISION --into env/NEW_ENV --reuse-image --copy-command --out-file copied.json
iori deploy --env env/NEW_ENV --spec copied.json --if-empty --intent-file copy-deploy.intent.json --wait
iori describe env/NEW_ENV
```

Для нового App импортируйте закреплённый образ из разрешённого реестра поставки в репозиторий назначения через `image import --app NEW_APP --source SOURCE_IMAGE`. Передайте новую ссылку на образ в `--connections FILE`. Этот файл использует поля декларации Iori для компонентов источника. В нём задаются `image`, `command`, `args`, `bindings`, `route` и `runKey`. Для миграционного Job в нём задаётся также `databaseMigration`. Заявки `databaseRequests` задаются на верхнем уровне. Достаточно указать поля назначения. Например, для компонента `web` с одной привязкой секрета введите `put connections.yaml` в консоли и сохраните следующие данные в файл. Завершите ввод отдельной строкой с точкой.

```yaml
components:
  - componentId: web
    image: DESTINATION_IMAGE_AT_DIGEST
    bindings:
      - kind: secret
        envName: TOKEN
        ref: {id: DESTINATION_SECRET_ID, version: "1"}
        key: token
```

Задайте `--connections connections.yaml` в команде `copy --into`. Войдите в Vault при наличии привязок, создайте свои Secret и Config в новом Env и выдайте его учётке права на эти объекты. Для явного маршрута подготовьте новый маршрут и его версию. Для Job укажите новый `runKey`. Обычный управляемый HTTPS нового Env получит собственный адрес. [Vault и права рабочей нагрузки](#доступ-приложения-к-одному-secret-или-config)

Если собственный PostgreSQL нужно заказать до подключения, сохраните заявки в начальной декларации нового Env через `deploy --if-empty`. Для подготовки БД можно использовать декларацию одного обычного worker с `suspended: true`. Дождитесь готовности новых заявок через `get databases` и `wait --for=condition=Ready`. Затем получите привязки и точные версии БД для назначения. Включите его уже принятые `databaseRequests` и новые привязки в `--connections`. Укажите номер подготовительной ревизии через `--if-revision N` и при `copy --into`, и при итоговом `deploy`. [Права и версии PostgreSQL](#доступ-приложения-к-postgresql)

При конфликте имени сначала проверьте исходное окружение и операцию резервации. До выяснения результата сохраните имя и исходный файл намерения. Если ответ на запись потерян, используйте `resume --intent-file PATH` с исходным журналом. После закрытия установленной консоли войдите тем же пользователем и продолжите регистрацию через `resume --operation RESERVATION_OPERATION_ID`. Декларацию можно подготовить повторно из той же исходной ревизии. Если файл назначения уже существует и совпадает, команда оставит его на месте. При конфликте содержимого укажите новый файл. При конфликте `--if-empty` или `--if-revision` прочитайте текущую ревизию перед следующим решением. [Восстановление квитанции](#намерение-и-восстановление-квитанции)

#### Копирование обычного Job

Для отдельного окружения с одним Job схемы 1 без заявок PostgreSQL сохраните первую ревизию после регистрации, пока `get assignment --env env/NEW_ENV` показывает `not_requested`. В `job-connections.yaml` укажите `componentId` из исходной ревизии и новый `runKey`.

```yaml
components:
  - componentId: task
    runKey: NEW_RUN_KEY
```

```console
copy env/SOURCE_JOB_ENV --revision SOURCE_REVISION --into env/NEW_ENV --reuse-image --copy-command --connections job-connections.yaml --out-file job-copy.json
deploy --env env/NEW_ENV --spec job-copy.json --if-empty --intent-file job-copy.intent.json
env assign --env env/NEW_ENV --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --expected-spec-revision 1 --intent-file job-assignment.intent.json
status env/NEW_ENV --revision 1 --watch
```

Запросите назначение после получения квитанции о сохранении ревизии 1. Если ответ на запись потерялся, сначала восстановите квитанцию через `resume --intent-file job-copy.intent.json`. В статусе ревизии `ready` означает успешное завершение Job с выбранным `runKey`.

#### Копирование миграционного Job

Зарегистрируйте отдельное окружение для Job и оставьте его без назначения до сохранения первой ревизии. Выберите другой зарегистрированный заказ PostgreSQL в отдельном окружении приложения назначения. В `--connections` укажите новый `runKey` и полный `databaseMigration`. Для `environmentId`, `requestId` и `registeredVersion` используйте данные выбранного заказа. Смена только версии регистрации оставляет прежний заказ. В отчёте о резервации JSON-поле `databaseMigration: true` указывает, что для копии нужно явно выбрать цель миграции.

```yaml
schemaVersion: "1"
components:
  - componentId: migrate
    runKey: NEW_RUN_KEY
    databaseMigration:
      environmentId: DESTINATION_DATABASE_ENV_ID
      requestId: DESTINATION_DATABASE_REQUEST_ID
      registeredVersion: DESTINATION_DATABASE_REGISTERED_VERSION
```

Подставьте `componentId` из исходной ревизии. Выберите образ и аргументы штатными флагами или задайте их в файле. Итоговая декларация проходит `ValidateSpec` как схема 1 с одним миграционным Job.

```console
copy env/SOURCE_JOB_ENV --revision SOURCE_REVISION --into env/NEW_JOB_ENV --reuse-image --copy-command --connections migration-connections.yaml --out-file migration-copy.json
deploy --env env/NEW_JOB_ENV --spec migration-copy.json --if-empty --intent-file migration-copy.intent.json
env assign --env env/NEW_JOB_ENV --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --expected-spec-revision 1
get assignment --env env/NEW_JOB_ENV
```

Сохраните декларацию без `--wait`. Когда назначение станет `active`, владелец должен просмотреть новую цель через `database migration preview --env env/NEW_JOB_ENV` и согласовать её через `database migration approve` со свежим `targetDigest`. Согласование и права исходной БД остаются у источника. Статус запуска проверяйте по ревизии из просмотра. [Подтверждение миграции PostgreSQL](#подтверждение-миграции-postgresql)

### Проверка HTTPS внутри Kind

В подключённой консоли после первой успешной выкладки выполните команды со своим идентификатором окружения.

```text
status --env ENVIRONMENT_ID
web check --env ENVIRONMENT_ID
```

Порт HTTP-пробы должен совпадать с портом компонента `web`. Если компонентов `web` несколько, посмотрите их ID в `describe env ENVIRONMENT_ID` и укажите `web check --env ENVIRONMENT_ID --component COMPONENT_ID`. Штатный профиль Kind назначает адрес единственному компоненту `app` с типом `web` и без `route`. Для явного `route` площадка должна настроить владельца маршрута, который публикует подтверждённый адрес в статусе актуальной ревизии. Консоль использует точные ID и версию маршрута из декларации. Адрес должен находиться в зоне `prt-envoy.svc.cluster.local` и использовать порт HTTPS 443 и доверенную цепочку площадки.

Проверка выполняет GET по пути readiness-пробы из декларации и возвращает JSON с `url`, `revision` и `httpStatus`. Консоль подтверждает доступ и готовность ревизии до и после запроса, проверяет цепочку до корня OpenBao и точное DNS-имя сертификата. Запрос идёт напрямую, без учётных данных и переходов по перенаправлениям. Допускается ответ 2xx объёмом до 64 КиБ. Тело и заголовки ответа не выводятся.

Для [примера с PostgreSQL](../../examples/config-secret-postgres/README.md#проверка-из-консоли-iori) `--notes-token-file NAME` включает запись и чтение одной демонстрационной заметки после успешного `/readyz`. Токен передаётся через приватный `put NAME` и используется только для `POST /notes` на выбранном HTTPS-адресе. Результат дополнительно содержит `noteId` и `noteRef`. Сохраните `noteRef` для проверки после обновления, отката или перезапуска приложения. Команда `web check --env env/ENVIRONMENT_ID --component app --note-ref NOTE_REF` сверяет сохранённый ID и контрольную сумму текста через GET без токена записи. Флаги `--notes-token-file` и `--note-ref` взаимоисключающие.

При смене порта укажите новый `containerPort` и тот же порт в readiness-пробе. После выкладки посмотрите `status --env ENVIRONMENT_ID --revision N` и повторите `web check`. При ошибке DNS или TLS дождитесь выдачи сертификата. При ошибке HTTP проверьте путь и порт пробы, затем статус и журналы компонента.

## Команды и запросы

В таблицах приведены команды для клиентского терминала. В приглашении `iori>` вводите только аргументы после `"$IORI_BUNDLE/bin/iori"`.

Для собственных методов Iori к путям в таблице добавляется `/iori/v1`. Общий `OperationService.Get` доступен на корневом пути `/operations/{id}` того же origin. Обычные вызовы несут Bearer Kaname. Мутации создания и записи несут `Idempotency-Key` из записи намерения. Файл `--spec` принимает UTF-8 JSON или один YAML-документ с расширением `.yaml` или `.yml`. YAML преобразуется в ту же декларацию, что JSON. Якоря, псевдонимы, явные теги и повтор ключей отклоняются. Записывайте `schemaVersion` и логические версии как строки в кавычках. Файл `--values-file` принимает UTF-8 JSON. Неизвестные и дублированные поля отклоняются. Версии и ревизии на HTTP передаются каноническими десятичными строками.

| Команда | Запрос и результат |
|---|---|
| `"$IORI_BUNDLE/bin/iori" get accounts` | Kaname `GET /iam/v1/me`. Вывод ограничен именами и ID аккаунтов вошедшего пользователя. |
| `"$IORI_BUNDLE/bin/iori" account create --name NAME` | Kaname `POST /iam/v1/accounts` с именем. Владельца определяет Kaname по сессии. |
| `"$IORI_BUNDLE/bin/iori" member invite --account ID --email-file FILE` | Kaname `POST /iam/v1/memberships` с адресом и аккаунтом. |
| `"$IORI_BUNDLE/bin/iori" account status --operation ID`, `"$IORI_BUNDLE/bin/iori" member status --operation ID` | Kaname `GET /operations/{iop…}` с проверкой вида операции и инициатора. |
| `"$IORI_BUNDLE/bin/iori" get member USER_ID --account ACCOUNT_ID` | Kaname `GET /iam/v1/accounts/{id}/memberships` с фильтром по одному пользователю и `pageSize=2`. Выводится только точное членство. |
| `"$IORI_BUNDLE/bin/iori" grant create` | Каталог проектов, точное членство через `GET /iam/v1/accounts/{id}/memberships` с фильтром по пользователю, затем `POST /iam/v1/accessBindings`. |
| `"$IORI_BUNDLE/bin/iori" grant revoke BINDING_ID --project PROJECT_ID --confirm BINDING_ID` | Проверка привязки, Kaname `POST /iam/v1/accessBindings/{id}:revoke`, проверка операции и точное чтение привязки. |
| `"$IORI_BUNDLE/bin/iori" get projects [--account ID]` | Kaname `GET /iam/v1/projects` с необязательным фильтром `accountId`. Показывает доступные пользователю проекты. |
| `"$IORI_BUNDLE/bin/iori" project create --account ID --name NAME` | Kaname `POST /iam/v1/projects`, затем при необходимости `GET /operations/{iop…}` от того же пользователя. |
| `"$IORI_BUNDLE/bin/iori" app list --project ID` | `GET /applications?projectId=ID`. Возвращает разрешённую страницу `ListApplicationsResponse`. `--page-size N` передаёт `pageSize`, `--page-token TOKEN` — `pageToken`. Отсутствие `nextPageToken` завершает список. |
| `"$IORI_BUNDLE/bin/iori" env list --app ID` | `GET /environments?applicationId=ID`. Возвращает разрешённую страницу `ListEnvironmentsResponse`. `--page-size N` передаёт `pageSize`, `--page-token TOKEN` — `pageToken`. Отсутствие `nextPageToken` завершает список. |
| `"$IORI_BUNDLE/bin/iori" app create --project ID --name NAME --env-name NAME` | `POST /applications` с `projectId`, `name`, `initialEnvironmentName`. В `ApplicationReservationReceipt` доступны `.application.applicationId` и `.initialEnvironment.environmentId`. С `--reserve-only` CLI возвращает эту квитанцию. При настроенной регистрации обычный вызов продолжает регистрацию приложения и окружения, затем подключает федерацию, если она настроена. |
| `"$IORI_BUNDLE/bin/iori" env create --app ID --name NAME` | `POST /environments` с `applicationId`, `name`. В `EnvironmentReservationReceipt` находится `.environment.environmentId`. С `--reserve-only` CLI возвращает квитанцию резервирования. При настроенной регистрации обычный вызов продолжает регистрацию и подтверждение окружения. |
| `"$IORI_BUNDLE/bin/iori" delete env/ENV_ID --app app/APP_ID --if-revision 0 --confirm env/ENV_ID` | `DELETE /environments/{environment_id}?applicationId=APP_ID&expectedRevision=0`. Возвращает `EnvironmentDeletionReceipt` для собственной незавершённой резервации. |
| `"$IORI_BUNDLE/bin/iori" copy env/SOURCE --revision N --to app/DEST --name NAME` и `copy app/SOURCE --from-env env/SOURCE_ENV --revision N --to project/DEST --name NAME` | Чтение точной ревизии и обычная резервация нового Env или App под выбранным родителем. Первая ревизия записывается отдельно через `deploy`. |
| `"$IORI_BUNDLE/bin/iori" copy env/SOURCE --revision N --into env/DEST --out-file FILE` | Чтение выбранной ревизии, проверка явно подключённой декларации через `:validateSpec` в новом окружении и сохранение приватного файла. `--if-revision` позволяет закрепить уже подготовленную базовую ревизию назначения. |
| `"$IORI_BUNDLE/bin/iori" config create --env ID --name NAME --values-file FILE` | `POST /configs` с `environmentId`, `name` и полным объектом `values` из файла. Квитанция возвращает точные ID, версию и регистрационное состояние Config. |
| `"$IORI_BUNDLE/bin/iori" secret create --env ID --name NAME --values-file FILE` | `POST /secrets` с теми же полями отдельного Secret. Значения идут в Vault. Квитанция содержит метаданные и имена ключей. |
| `"$IORI_BUNDLE/bin/iori" spec validate --env ID --spec FILE` | `POST /environments/{environment_id}:validateSpec`. Тело — непосредственно `ApplicationSpec` из файла. Ответ `ValidateSpecReply` показывает нормализованную декларацию и версию правил этой проверки. Записи и квитанции здесь отсутствуют. |
| `"$IORI_BUNDLE/bin/iori" spec history --env ID` | `GET /environments/{environment_id}/specRevisions` с правом чтения истории. Через `--page-size N` и `--page-token TOKEN` передаются `pageSize` и `pageToken`. Каждая запись содержит ревизию, время и digest декларации. |
| `"$IORI_BUNDLE/bin/iori" audit list --env ID` | `GET /environments/{environment_id}/auditEvents` с правом `readAudit`. Возвращает `auditEvents` и при наличии продолжения `nextPageToken`. Через `--page-size N` и `--page-token TOKEN` передаются `pageSize` и `pageToken`. |
| `"$IORI_BUNDLE/bin/iori" spec show --env ID --revision N` | `GET /environments/{environment_id}/specRevisions/{revision}` возвращает историческую декларацию и отпечатки без значений Vault. |
| `iori database migration preview --env env/JOB_ENV_ID` | `GET /environments/{environmentId}/databaseMigration` возвращает точную ревизию Job, исходную регистрацию PostgreSQL и `targetDigest` для ручной проверки. |
| `iori database migration approve --env env/JOB_ENV_ID --target-digest sha256:DIGEST [--decision-id UUID]` | `POST /environments/{environmentId}/databaseMigration:approve` передаёт `targetDigest` и `decisionId`. Заголовок `Idempotency-Key` совпадает с `decisionId`. Квитанция возвращает ID, digest и время действия решения в UTC. |
| `"$IORI_BUNDLE/bin/iori" deploy --env ID --spec FILE [--wait --timeout 10m] [--intent-file PATH]` | По умолчанию сначала `GET /environments/{environment_id}` с чтением канонической цели и `writePrecondition` из одного снимка. `--if-empty` требует пустое окружение, `--if-revision N` — точную базовую ревизию. `--write-precondition-file PATH` использует заранее подтверждённую предпосылку и применяется отдельно от этих флагов. `POST /environments/{environment_id}:replaceSpec` возвращает `saved` или `already_current` с ревизией. `--wait` проверяет эту ревизию. |
| `"$IORI_BUNDLE/bin/iori" status --env ID [--revision N] [--watch --timeout 10m] [-o table\|wide\|json]` | `GET /environments/{environment_id}/status` для текущей декларации. `--revision N` передаёт `?revision=N`. `--watch` закрепляет переданный номер либо номер из первого успешного ответа, затем опрашивает только его. |
| `"$IORI_BUNDLE/bin/iori" operation get --id ID [-o table\|wide\|json]` | `GET /operations/{id}` на том же origin. Восстанавливает типизированную квитанцию для допущенного владельца операции. |
| `"$IORI_BUNDLE/bin/iori" resume --intent-file PATH [--wait --timeout 10m]` | Восстанавливает исходную цель, операцию и ключ. При известном ID читает `GET /operations/{id}`. При неопределённом результате и доступном исходном запросе повторяет тот же метод с тем же ключом и входом. Если намерение связано со `spec`, `--wait` берёт только ревизию из восстановленной квитанции. |
| `"$IORI_BUNDLE/bin/iori" rollback --env ID --to N [--wait --timeout 10m] [--intent-file PATH]` | Читает `GET /environments/{environment_id}/specRevisions/{revision}` для N и `GET /environments/{environment_id}` для текущей базы. Клиент собирает декларацию по правилу возврата и сохраняет её через тот же `:replaceSpec`. |
| `"$IORI_BUNDLE/bin/iori" promote --from-env SRC --revision R --env DST --spec FILE [--wait --timeout 10m] [--intent-file PATH]` | Читает декларацию `.../specRevisions/{R}` и статус `.../status?revision=R` для источника. Нужен `ready` именно для R в момент проверки. Для двух разных окружений сверяет одинаковый набор долгоживущих `componentId`, виды и неизменяемые digest. Полная декларация назначения проходит обычный `:replaceSpec` со своей базой. |

Продвижение опирается на проверенный снимок источника. До первой отправки CLI фиксирует origin, ID и ревизию источника, подтверждённое поколение, `evaluatedAt`, `lastObservation.observedAt` и `lastObservation.reportOperationId`, а также сопоставленные `componentId`, виды и digest. Снимок связан с целью, точным телом записи и её ключом. Источник может измениться после проверки. Повтор того же намерения использует тот же подтверждённый снимок и может впервые зафиксировать запись назначения, если исходная отправка до сервера не дошла. Iori снова проверяет актуальный допуск и предпосылку назначения. Новый `promote` требует нового чтения источника. В квитанции `ReplaceSpec` и в статусе остаются факты назначения. Подтверждение источника хранится в записи намерения CLI. Для Job отдельно проверяются полная декларация назначения и её `runKey`.

Правило автоматического `rollback` версии `1` берёт все `web` и `worker` из выбранной исторической декларации и все Job из закреплённой текущей декларации. Полученный список сортируется по `componentId`. CLI прекращает сборку до создания записи намерения и отправки `ReplaceSpec`, если ID долгоживущего компонента совпал с ID текущего Job, итоговый список пуст либо превышает 32 компонента. Локальный отказ даёт код `2` и конкретный ID конфликта или размер набора. Для такого случая владелец готовит явную полную декларацию, сохраняет допустимые текущие Job и запускает обычный `deploy` со свежей предпосылкой. Исторические Job, автоматическое переименование и удаление текущего Job при сборке отсутствуют. При `resume` используется сохранённая версия правила и обе закреплённые ревизии.

### Чтение квитанции после потери ответа

Перед запросом `deploy`, `promote` или `rollback` интерактивный CLI показывает предполагаемый ID операции и команду `operation get --id IOR_ID`. Сохраните команду, чтобы она осталась доступна при обрыве связи. После достоверной квитанции CLI показывает её ID и точную ревизию независимо от `--wait`.

Если соединение оборвалось и локальный файл намерения недоступен, войдите в той же установке под исходным пользователем и с тем же эффективным Account. Выполните сохранённую команду. Iori проверит текущий доступ к окружению и вернёт исходную квитанцию, если запись зафиксирована. Поля `.operation.response.result` и `.operation.response.revision` показывают результат (`saved` или `already_current`) и номер ревизии. Команда выполняет только чтение. Пока запрос записи может выполняться, `404` оставляет исход неизвестным. Повторите тот же запрос чтения. Готовность подтверждённой ревизии проверяется отдельной командой `status --env ENVIRONMENT_ID --revision N`.

### Предпосылка для CI с одним `writeSpec`

`--write-precondition-file PATH` задаёт разрешённый снимок, переданный доверенным читателем. CLI использует его для `:replaceSpec` без собственного чтения `GetEnvironment`. Снимок содержит точный HTTPS origin Iori, `environmentId`, `accountId` из `.environment.accountId` и выданное сервером непрозрачное `writePrecondition`. Читатель получает поля адреса и предпосылку из одного ответа и передаёт их по доверенному каналу. `accountId` позволяет вывести предполагаемый ID операции до записи, когда в удостоверении нет активного Account. Старые файлы без `accountId` подходят для записи. В этом случае подсказка до отправки появляется только при наличии активного Account в удостоверении. Цель, origin и наличие токена проверяются локально перед записью. Iori сам проверяет субъект CI, точное `writeSpec`, область токена и CAS. Для `--wait` CI требуется отдельное `readRevisionStatus` на окружении.

```json
{
  "apiOrigin": "https://iori.example.org",
  "environmentId": "ien-0123456789abcdefg",
  "accountId": "acc00000000000000001",
  "writePrecondition": "opaque_from_authorized_reader"
}
```

Конфликт `SPEC_CONFLICT` завершает исходное намерение отказом. Разрешённый читатель перечитывает окружение, сравнивает изменения и после согласования передаёт новую базу. Запись происходит как новое намерение с новым ключом. Совпадение текста локального файла с текущей декларацией при устаревшей предпосылке не даёт обход CAS. [Предпосылка и повторы](../product/production/api-contract.md)

### Сводка наблюдаемости окружения

В консоли `admin` запросите сводку для имени в выбранном App или для точного ID окружения.

```console
describe env/staging --observability --since 5m --resources
```

Сводка читает журналы приложения, сборки и маршрута и обе серии HTTP в общем окне UTC. У каждого источника свой результат, число возвращённых записей или точек и время последней из них. Скорость `0` соответствует измеренному нулю. `empty` означает успешный ответ без наблюдений, `limit_reached` — получены все 20 строк лимита, `forbidden` — отказ в праве чтения, `not_found` — ответ 404, а `unavailable` — сбой чтения источника. Ответ 404 сохраняет границы публичного API и сам по себе не объясняет, какой компонент установки отсутствует.

Скопируйте показанную команду `logs` или `top`, чтобы перечитать тот же интервал после задержки доставки. Для самой сводки можно указать `--start` и `--end` в секундах Unix или RFC3339. Для передачи формы в скрипт используйте `-o json`: `observability.sources` содержит результаты отдельных запросов и проверенные идентификаторы корреляции при их наличии. Сводка содержит числа и время, сообщения журнала доступны через `logs`. Код выхода `0` подтверждает получение сводки доступного окружения. Проверяйте состояние каждого источника отдельно.

`--resources` добавляет текущий снимок CPU и памяти, проверенный по владельцу Pod. Исторические запросы HTTP и журналов относятся к окружению и указанному окну. HTTP-точка показывает скользящую скорость всего маршрута за пять минут. [CPU и память](#cpu-и-память-компонентов)

#### Источники в управляемом профиле Kind

| Источник | Команда в `admin` | Проверка в поставке |
| --- | --- | --- |
| HTTP ingress и частоты | `logs env/ENV_ID --source ingress --since 5m`, `top env/ENV_ID --since 5m --step 15s -o wide` | Сценарий `web` сверяет HTTPS-запрос с записью Envoy и обеими сериями. |
| CPU и память Pod | `top env/ENV_ID --resources -o wide` | Сценарий `database` проверяет свежий снимок своего готового worker. |
| Приложение | `logs env/ENV_ID --source app --since 15m` | Сценарий `bindings` ищет в журнале выбранного worker строку `iori-bindings-ok`. Источник охватывает stdout и stderr контейнера `app` в Pod подтверждённых Deployment и Job. Для миграции Notes подставьте `JOB_ENV_ID` и найдите `iori-notes migration committed`. |
| Сборка | `logs env/ENV_ID --source build` | Чтобы получить сообщения, нужен подключённый источник журналов сборки. |
| PostgreSQL | `get databases --env env/ENV_ID`, `top database REQUEST_ID --env env/ENV_ID` | Сценарий `database` сверяет заявку с источником и требует семь свежих рядов на текущем primary. |
| Журнал PostgreSQL | `logs env/ENV_ID --source db --database REQUEST_ID` | Для чтения нужен отдельный источник событий CNPG. Мониторинг на порту `9187` даёт числовые метрики. |
| Диск и сеть Pod | `top env/ENV_ID --resources -o wide` | Gateway передаёт запрос I/O. Поставляемая конфигурация vmagent собирает счётчики cAdvisor. Для подтверждения на стенде нужны фактические скорости приёма, передачи, чтения и записи по UID текущих Pod. |

Сценарии `web`, `database` и `notes` из поставляемого `accept_openbao_kind.py` используют отдельные учётные записи. В `notes` одна запись должна читаться по тому же `noteRef` после изменения конфигурации и после отката. Две заказанные базы остаются доступны для проверки после полного прогона. Для чтения уже работающего окружения выполните команды выше в исходном пользовательском сеансе. [Приёмка Kind](openbao-kind.md#приёмка-из-pod-admin)

### Частота запросов и ошибок HTTP

В консоли `admin` проверьте опубликованный HTTPS-адрес своего web-приложения. Откройте его в браузере и выполните команды с идентификатором того же окружения.

```console
logs env/ENV_ID --source ingress --since 5m --limit 20
top env/ENV_ID --since 5m --step 15s -o wide
```

Ищите метод и статус своего запроса в журнале. Счётчики включают весь трафик маршрута, в том числе автоматические проверки по тому же адресу. Сразу после публикации возможна задержка до доставки привязки маршрута сборщику. Повторите запрос через минуту и сравните время события с последней точкой. Для доступа к журналу нужен `readIngressLogs`, для статистики — `readRevisionStatus`. Оба права проверяются на выбранном окружении.

Возьмите идентификатор из `"$IORI_BUNDLE/bin/iori" get envs --app APP_ID`. В консоли Pod `admin` используйте `get envs --app APP_ID` и `top env/ENV_ID`.

```console
"$IORI_BUNDLE/bin/iori" top env ENV_ID
"$IORI_BUNDLE/bin/iori" top env/ENV_ID --since 30m --step 1m -o wide
"$IORI_BUNDLE/bin/iori" top env/ENV_ID --since 1h -o json
```

Обычная таблица показывает последние значения `request-rate` и `http-5xx-rate` в секунду, время каждого измерения в UTC и число точек. В профиле с журналом Envoy сервер делит число запросов за полный интервал на его длительность в секундах. Точка с отметкой 12:01:00 и шагом в минуту описывает события с 12:00:00 включительно до 12:01:00 исключительно. В профиле с прямым запросом к VictoriaMetrics используется скользящее окно в пять минут.

`--since` задаёт глубину истории, `--step` задаёт расстояние между точками. По умолчанию запрашиваются последние 15 минут с шагом в минуту. Для окна короче минуты шаг по умолчанию равен длине окна. Вместо `--since` можно указать обе границы `--start` и `--end` в целых секундах Unix. Выбирайте от 15 секунд до суток за последние семь дней и шаг от 15 секунд до часа в пределах окна. Для каждой серии допускается до 1441 точки.

В версии с подтверждением маршрутов `top` и `describe --observability` показывают, за какое время контроллер смог связать маршрут с вашим приложением. Строка `Unconfirmed intervals (UTC)` перечисляет пропуски. Они возможны сразу после публикации или смены маршрута. За эти интервалы нельзя сделать вывод об отсутствии трафика. Сообщение `Coverage unknown` означает, что источник не передал сведения о покрытии.

В JSON поле `coverage` содержит интервалы с включённой левой и исключённой правой границей. Пустой массив `samples` при наличии `coverage` говорит об отсутствии наблюдений только за подтверждённые интервалы. Чтобы повторно проверить пропуск, запросите тот же диапазон с `--start` и `--end`. Если сверка действительно прерывалась, её возобновление не восстанавливает данные за пропущенный период.

В `-o wide` одна строка соответствует одной отметке времени, прочерк означает отсутствие измерения. Ноль означает измеренную нулевую скорость. Если обе серии пусты, проверьте трафик по адресу приложения и расширьте окно. В JSON сохраняются `environmentId` и обе серии с границами, шагом и массивами `samples`, включая пустые.

Клиент делает два авторизованных `GET /iori/v1/environments/{id}/metrics` в рамках одного сеанса. Если один запрос завершился ошибкой или ответ не соответствует заданному окну, CLI возвращает ошибку без частичной выдачи. При отказе в доступе проверьте выбранный профиль и право чтения состояния окружения. Если источник недоступен, передайте оператору ID окружения и границы запроса в UTC. В профиле Envoy оператор проверяет подтверждение маршрута контроллером и поступление записей через Vector в VictoriaLogs.

### CPU и память компонентов

В консоли `admin` войдите как обычный пользователь, выберите проект и найдите ID приложения и окружения. Для ресурса требуется право `readRevisionStatus` на подтверждённом окружении.

```console
auth login --acr 2
auth login --registration --acr 2
get projects -o name
context use --project project/PROJECT_ID
context current -o name
get apps -o name
get envs --app app/APP_ID -o name
top env/ENV_ID --resources -o wide
describe env/ENV_ID --resources
```

Если вам выдан доступ к конкретному окружению и известен его ID, передайте его сразу в `top` или `describe`. Доступ к каталогу для чтения по ID не требуется.

Команда показывает CPU в миллиядрах и рабочий набор памяти в MiB по Pod каждого готового компонента `web` или `worker`. Потребление включает все процессы в границах Pod. Колонки времени показывают границы исходных замеров в UTC. В JSON рабочий набор передаётся в байтах. Колонки `NETWORK RX/TX (B/s)` и `BLOCK I/O R/W (B/s)` показывают скорости приёма и передачи по сети, чтения и записи на блочное устройство. При отсутствии замеров смотрите статус каждого источника в `-o json`.

После первой выкладки, переноса или замены Pod дождитесь двух свежих отчётов с одинаковым набором подтверждённых UID. Строка показывает состояние компонента и причину отсутствия потребления, например ожидание отчёта, смену состава Pod, нехватку замеров или недоступность источника. Если для готового компонента ещё нет замеров, повторите команду через 15 секунд. Прочерк означает отсутствие измерения. Ноль означает измеренное нулевое потребление. У приостановленных компонентов и Job есть собственный статус без значений CPU и памяти.

Режим `top env/ENV_ID` с `--since` и `--step` показывает историю HTTP-метрик. Режим `--resources` читает текущую ревизию и использует время подтверждённых наблюдений.

### Статистика PostgreSQL

В консоли `admin` выберите окружение и найдите заказ базы. Подставьте его `REQUEST_ID` или целую ссылку `database/SOURCE_ID` из `get databases -o name`.

```text
get databases --env env/ENV_ID -o wide
describe database REQUEST_ID --env env/ENV_ID
top database REQUEST_ID --env env/ENV_ID
top database/SOURCE_ID --env env/ENV_ID --since 1h -o wide
top database REQUEST_ID --env env/ENV_ID --since 5m -o json
```

При выбранном приложении подходит и имя окружения, например `top database notes-db --env env/staging`. Для запуска из локальной оболочки добавьте `iori` перед командой. Пользователю нужны `readEnvironment` и `readRevisionStatus` в этом окружении.

По умолчанию таблица показывает последнее значение каждого ряда за 15 минут, время его измерения по UTC и число замеров. Размер базы указан в байтах. Завершённые и отменённые транзакции, попадания в буферный кеш, прочитанные блоки, байты временных файлов и взаимоблокировки представляют собой накопительные счётчики PostgreSQL. Они могут сброситься. Параметр `--since` ограничивает окно поиска. Он не обнуляет счётчики на начало окна.

`-o wide` выводит исходные замеры. Для точного диапазона используйте `--start UNIX --end UNIX` в секундах UTC вместо `--since`. Доступно до 24 часов за последние семь суток. В JSON поле `timestampMillis` содержит время замера в миллисекундах. Прочерк и пустой массив обозначают отсутствие замеров. Число `0` означает, что измерение выполнено и значение равно нулю.

Iori показывает текущий primary с момента последней подтверждённой смены экземпляра, публикации базы или запуска PostgreSQL. После переключения дождитесь новых замеров. При пустом ответе проверьте `describe database`, дождитесь следующего опроса через 30 секунд и повторите чтение. Если база остаётся `Ready` и через несколько опросов все ряды пусты, передайте оператору окружение, заявку и время проверки. При временном отказе Iori повторите запрос после стабилизации primary.

### Журналы окружения

Найдите ID окружения с помощью `"$IORI_BUNDLE/bin/iori" get envs --app APP_ID`. Формы `"$IORI_BUNDLE/bin/iori" logs env/ID` и `"$IORI_BUNDLE/bin/iori" logs env ID` читают журнал приложения и по умолчанию выводят текст. Если число полученных строк достигло `--limit` (от 1 до 100), CLI предлагает в stderr сузить временное окно. Достижение лимита само по себе не доказывает, что есть следующая страница. Для вызова `logs SOURCE --env ID` форматом по умолчанию остаётся JSON. Для другого журнала укажите `--source ingress`, `--source build` или `--source db --database NAME`.

```bash
"$IORI_BUNDLE/bin/iori" logs env/ien-0123456789abcdefg --since 2m
"$IORI_BUNDLE/bin/iori" logs env/ien-0123456789abcdefg --source ingress --limit 20
"$IORI_BUNDLE/bin/iori" logs env/ien-0123456789abcdefg --source db --database orders -o json
```

Текстовый вывод содержит одну строку на событие со временем в UTC. У `ingress` строка показывает HTTP-метод, статус, длительность в миллисекундах и число полученных и отправленных байтов. У `app`, `build` и `db` строка показывает Pod, контейнер, поток и сообщение. Переносы строк и управляющие символы экранируются. Пустая страница даёт сообщение `No log events in the requested window.` и код выхода 0.

Укажите `-o json` или `--output json`, чтобы получить JSON. Форма `"$IORI_BUNDLE/bin/iori" logs SOURCE --env ID` по-прежнему печатает JSON по умолчанию. Обе формы выполняют один авторизованный GET к API профиля Iori.

| Команда | Запрос |
|---|---|
| `"$IORI_BUNDLE/bin/iori" logs ingress --env ID` | `GET /iori/v1/environments/{id}/ingressLogs` |
| `"$IORI_BUNDLE/bin/iori" logs build --env ID` | `GET /iori/v1/environments/{id}/buildLogs` |
| `"$IORI_BUNDLE/bin/iori" logs app --env ID` | `GET /iori/v1/environments/{id}/applicationLogs` |
| `"$IORI_BUNDLE/bin/iori" logs db --env ID --database REQUEST_ID` | `GET /iori/v1/environments/{id}/databaseLogs` с `database`, равным ID заявки из `get databases --env ID` |

По умолчанию `--since 5m` читает последние пять минут. Задайте положительную длительность до `15m` или обе явные границы `--start` и `--end` в целых Unix-секундах. Конец интервала исключён, длина интервала ограничена 15 минутами. Относительный интервал заканчивается ближайшей прошедшей границей секунды, дробная длительность округляется вверх до целой секунды. Все команды передают `start`, `end` и `limit`. `--limit` принимает от 1 до 100, по умолчанию 100. Параметр `--database` обязателен для источника `db`.

Чтобы следить за новыми записями приложения, в приглашении `iori>` выполните `logs env/ENV_ID -f --since 30s`. При прямом входе через HTTPS выполните `iori logs env/ENV_ID --follow --since 30s`. Для HTTP-запросов добавьте `--source ingress`. Режим чтения использует текстовый вывод. `--since` задаёт начальную историю, затем CLI запрашивает новые записи каждые две секунды с перекрытием до двух минут и не повторяет уже показанные записи. Это позволяет увидеть запоздавшие стартовые сообщения. Vector может до 90 секунд держать их в памяти, пока контроллер подтверждает принадлежность Pod. В интерактивном терминале `admin attach console` нажмите Enter, чтобы остановить чтение и вернуться к приглашению той же консоли. Ctrl-C завершает сеанс. При прямом вызове CLI нажмите Ctrl-C, чтобы остановить команду.

Если страница достигла лимита, CLI показывает предупреждение с границами интервала. После заполнения широкой страницы `--follow` чередует запросы новых событий с чтением до четырёх 30-секундных интервалов за последние две минуты. В этот период новые события запрашиваются каждые четыре секунды. Заполненный интервал может содержать больше строк, чем вернул сервер. Для проверки пропущенных из-за лимита или поздно доставленных записей вызовите `logs` для того же источника с более узкими `--start` и `--end`.

Для маршрута, который выдаёт Iori в Kind, `logs --source ingress` показывает время начала запроса в Envoy в UTC. Записи поступают пачками. Если запрос вернул ответ только что, повторите чтение того же интервала через 15 секунд. Чтобы сопоставить запрос со статистикой, выберите окно, которое захватывает и начало запроса, и следующую точку `top`. Путь, параметры и заголовки запроса в журнал не попадают.

JSON содержит `start`, `end`, `limit` и массив `events`. У `ingress` поля события `timestamp`, `method`, `status`, `durationMs`, `bytesReceived` и `bytesSent`. У `build`, `app` и `db` поля `timestamp`, `podName`, `container`, `stream` и `message`. Пустая страница содержит `"events":[]`.

После подключения через `"$IORI_BUNDLE/bin/iori" admin attach --port 17240 console` и входа используйте установленный профиль и команды `help logs`, `logs env/ien-0123456789abcdefg` или `logs build --env ien-0123456789abcdefg -o json`.

### Vault и чтение метаданных

Внутри `admin attach console` путь `--out-file` относится к временному каталогу сессии в Pod. Файл удаляется при закрытии сессии. Чтобы сохранить значение на своём компьютере, выполните команду прямым клиентом с доверенным профилем и укажите новый защищённый файл через `--out-file`.

`--values-file` указывает обычный файл владельца процесса с правами `0400` или `0600`. Он содержит один непустой объект `map<string,string>`. Карта целиком образует одну версию. Пустая строка допустима как значение конкретного ключа. Имена ключей берутся из допустимой схемы, служебный префикс `_iori_operation_` зарезервирован. Значения из файла не попадают в декларацию, stdout, журналы и записи намерений. Успех `create` выдаёт точный ID, версию и имена ключей. При опущенном `--name` сервер использует ID как имя. Пока состояние `pending`, использовать объект в новой декларации нельзя. После регистрации автор с отдельным правом использования задаёт привязку собственного Environment вида `{kind, envName, ref: {id, version}, key}`. Для обычной переменной применяется `kind=config`, для секрета — `kind=secret`. `version` выбирается из квитанции либо разрешённых метаданных. Включение другой версии делается новой декларацией. Владелец рантайма готовит профиль доступа из принятой декларации, а контроллер передаёт в Deployment параметры Injector и ссылку на заранее подготовленный ServiceAccount. [Vault CRUD и применение](../product/production/vault-contract.md)

| Команда для существующего объекта | Запрос и граница выдачи |
|---|---|
| `"$IORI_BUNDLE/bin/iori" config list --env ID` и `"$IORI_BUNDLE/bin/iori" secret list --env ID` | `GET /configs?environmentId=ID` либо `GET /secrets?environmentId=ID`. Родительская проверка списка и решения по каждому объекту определяют выдачу метаданных. |
| `"$IORI_BUNDLE/bin/iori" config get --config ID` и `"$IORI_BUNDLE/bin/iori" secret get --secret ID` | `GET /configs/{config_id}` либо `GET /secrets/{secret_id}` по точному праву. Возвращаются метаданные и имена ключей. |
| `"$IORI_BUNDLE/bin/iori" config get --config ID --include-values --out-file PATH` | `GET /configs/{config_id}?includeValues=true`. Требуются `readConfig`, отдельное точное `readConfigValues` и полномочие этого актора на чтение версии в Vault. Сервер выбирает текущую версию, повторно проверяет доступ и актуальность этой версии перед выдачей. CLI помещает карту только в указанный защищённый файл. Новый вызов после обновления может прочитать уже следующую версию. |
| `"$IORI_BUNDLE/bin/iori" secret read --secret ID --version N --out-file PATH` | `POST /secrets/{secret_id}:readValue` с `{"version":"N"}`. Требуются точное `readSecretValue` и полномочие того же актора на эту версию в Vault. Метод читает значения указанной версии и метаданные. Idempotency-Key для этого чтения отсутствует. |
| `"$IORI_BUNDLE/bin/iori" config update --config ID --expected-version N --values-file FILE` и `"$IORI_BUNDLE/bin/iori" secret update --secret ID --expected-version N --values-file FILE` | `PATCH /configs/{config_id}` либо `PATCH /secrets/{secret_id}` с `expectedVersion` и полным `values`. Номер задаётся явно. Квитанция сообщает новую зафиксированную версию. |
| `"$IORI_BUNDLE/bin/iori" config delete --config ID --expected-version N` и `"$IORI_BUNDLE/bin/iori" secret delete --secret ID --expected-version N` | `DELETE /configs/{config_id}?expectedVersion=N` либо `DELETE /secrets/{secret_id}?expectedVersion=N`. Опирается на точную версию и сохранённый ключ. Удерживающее использование даёт `VAULT_ITEM_IN_USE`. |

Для `secret list`, `config list` и обеих команд `get` без значений CLI
может отправить до трёх одинаковых GET в пределах исходного таймаута.
После подтверждённого `503 DEPENDENCY_UNAVAILABLE` повтор разрешён только
по явному указанию API `retry_same_request` с `retryable=true`.
Для `429 RATE_LIMITED` дополнительно требуется корректный `Retry-After`.
Клиент выдерживает паузы от 200 и 600 мс с учётом `Retry-After`. Перед
каждой попыткой он проверяет прежнего пользователя и OAuth-клиента. При
отказе в доступе, смене пользователя или неполном ответе повтор прекращается.
Для `config get --include-values` и `secret read` сохраняется одиночный
запрос значения. При ошибке CLI выводит итоговый статус и полученный от API
идентификатор запроса, по которому оператор может сверить события сервера.

Защищённый файл значений создаётся с правами `0600` либо эквивалентным ограничением доступа. При существующем пути CLI завершает вызов до чтения значений. При успехе stdout содержит метаданные. Полученную карту клиент выводит только в указанный файл. В профиле `protected-oauth` CLI передаёт Iori токены одного субъекта для аудиторий Iori и защищённого KV-ресурса. Iori вычисляет физический путь и параметры допуска по канонической цели и действующему праву инициатора. [Точные методы Vault](../product/production/api-contract.md#секреты-и-конфигурация-в-vault)

Для восстановления мутации Vault используйте `"$IORI_BUNDLE/bin/iori" resume --intent-file PATH`. После подтверждения CLI читает сохранённый ID операции. Если ID ещё неизвестен, CLI сверяет каноническую карту из исходного файла для Create и Update и снова отправляет исходный запрос. Delete повторяется по сохранённым ID и версии. Порядок ключей и пробельное оформление JSON можно менять. Изменение значения останавливает повтор до запроса. Ключ HMAC находится в отдельном файле `.iori-intent-vault-key-v1` каталога состояния Iori и нужен вместе с журналом для восстановления. Флаг `--wait` относится к ожиданию ревизии приложения.

### Команды обслуживания

`"$IORI_BUNDLE/bin/iori" admin vault-intent close` использует отдельный адрес обслуживания, mTLS и действующий токен оператора Kaname с правом `v_closevaultintent` на точном Environment. `"$IORI_BUNDLE/bin/iori" admin database-qualification install` проверяет подписанный артефакт допуска перед его установкой. Параметры обеих команд перечислены в `"$IORI_BUNDLE/bin/iori" admin --help`. [Закрытие намерения Vault](platform.md#закрыть-зависшее-намерение-vault) · [Установка допуска CNPG](../../deploy/database-qualification/README.md)

## Намерение и восстановление квитанции

Ключ одной мутации создаётся до первого запроса и связан с одним намерением. Запись намерения сначала атомарно фиксируется локально. `--intent-file PATH` указывает новый путь с эксклюзивным созданием. При отсутствии флага CLI сохраняет новый файл в `${XDG_STATE_HOME:-$HOME/.local/state}/iori/intents/` и сообщает путь в stderr до отправки. Владелец использует защищённый каталог и файл с правами `0600` либо эквивалентным ограничением. Существующий путь означает восстановление через `resume` или отдельное новое намерение по другому пути. CLI сериализует продолжения одного файла и атомарно обновляет только состояние того же намерения.

Запись сохраняет версию формата и кодирования запроса, origin API, канонические ID исходного субъекта и клиента Kaname, точный метод и адрес, ключ, предусловие, хеш стабильного тела и источник для его воспроизведения. Источник для `deploy` — путь к исходному `--spec`. Для `rollback` — закреплённые номера исторической и базовой ревизий и версия клиентского правила сборки. Для `promote` сохраняются подтверждённый снимок источника и ссылка на исходный целевой файл. Для `stop` и `start` журнал фиксирует исходную ревизию декларации. При известном результате записываются `operation.id`, ревизия при её наличии и допустимая корреляция попытки. Сырой bearer, Vault-значения, полные HTTP-тела и ответы с чувствительными данными в запись не входят. Для сверки тела с `--values-file` применяется локальный HMAC с ключом в отдельном защищённом состоянии клиента, который исключается из артефактов CI.

Для чтения квитанции `deploy`, `promote` или `rollback` по ID, показанному перед записью, используйте [чтение через `operation get`](#чтение-квитанции-после-потери-ответа).

| Наблюдение | Поведение `resume` |
|---|---|
| Известен `operation.id` | Выполняет авторизованный `GET /operations/{id}` на исходном origin. Сверяет тип результата и каноническую цель. Подтверждённая квитанция восстанавливает тот же ID, исход и ревизию. |
| Ответ потерян и ID операции неизвестен | Проверяет совпадение исходного origin, канонических ID субъекта и клиента, цели и отпечатка. Воспроизводит исходное тело, предусловие и `Idempotency-Key`. Для `rollback` перечитывает закреплённые историческую и базовую ревизии. Отдельные `ValidateSpec`, чтение новой базы и повторная проверка текущего статуса источника продвижения перед точным повтором отсутствуют. Версию сравнения уже принятого запроса определяет его квитанция. |
| Изменился или потерян вход, нужный для воспроизведения точного тела | Останавливается до мутации. При доступной квитанции или исходной аудитной корреляции можно доказать результат. Совпавшая текущая конфигурация сама по себе подтверждает только содержимое. Для `promote` смена текущего статуса исходного Environment не меняет сохранённый снимок и не относится к потере входа. Новую запись владелец инициирует заново с согласованной текущей базой и новым ключом. |
| Свежее право, срок удостоверения или точный объект недоступны | Возвращает тип отказа. Локальная запись сохраняется для разрешённого продолжения. Свежий токен исходной пары субъект/клиент допустим. При другом субъекте или клиенте продолжение прекращается до запроса. |
| `IDEMPOTENCY_CONFLICT` либо `SPEC_CONFLICT` | Сохраняет исходный журнал, корреляцию и тип конфликта. Изменение тела, цели либо базы требует нового намерения. |

Для `app create` и `env create` журнал сохраняет канонический ID родителя и исходные поля имён. Если ответ потерялся до получения ID, `resume` повторяет тот же POST с тем же ключом. После получения `operation.id` он сверяет сохранённые ID резерва через `GET /operations/{id}`. Имя в доступном родителе может помочь найти собственный черновик при утрате ключа. `NAME_CONFLICT` раскрывает лишь занятость имени. Для восстановления исхода важны квитанция или разрешённая корреляция принятого действия. [Квитанции и восстановление](../product/production/api-contract.md)

## Ожидание нужной ревизии

`deploy`, `rollback` и `promote` без `--wait` заканчиваются после принятой терминальной `Operation` и выводят её квитанцию. `Operation.done=true` подтверждает фиксацию изменения Iori. С `--wait` CLI опрашивает `GetRevisionStatus?revision=N` по номеру из `ReplaceSpecReceipt` до `ready` для работающей декларации или до `suspended` для декларации с остановленным workload. `start` ждёт только `ready`, а `stop` ждёт только `suspended`. При `already_current` используется возвращённая текущая ревизия и её фактический статус. Историческая готовность, состояние смены назначения, смешанный трафик и непогашенное снятие маршрута остаются диагностикой.

`status` без `--watch` запрашивает один снимок. При временном ограничении частоты действуют те же правила повтора GET по `Retry-After`. При опущенном номере он показывает текущую декларацию, включая `spec_absent` с ревизией `"0"`. В режиме `--watch` CLI сначала закрепляет целевой номер. Если номер опущен и декларации ещё нет, команда выводит `spec_absent` и завершает ожидание с кодом 1. Числовое ожидание сохраняет свой номер. Более новая желаемая ревизия даёт `superseded`. Конечный отказ и подтверждённый ранее отказ с `stale / attempt_failed` завершают попытку. `stale / wait` оставляет ожидание до дедлайна либо нового факта.

Дедлайн `--wait` и `--watch` по умолчанию равен `10m`. Он исчисляется от начала опроса по монотонным часам клиента. Интервал запроса по умолчанию `2s`. `Retry-After` и ограниченный разнесённый повтор уменьшают частоту на временных отказах. Отдельный сетевой запрос ограничен оставшимся дедлайном, по умолчанию до `15s`. Таймаут и `Ctrl-C` оставляют квитанцию и URL для продолжения. Они прекращают локальное ожидание. Записи в Iori и работа внешнего контроллера продолжаются по своим контрактам. [Проекция статуса и фактические маршруты](../product/production/api-contract.md#операции-контроллера-и-оператора)

Перед успехом `--wait`, `--watch` и первичной проверкой источника для `promote` CLI дополнительно проверяет остаток свежести `freshUntil − evaluatedAt − RTT` по одному согласованному ответу для нужной ревизии. Он отсчитывается от получения ответа по монотонным часам. При исчерпанном остатке клиент запрашивает новый факт в пределах дедлайна команды. У нового `promote` снимок фиксируется в пределах этого остатка. `resume` продолжает прежнее намерение по уже сохранённому снимку. Одноразовый `status` показывает полученный серверный снимок и время оценки. [Та же граница в портале](../product/production/release-design.md#передача-проверки-ревизии)

### Выход и потоки

В консоли или в локальном CLI выберите краткую таблицу для проверки запуска и расширенную для диагностики. В консоли введите следующие команды, подставив ID окружения и операции из квитанции.

```text
status --env ENVIRONMENT_ID -o table
status --env ENVIRONMENT_ID --revision N --watch --timeout 10m -o wide
operation get --id OPERATION_ID -o wide
```

В таблице статуса проверьте ревизию, результат и колонку `REASON`. Вариант `wide` также показывает требуемую ревизию, следующее действие и время оценки. При `--watch` CLI показывает ход ожидания и печатает одну итоговую строку по последнему полученному статусу. В таблице операции сверьте действие, ресурс и ревизию. Завершение операции записи само по себе не подтверждает готовность приложения. Обе команды без `-o` сохраняют формат JSON.

Интерактивный `admin attach console` показывает приглашения, подсказки и результат в одном терминале. Для машинного разбора JSON используйте прямой вызов клиентского CLI с доверенным профилем.

При прямом вызове локального CLI stdout содержит результат команды, stderr — ход работы, диагностические причины, безопасные идентификаторы и путь записи намерения. В `--output json` stdout содержит один JSON-документ. `app list`, `env list`, `spec history`, `spec show` и `status` выдают соответствующий серверный ответ. `operation get` и мутации выдают `{"operation":…}`. Для записи декларации добавляется `"revision"`, равная `.operation.response.revision`. При полученном результате ожидания добавляется `"status"`. Для чтения статуса `--watch` выдаёт итоговый доступный факт один раз, а промежуточные изменения показывает в stderr. Если запись принята, а последующее чтение закрыто, квитанция остаётся доступной в stdout и исход ожидания отражается кодом выхода. Корреляция берётся из `X-Request-Id` и `operation.id`. Неподтверждённый результат запроса не оформляется квитанцией.

| Код выхода | Строгое условие |
|---|---|
| `0` | Чтение выполнено, мутация принята, либо указанное ожидание подтвердило целевую ревизию. В `status` без `--watch` код характеризует чтение. |
| `1` | Прочий терминальный отказ команды. Сюда относятся прикладской `FAILED_PRECONDITION`, фиксированный `RESOURCE_LIMIT`, некорректный для клиента ответ и отсутствие ревизии для `--watch`. |
| `2` | Ошибка аргументов или локальной валидации. Авторитетный `INVALID_ARGUMENT`, отказ за размер/тип тела также требуют исправления входа. |
| `3` | Удостоверение не принято либо требуется разрешённый новый вход или повышение ACR. |
| `4` | Проверенный запрет действия по HTTP `403`. |
| `5` | Цель или версия недоступна по нейтральному `404`. |
| `6` | Явный конфликт операции, ключа, CAS, версии Vault или имени по HTTP `409`. |
| `7` | Ожидаемая ревизия дала `attempt_failed`. CLI показывает доступную причину и её корреляцию. |
| `8` | Ожидаемая ревизия замещена. |
| `9` | Дедлайн ожидания истёк. |
| `10` | Зависимость или лимит частоты временно недоступны либо исход отправки мутации неоднозначен. Показываются исходный ключ через путь журнала и безопасная корреляция. |
| `130` | Ожидание или команда прерваны `SIGINT`. |

## Цикл выкладки и возврата

1. Команда CI собирает и публикует артефакт вне Iori. В `spec.json` используется неизменяемая OCI-ссылка `registry/repository@sha256:…`. Окружение находится по ID. Для нового приложения `app create` резервирует сразу App и первое Env. С регистрационным профилем CLI продолжает подтверждение в Kaname и Iori. Назначение контроллера и выдачи полномочий требуют отдельных действий. Запросы к существующим окружениям используют их канонические ID.
2. Автор создаёт нужные Vault-объекты в том же Environment и после регистрации закрепляет их точные версии и ключи в `spec.json`. `spec validate` проверяет форму декларации и доступность зависимостей для этой попытки. `deploy` берёт актуальную предпосылку либо переданный снимок и фиксирует намерение. Контроллер читает принятую декларацию, проходит барьер и подтверждает эффект в рантайме.
3. Клиент читает именно эту ревизию. При потере HTTP-ответа `resume` восстанавливает квитанцию и продолжает ожидание нужной ревизии. При отказе автор передаёт оператору окружение, ревизию, назначение, время и корреляцию в доступной ему области. Версию, фактически обслуживающую трафик, CLI показывает отдельно из наблюдений.
4. `rollback` берёт настройки долгоживущих компонентов из доступной выбранной ревизии и сохраняет определения и ключи Job из текущей декларации. Изменение проходит текущую валидацию, ссылки и CAS целевого окружения. `saved` даёт новую ревизию, `already_current` возвращает текущую. `--wait` проверяет возвращённую ревизию. Данные БД восстанавливает их внешний владелец.
5. При `promote` источник подтверждается для закреплённой ревизии R. Пока статус источника не даёт `ready` для R, команда сообщает доступный исход и сохраняет целевое окружение. Для назначения используется отдельная полная декларация с теми же проверенными digest и собственными разрешёнными привязками, предпосылкой и ключом. Сохранение и готовность назначения подтверждаются отдельно.

Для примера `intent_file` указывает на новый путь в защищённом каталоге состояния вне репозитория.

```sh
"$IORI_BUNDLE/bin/iori" env list --app "$application_id" --output json
"$IORI_BUNDLE/bin/iori" spec validate --env "$staging_id" --spec spec.json
"$IORI_BUNDLE/bin/iori" deploy --env "$staging_id" --spec spec.json --intent-file "$intent_file" --wait
"$IORI_BUNDLE/bin/iori" status --env "$staging_id" --revision 17
```

При неоднозначном ответе от `deploy` сохранённый путь передаётся в `resume`.

```sh
"$IORI_BUNDLE/bin/iori" resume --intent-file "$intent_file" --wait --timeout 10m
```

Приёмка CLI проверяет стыки с OCI-реестром, Kaname, Vault и чтением нужной ревизии. Для пар используются потеря ответа до и после фиксации, конфликт базы, отказ чтения после квитанции, смена назначения, замещение, таймаут, отсутствие вывода значения и невозможность продолжить намерение под другой идентичностью. Сборка бинарника, мост портала и живой прогон E1–E4 относятся к будущей поставке. [Матрица приёмки](../product/production/quality.md)
