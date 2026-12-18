# CLI Iori

Имя исполняемого файла — `iori`. CLI поддерживает браузерный вход и файловые удостоверения Kaname. Таблица команд задаёт полный интерфейс production v1. Формы запросов определены в согласованных [Protobuf](../../proto/kacho/cloud/iori/v1/iori_service.proto), [OpenAPI](../product/production/openapi-v1.yaml) и [контракте API](../product/production/api-contract.md).

## Профиль и вход

### Локальная сборка и профиль оператора

Соберите `iori` из корня репозитория. Для вызовов CLI нужен доступный HTTPS API Iori и действующее удостоверение Kaname для этой установки. В сборке доступны `profile set`, `auth login`, `app create`, `app list`, `env create`, `env list`, `spec validate`, `spec history`, `spec show`, `audit list`, `deploy`, `resume`, `rollback`, `promote`, `operation get`, `status` и команды Secret и Config из раздела Vault. Серверное чтение истории проверено через HTTPS и PostgreSQL. На чистом Kind с пакетом `0a8926d0` через консоль admin проверены `status --watch`, `promote` и готовность обоих окружений после переноса.

```sh
GOWORK=off go build -mod=readonly -trimpath -o ./iori ./cmd/iori
```

Оператор предоставляет профиль `${XDG_CONFIG_HOME:-$HOME/.config}/iori/profiles/demo.json`. Замените значения в примере на согласованные для своей установки. Относительные `pemFile` и `caFile` разрешаются от каталога профиля. При отсутствии `caFile` используются системные корневые сертификаты.

```json
{
  "apiUrl": "https://iori.example.org",
  "portalUrl": "https://portal.example.org",
  "issuer": "https://kaname.example.org",
  "audience": "https://iori.example.org",
  "portalClientId": "uoc_iori_portal",
  "serviceAccountClients": {"sak_iori_ci": "sva_iori_ci"},
  "keys": [{"id": "kaname-signing-key", "algorithm": "EdDSA", "pemFile": "kaname-signing.pub"}]
}
```

Для профиля CI достаточно согласованной пары `serviceAccountClients`. Укажите `portalClientId` для файлового удостоверения пользователя. Храните профиль и ключи в каталогах, которые не могут изменять другие пользователи. Передайте CLI путь к файлу уже выданного access token с правами `0600` или `0400`.

```sh
export IORI_PROFILE=demo
export IORI_TOKEN_FILE=/path/to/kaname-access-token
./iori spec validate --env "$ENVIRONMENT_ID" --spec spec.json
./iori deploy --env "$ENVIRONMENT_ID" --spec spec.json
./iori spec history --env "$ENVIRONMENT_ID"
```

Используйте подтверждённое окружение и разрешённую неизменяемую ссылку на OCI-образ в `spec.json`. `deploy` выводит квитанцию записи Iori и сообщает путь журнала в stderr. Если ответ потерялся, передайте этот путь в `./iori resume --intent-file PATH`. Для раннего локального среза ожидание готовности проверяется с тестовым источником статуса. [Проверка локального API](platform.md#локальная-проверка-dl01)

Команда `./iori app create --project "$KANAME_PROJECT_ID" --name web --env-name staging` резервирует Application и его первое Environment. `./iori env create --app "$APPLICATION_ID" --name production` резервирует ещё одно Environment у подтверждённого Application. Имя ресурса можно опустить и получить имя, выведенное из выделенного ID. Обе команды сохраняют намерение до отправки и возвращают квитанцию с выделенными ID. Регистрацию и подтверждение этих ID выполняет внешний провижионер. [Резервирование и продолжение](#намерение-и-восстановление-квитанции)

После подтверждения Environment запросите первое назначение командой `iori env assign --env "$ENVIRONMENT_ID" --controller "$CONTROLLER_SUBJECT_ID" --expected-generation 0`. Укажите ID ServiceAccount контроллера из Kaname. Для следующего назначения передайте текущее поколение из состояния назначения. Квитанция с `result=requested` фиксирует новое поколение. Контроллер продолжает работу с ним в состоянии `pending_barrier`. Если ответ потерялся, `iori resume --intent-file PATH` повторит точный запрос или прочитает сохранённую операцию.

### Профиль и браузерный вход

```sh
unset IORI_TOKEN_FILE
iori profile set demo --api-url https://iori.example.org \
  --portal-url https://portal.example.org --trust-file /path/to/operator-profile.json
iori auth login --profile demo
export IORI_PROFILE=demo
```

`--api-url` задаёт точный HTTPS origin API. CLI добавляет `/iori/v1` к методам Iori, а общий `OperationService.Get` вызывает через `/operations/{id}` на том же origin. `--portal-url` задаёт точный HTTPS origin доверенного портала. Профиль выбирается по `--profile`, затем `IORI_PROFILE`, затем имени `default`. Каждый вызов записи требует явный ID цели из команды или доверенного файла намерения. Профиль не задаёт окружение по умолчанию. Смена профиля не меняет цель сохранённого намерения.

Проверка TLS включает имя сервера и цепочку системных CA либо утверждённый PEM из профиля `--ca-file PATH`. Корневые сертификаты и привязку доверенного issuer Kaname к профилю предоставляет оператор. CLI передаёт удостоверение только настроенному origin и не переносит его при перенаправлении. Профиль хранит адреса и параметры доверия. Секрет confidential-клиента принадлежит серверу портала.

Для нового профиля `--trust-file` указывает на защищённый операторский JSON с теми же полями доверия, что в примере выше. Относительные пути к CA и открытым ключам разрешаются от каталога этого файла. При обновлении профиля команда может взять параметры из имеющегося файла. `--no-browser` выводит URL портала и код подтверждения для открытия вручную. Браузеру нужен доступ к loopback CLI. Удалённый сеанс позволяет задать фиксированный порт через `--no-browser --callback-port PORT` и доставить callback туда по отдельному локальному каналу. Явный `IORI_TOKEN_FILE` продолжает выбирать файловый режим.

### Интерактивный вход

`iori auth login` открывает браузерный вход через `iori-portal`. Портал использует зарегистрированный confidential-клиент Kaname, `authorization_code`, отдельный PKCE S256 и точно утверждённый HTTPS callback. При первом `login_required` портал переводит браузер на `/login` издателя Kaname и строит новый запрос авторизации для той же CLI-сессии. Для указанного `--acr` Kaname выдаёт удостоверение требуемого или более высокого уровня. Если текущий уровень ниже, завершите повышение уровня у Kaname и запустите новую церемонию. [Установка портала](platform.md#портал-браузерного-входа) · [OAuth-церемония Kaname](https://github.com/PRO-Robotech/kaname/blob/979a77fc8f713938e019e0b34ee5e5b16e853ab3/docs/content/api/oauth-ceremony.mdx#L14-L44)

1. CLI заранее открывает временный listener на `127.0.0.1`, создаёт случайный путь и генерирует одноразовые `state` и PKCE verifier. Он передаёт порталу по HTTPS challenge S256, state и точный callback `http://127.0.0.1:<порт>/<путь>`. Портал принимает только литеральный loopback с одним явным портом и допустимым случайным путём. Удалённый хост, userinfo, query, fragment и расширение пути отклоняются. Проверенный адрес сохраняется в транзакции без возможности подмены при возврате.
2. Браузер открывает HTTPS URL доверенного портала. Портал защищает собственную церемонию с Kaname отдельными OAuth state, PKCE и защитой подтверждения от CSRF. После входа и при необходимости повышения ACR он проверяет канонического субъекта, согласованную аудиторию выбранного портала и актуальность сессии. Пользователь явно подтверждает CLI-сессию в браузере по показанным аккаунту, назначению и коду сеанса, совпадающему с выведенным в терминале. Сам факт входа в Kaname завершает только аутентификацию.
3. Возврат на loopback несёт только краткоживущий одноразовый код моста и `state`. CLI проверяет listener, точный путь и state. Код связан с транзакцией, state, challenge, callback, проверенным субъектом, клиентом и аудиторией. CLI погашает код через HTTPS у исходного портала с исходным verifier. Портал погашает код атомарно. Токен доступа передаётся только в защищённом ответе на погашение. Код, verifier и токен исключены из журналирования. Пароль, OTP, access и refresh token через loopback не передаются.
4. CLI получает `Bearer` Kaname для того же субъекта и нужной аудитории и хранит его в защищённом хранилище профиля. CLI сохраняет срок и проверенные идентификаторы исходного субъекта и OAuth-клиента. Конфигурация проекта содержит только ссылки на профиль. Если портал вернул `503` на OAuth callback после неоднозначного обмена, остановите ожидающую команду и снова запустите `iori auth login` с теми же параметрами. Новый вход получает собственный код и PKCE. При истечении или отзыве удостоверения пользователь повторяет вход. D1 отдельно отвергает удалённый или изменённый callback, неподтверждённый браузером вход, несоответствие state/verifier и второе погашение. [Одноразовые коды и токены Kaname](https://github.com/PRO-Robotech/kaname/blob/979a77fc8f713938e019e0b34ee5e5b16e853ab3/docs/content/api/oauth-ceremony.mdx#L96-L124)

Портал обязан подтвердить, что закреплённый Kaname выдаёт принимаемое Iori удостоверение с нужной аудиторией, тем же субъектом и ожидаемым поведением отзыва. CLI применяет тот же доверенный профиль проверки канонического субъекта и клиента, что и для файлового входа. Kaname остаётся владельцем OTP, step-up и отзыва. Одноразовый OAuth-код при неизвестном результате обмена не посылается снова. Это условия живой приёмки D1 для браузерного входа. [Контракты D1 и D2](../product/production/integration-contracts.md)

#### HTTP-контракт портального моста

Портал по HTTPS обслуживает отдельный `/cli/v1`. Каждый его профиль закрепляет origin Iori, issuer Kaname, точные `client_id` и `aud`, допустимые уровни ACR и публичные ключи проверки access token. Выдаваемая аудитория задаётся регистрацией confidential-клиента в Kaname. Портал проверяет профиль выданного токена до погашения кода, CLI проверяет токен при получении, Iori проверяет при обращении.

| Маршрут портала | Вход и исход |
|---|---|
| `POST /cli/v1/sessions` | JSON `{apiOrigin, callback, state, codeChallenge, acr?}`. Challenge использует S256. Портал проверяет, что `apiOrigin` разрешён профилем, а `acr` принадлежит его словарю. Возвращает `201 {sessionId, verificationUrl, userCode, expiresAt}`. Время — UTC RFC 3339. CLI проверяет origin `verificationUrl` перед открытием. |
| `GET /cli/v1/sessions/{sessionId}` и `POST /cli/v1/sessions/{sessionId}:approve` | Браузер проходит Kaname OAuth и явное подтверждение. Форма POST передаёт решение и одноразовый CSRF-токен своей браузерной транзакции. На согласии портал возвращает `303` только на сохранённый loopback с `code` и `state`. На отказе сессия терминально закрывается, код отсутствует. |
| `POST /cli/v1/sessions/{sessionId}:redeem` | JSON `{code, codeVerifier}`. Один успех `200 {accessToken, expiresAt}`. Проверяются approval, токен Kaname, привязка `sessionId`, verifier и срок. Погашение атомарно. Клиентский секрет хранится на сервере портала. Портальный мост использует access token и отбрасывает refresh token Kaname. По истечении access token CLI проходит новую церемонию. |

Сессия действует до 5 минут, выданный код — до 60 секунд и в пределах срока сессии. ID и коды криптографически случайны. После пяти неуспешных погашений сессия закрывается. Портал ограничивает создание сессий и даёт `429` с `Retry-After`. Ошибка формы даёт `400`, просроченный, неизвестный или непригодный code — нейтральный `404`, недоступность обязательной проверки — `503`. Успешные и ошибочные ответы сессии запрещают кэширование. Callback и страницы входа запрещают передачу referrer. Токены, callback code, verifier и CSRF исключаются из URL-журналов и диагностики. При `insufficient_user_authentication` CLI показывает допустимый ACR из challenge. Пользователь повторяет `iori auth login --acr ACR` с новой церемонией, а сохранённую мутацию продолжает по тому же намерению под той же парой субъект/клиент.

### Федеративная учётка приложения

Оператор может включить выпуск учётки workload при `iori app create`. Для этого в доверенном профиле CLI задаются портал Kaname и открытый ключ издателя целевого Kubernetes.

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

Войдите через `iori auth login` и `iori auth login --registration --acr 2` под одним пользователем. После подтверждения приложения и его первого окружения CLI создаёт учётку Kaname с именем `iori-<applicationId>` и выпускает ключ `FEDERATED` для точного `system:serviceaccount:<accountId>:<applicationId>` и одной аудитории. Приложение использует штатную пару имени Namespace и ServiceAccount. Дополнительные среды этого приложения используют ту же нативную идентичность.

CLI сохраняет ID обеих операций Kaname в журнале до опроса. После завершения выдачи он вызывает `ApplicationService.EnrollWorkloadIdentity` в Iori. Команда завершается после сохранения ID этой операции. `iori resume --intent-file PATH` продолжает под тем же пользователем с исходными ключами идемпотентности. Если Kaname явно отклонил отправку из-за допуска, после восстановления прав та же команда продолжает журнал. Если ответ Kaname пропал до получения ID, CLI сообщает неопределённый исход. Для повторной выдачи требуется подтверждение состояния этой операции. Журнал содержит публичные ID учётки и ключа, срок действия и дайджест запроса.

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
iori auth login --profile demo
iori auth login --vault --profile demo
```

Завершите оба входа под одним пользователем Kaname. Второй вход проверяет исходный JWT для одной точной аудитории OpenBao и сохраняет его отдельно в `${XDG_STATE_HOME:-$HOME/.local/state}/iori/credentials/vault/demo.token` с правами `0600`. CLI передаёт пару удостоверений только при совпадении канонического субъекта. После истечения срока повторите вход для соответствующего удостоверения. Завершите второй вход перед операциями со значениями Secret и Config и перед проверкой или выкладкой деклараций с KV-привязками. Iori API требует Vault-удостоверение для этих операций. Для обоих входов доступны `--acr` и `--no-browser`.

### CI

`IORI_TOKEN_FILE` явно выбирает файл с действующим токеном доступа Kaname. Файл передаёт механизм рабочего задания или защищённая конфигурация оператора. Для клиентских проверок D1 фиксирует профиль проверяемых access token, доверенный issuer, ключи проверки, аудиторию Iori и отображение проверенных claims на канонические ID субъекта и клиента. CLI перечитывает файл для новой попытки, проверяет этот профиль и использует `Authorization: Bearer`. Iori выполняет собственную авторитетную проверку, включая отзыв и текущее право. Токен и содержимое файла исключены из аргументов, результатов и диагностики. При заданном файле ошибка удостоверения завершает вызов. Интерактивное окно, переключение к личному профилю, запрос пароля и выбор окружения в CI отсутствуют. Смена токена для продолжения намерения сохраняет канонические ID субъекта и клиента и требует актуального права на операцию.

Один из способов наполнения файла — федерация CI с Kaname через SA `trustedSubjects[]` и обмен `jwt-bearer`. Оператор задаёт допустимые издатель, субъект и аудиторию. При обращении к значению CLI передаёт обычный JWT Kaname того же субъекта для выделенной аудитории. Iori выпускает отдельное доказательство операции, объекта и версии. Защищённый маршрут проверяет это доказательство, актуальное право Kaname и применённую ACL, затем предъявляет Vault исходный JWT. Для человека действует та же схема под его собственным удостоверением. [Федеративный обмен Kaname](https://github.com/PRO-Robotech/kaname/blob/979a77fc8f713938e019e0b34ee5e5b16e853ab3/docs/content/api/tokens.mdx#L676-L705) · [Доступ к Vault](../product/production/vault-contract.md)

Для установок с `protected-oauth` в файловом режиме укажите `IORI_VAULT_TOKEN_FILE` и `IORI_VAULT_AUDIENCE`. CLI читает действующий OAuth JWT Kaname из защищённого файла и проверяет одну точную аудиторию через ключи выбранного профиля. При отдельном человеческом OAuth-клиенте задайте `IORI_VAULT_CLIENT_ID`. Явные переменные `IORI_VAULT_*` имеют приоритет над браузерным удостоверением Vault. Основной и Vault JWT должны принадлежать одному каноническому субъекту. Для CI используйте штатную выдачу Kaname на зарегистрированную аудиторию и доставку файла средствами задания. [Профиль установки Vault](api.md#прямой-профиль-vault)

CLI передаёт второй токен при создании, обновлении и удалении Secret или Config, чтении их значений и при `ReplaceSpec` с настроенным Vault-удостоверением. Для `ValidateSpec` достаточно основного токена, если клиент полностью распознал и проверил декларацию и ни у одного компонента нет привязок. При наличии привязок, неизвестных полей или непроверенной схемы клиент сохраняет проверку второго удостоверения. Это включает проверку KV-привязок в `deploy`, `resume`, `rollback` и `promote`. Метаданные, статус и чтение операции используют основной токен. [Штатная авторизация CLI](../../cmd/iori/vault_credential.go)

В консоли `admin` при создании, обновлении и удалении Secret или Config клиент может продолжить тот же запрос после временного сбоя в пределах 115 секунд. Перед каждой попыткой он заново проверяет владельца, удостоверение и параметры сохранённой операции. Для создания и обновления он также сверяет исходный файл и HMAC входных значений. При удалении повторяет DELETE без тела с исходными идентификатором объекта, `expectedVersion` и ключом идемпотентности. Изменение данных или отзыв права останавливают запись. После выхода из временной консоли её файлы удаляются. Во внешнем CLI для продолжения используйте `resume --intent-file` с исходным файлом.

При выполнении команд выдачи, проверки и отзыва прав приложения CLI сверяет операции регистрации, действующую федерацию workload, окружение и метаданные объекта. При ответе HTTP 429 с причиной RATE_LIMITED клиент ждёт указанный сервером интервал Retry-After и повторяет только этот GET. Если интервал отсутствует, некорректен или превышает остаток времени чтения, CLI возвращает ошибку. При чтении квитанции федерации и её текущего состояния допустим также повтор после HTTP 503 с причиной DEPENDENCY_UNAVAILABLE.

Обе причины делят общий предел в два повтора на GET с минимальными задержками 200 и 600 мс. Ответ Iori должен содержать retryable=true и nextAction=retry_same_request. Перед каждым запросом CLI заново проверяет пользователя и идентификатор OAuth-клиента. Повторы чтения не распространяются на операции выдачи и отзыва прав в Kaname.

После принятия запроса `workload grant` подтверждение занимает до 60 секунд в пределах срока входа. При задержке применения права клиент читает только исходную привязку. Успех требует статуса `ACTIVE` и отметки `materializedAt`. Если клиент сообщил ID привязки, добавьте `--binding` с этим ID к исходной команде для проверки без повторного создания.

## Работа через iori-admin-0

Консоль использует временный профиль установки. Оператор площадки открывает её в `prt-iori/iori-admin-0`. Он же обеспечивает маршрут от браузера к локальному порту callback. Пользователь получает доступ к открытому терминалу и входит своим аккаунтом Kaname. Kubernetes-удостоверение и команды `kubectl` остаются у оператора. Команды Iori выполняются непосредственно в Pod. [Настройки Pod и TLS-имена](../../deploy/iori/README.md#пользовательская-консоль-в-iori-admin-0)

Браузер открывает четыре адреса из установленных профилей. Три разных HTTPS-имени Iori обслуживают API, вход registration и вход Vault на `443`. В Kind имя издателя Kaname — `kaname.prt-kaname.svc.cluster.local` на `9096`. В TLS эти имена используются как SNI на `prt-envoy/public-gw`, а адрес сервиса `prt-envoy/public-gw-envoy` служит сетевой точкой входа. Пользователь доверяет CA площадки и открывает исходные DNS-имена из ссылок, которые печатает CLI. Для Kind доступ браузера к Envoy готовит оператор по [инструкции проверки шлюза](../../deploy/kind-mvp/prerequisites/README.md#приёмка-после-последнего-helm-install).

### Регистрация и вход

В профиле Kind группа операторов может открыть локальный канал только к `iori-admin-0`. Ей достаточно `get` этого Pod и `get/create` для `pods/portforward`. Консоль слушает только loopback внутри Pod. Для входа используйте клиент `iori` из того же пакета. Откройте два локальных порта на доверенной машине пользователя и ограничьте доступ к ним на время сеанса.

```bash
kubectl -n prt-iori port-forward --address 127.0.0.1 pod/iori-admin-0 17240:17240 48123:48123
```

В другом терминале зарегистрируйте пользователя, подтвердите почту и отдельным подключением запустите его консоль.

```bash
iori admin attach --port 17240 register --email USER_EMAIL
iori admin attach --port 17240 console
```

Для приёмки на изолированном Kind с Mailpit выберите отдельный режим регистрации.

```bash
iori admin attach --port 17240 register --test-mailbox
```

Введите пароль в терминале. Pod `admin` выберет новый случайный адрес в домене `kaname-helm.test`, зарегистрирует пользователя через публичный вход Kaname и дождётся письма по HTTPS. Он проверит отправителя и единственного адресата, затем предъявит код обычному обработчику подтверждения. После успеха команда покажет адрес для входа. Выбрать адрес в этом режиме или читать другие письма из консоли нельзя. Канал в Mailpit из рабочей станции открывать не требуется.

Клиент скрывает терминальный ввод. Пароль и код подтверждения передаются по защищённому каналу в процесс регистрации. Kaname создаёт личный Account и Project `default`. В один момент доступен один сеанс. Команда `exit`, разрыв подключения или лимит в 30 минут завершают процесс и удаляют его временный каталог. Порт `48123` нужен браузеру для возврата в консоль после входа.

Для первого входа откройте [страницу Kaname](https://kaname.prt-kaname.svc.cluster.local:9096/login) и войдите с подтверждённым адресом. Выберите «Подключить приложение», настройте аутентификатор, введите шесть цифр и сохраните резервные коды. Все три портала требуют ACR 2 или выше. Если прежняя сессия браузера осталась на уровне 1, повысьте уровень в Kaname и запустите команду входа заново.

Дальше вводите команды в приглашении `iori>` без префикса `iori`. Консоль принимает команды по одной строке. `help` перечисляет доступные команды. Для каждого входа откройте показанный HTTPS URL в браузере, проверьте аккаунт, назначение и код подтверждения, затем подтвердите сеанс на странице портала. Браузер автоматически доставит callback CLI через подготовленный канал. Выполните оба входа под одним пользователем.

```text
help
auth login --acr 2 --no-browser --callback-port 48123
auth login --registration --acr 2 --no-browser --callback-port 48123
```

### Первый Project, App и Environment

`project list` возвращает доступные Project в массиве `projects` с `projectId`, `name`, `accountId` и `accountName`. Найдите `default` в своём личном Account и вставьте его `projectId` в оба параметра следующей команды. `--confirm` подтверждает выбор именно этого Project. Канаме проверяет допуск владельца или администратора на выбранной области.

```text
project list
project grant --project PROJECT_ID --confirm PROJECT_ID
app create --project PROJECT_ID --name web --env-name staging --reserve-only --intent-file first-app.intent.json
```

Первая выдача назначает `iam.project.view` только читателю регистрации и установленному контроллеру. Успешный JSON `project grant` содержит `grants[]` с `operationId` Kaname, `bindingId`, `projectId`, `roleId`, `subjectId` и `targets[]` с отдельными `type` и `id`. Сверьте Project и оба установленных ServiceAccount. ID контроллера также понадобится для `env assign`. Повтор **той же** команды в текущей консоли проверяет уже принятую операцию или читает подтверждённую выдачу по `bindingId`. Квитанция фиксирует принятую выдачу. Фактическое право появляется после её материализации. Если после отправки отсутствуют и ID операции, и ID выдачи, проверьте точную выдачу в Kaname перед новой попыткой. [Роли регистрации и контроллера](../../deploy/kaname/README.md#выдачи)

Возьмите `RESERVATION_OPERATION_ID` из `.operation.id` квитанции `app create`. Проверьте адрес в `.operation.response.application` и `.operation.response.initialEnvironment`. Из этих объектов возьмите `applicationId` и `environmentId`. Вторая команда `project grant` сверяет эту серверную квитанцию с текущим пользователем, Account и выбранным Project. Она выдаёт `iori.operator` исходному пользователю на эти App и Env, `iori.controller` установленному контроллеру только на этот Env, а `iori.image_user` и `iori.image_publisher` этому же пользователю только на этот App. Права на репозиторий начинают действовать после регистрации приложения.

```text
project grant --project PROJECT_ID --confirm PROJECT_ID --reservation RESERVATION_OPERATION_ID
resume --intent-file first-app.intent.json
env assign --env ENVIRONMENT_ID --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --intent-file first-assignment.intent.json
```

`resume` регистрирует App и Env в Kaname с регистрационным токеном текущего пользователя, подтверждает их в Iori основным токеном и продолжает настроенную федерацию workload. Сверьте `.operation.id`, точный `.operation.response.address` и `result` со значением `confirmed` или `already_confirmed`. Квитанция назначения возвращает `generation` и `result=requested`. Контроллер обрабатывает назначение и готовит барьер. По квитанции назначения можно подтвердить принятие запроса, а состояние ревизии проверяется отдельно. При неоднозначном ответе повторите `resume --intent-file PATH` с исходным журналом в том же сеансе. При истечении удостоверений пройдите вход снова тем же пользователем и теми же OAuth-клиентами. Для чтения известной операции Iori используйте `operation get --id OPERATION_ID`.

Если во время регистрации связь оборвалась, сохраните текущий сеанс и исходный журнал. В диагностике `stage=application` или `stage=environment` указывает ресурс. Фаза `register-*` относится к Kaname, `confirm-*` — к подтверждению в Iori. При `retry=true` повторите `resume` по тому же файлу. CLI сверит исходную резервацию, адрес и пользователя. Если фаза `register` прервалась до получения версии, Kaname получит точный повтор для того же дочернего ресурса и заново проверит права. При подтверждении в Iori используются сохранённая версия Kaname и тот же ключ. При `retry=false` разберите причину до повторной операции. Не повторяйте выпуск удостоверения workload, если результат его создания неизвестен. ID резервации и ID подтверждения различаются. Для проверки результата регистрации нужен ID подтверждения.

Если после подтверждения окружения не удалось подключить учётную запись приложения, CLI сообщает этап `stage=workload`. Фаза с префиксом `federate-` относится к выдаче или проверке учётной записи и ключа в Kaname. Если Kaname принял запрос и ID операции неизвестен, сначала требуется его восстановление. Фаза `enroll-` относится к записи федерации в Iori. При `retry=true` повторите `resume` с тем же файлом намерения. Журнал сохраняет прежние подтверждения, привязку к пользователю и ключ идемпотентности. CLI выводит итоговую квитанцию окружения после успешной записи федерации.

### Второе окружение

При создании второго Environment укажите в выдаче родительское приложение. Квитанция операции должна принадлежать вошедшему пользователю в том же Account и Project. На новое окружение выдаются только `iori.operator` пользователю и `iori.controller` контроллеру. Права на образы относятся к общему приложению.

```text
env create --app APP_ID --name production --reserve-only --intent-file second-env.intent.json
project grant --project PROJECT_ID --confirm PROJECT_ID --reservation SECOND_ENV_OPERATION_ID --app APP_ID
resume --intent-file second-env.intent.json
env assign --env SECOND_ENV_ID --controller CONTROLLER_SUBJECT_ID --expected-generation 0 --intent-file second-assignment.intent.json
```

### Публикация готового образа

В профиле с подключённым внешним издателем войдите в основной портал с ACR 2 или выше. Используйте исходную ссылку на одиночный манифест Linux/amd64 из закреплённого реестра поставки. Введите команду после подтверждения регистрации приложения.

```text
image import --app APP_ID --source REGISTRY:PORT/iori/imports/NAME@sha256:DIGEST
```

Каждый запрос проверяет право `publishImageRepository` на App. Внешний издатель вычисляет репозиторий по подтверждённому адресу, сохраняет digest, подписывает образ и проверяет результат в Zot. В команду передаются только исходная ссылка и ID приложения. Токен реестра и закрытый ключ подписи доступны исключительно в задании издателя.

Консоль ждёт до четырёх минут. При HTTP 503 по проверенному TLS-соединению она повторяет тот же запрос с тем же ID приложения и исходным digest. Допускается до трёх повторов с интервалом в секунду в пределах общего срока. Ответ 202 сохраняет остаток попыток. При потере ответа повторите ту же команду. Только подтверждённый ответ содержит `image` со ссылкой вида `zot.prt-zot.svc.cluster.local:5000/iori/apps/ACCOUNT_ID--APP_ID@sha256:DIGEST`. Используйте её в описании компонента. Проверка `useImageRepository` при записи спецификации независима от разрешения публикации.

### Доступ приложения к одному Secret или Config

Сначала зарегистрируйте приложение и сохраните журнал его операции в этом сеансе. Запишите ресурс через `secret create` или `config create`, затем выполните `confirm-registration` с ID исходной операции. Для выдачи используйте основной и регистрационный входы с ACR 2. В каждой команде укажите один зарегистрированный объект.

```text
workload grant --app-intent first-app.intent.json --env ENV_ID --secret SECRET_ID
workload grant --app-intent first-app.intent.json --env ENV_ID --config CONFIG_ID
```

Консоль запрашивает текущую привязку по квитанции Iori, сверяет ServiceAccount, выдачу и срок федеративного ключа в Kaname. Получатель определяется по регистрации приложения. Установочная роль `iori.workload_use` допускает использование на точной цели. Версию и ключ данных задаёт декларация компонента. Право человека писать спецификацию и использовать указанный ресурс проверяется отдельно.

Чтобы перепроверить существующую выдачу, передайте известный ID. Для отзыва укажите тот же объект и ID привязки. Выполняйте отзыв, пока исходная регистрация действует и файл операции доступен в сеансе. После истечения или замены удостоверения потребуется проверка и отзыв через Kaname.

```text
workload grant --app-intent first-app.intent.json --env ENV_ID --secret SECRET_ID --binding BINDING_ID
workload revoke --app-intent first-app.intent.json --env ENV_ID --secret SECRET_ID --binding BINDING_ID
```

### Файлы, Vault, деплой и управление ревизиями

Введите `put spec.yaml`, вставьте один YAML-документ декларации и завершите точкой на отдельной строке. Консоль читает ввод в память со скрытым эхом в Linux TTY, затем сохраняет новый файл с ограниченными правами в каталоге сеанса. Для команды Iori укажите относительный путь `spec.yaml`. Для JSON используйте имя с расширением `.json`. Таким способом можно передать отдельный `target.yaml` для продвижения и защищённый `values.json` для операций Vault.

Для защищённых операций Vault выполните отдельный вход тем же пользователем и подтвердите другой портал в браузере. При необходимости используйте его в той же консоли вместе с основным и регистрационным входами. Сохранённые удостоверения относятся к разным аудиториям. [Команды Secret и Config](#vault-и-чтение-метаданных)

```text
auth login --vault --acr 2 --no-browser --callback-port 48123
spec validate --env ENVIRONMENT_ID --spec spec.yaml
deploy --env ENVIRONMENT_ID --spec spec.yaml --wait --intent-file first-deploy.intent.json
status --env ENVIRONMENT_ID --revision REVISION
```

Используйте разрешённый неизменяемый digest образа и правильный целевой Env. `deploy` возвращает `.operation.id` и `revision`, а `--wait` проверяет `result=ready` именно для этой ревизии. При потере ответа используйте `resume --intent-file first-deploy.intent.json --wait`. Для отката выберите нужную запись `spec history` и проверьте её через `spec show`. Откат сохраняет новую ревизию по истории. Для продвижения исходная ревизия должна иметь `ready`, а целевой Env должен быть зарегистрирован, назначен и доступен этому пользователю. Подготовьте его полную декларацию с согласованными компонентами и неизменяемыми digest.

```text
spec history --env ENVIRONMENT_ID
spec show --env ENVIRONMENT_ID --revision PREVIOUS_REVISION
rollback --env ENVIRONMENT_ID --to PREVIOUS_REVISION --wait --intent-file rollback.intent.json
promote --from-env SOURCE_ENV_ID --revision READY_REVISION --env TARGET_ENV_ID --spec target.yaml --wait --intent-file promote.intent.json
```

Для просмотра событий окружения используйте основной вход пользователя с правом `readAudit` на этом Env. События содержат время, действие, результат и идентификаторы для сверки с операциями. При наличии `nextPageToken` подставьте его в следующий запрос к тому же окружению.

```text
audit list --env ENVIRONMENT_ID --page-size 20
audit list --env ENVIRONMENT_ID --page-size 20 --page-token NEXT_PAGE_TOKEN
```

Закончив работу, введите `exit`. Консоль удаляет временный профиль, удостоверения, переданные файлы и журналы этой сессии. Сохраните нужные публичные ID и номера ревизий заранее. Оператор завершает локальный канал callback. Браузерную сессию завершайте в Kaname по правилам площадки.

## Команды и запросы

Для собственных методов Iori к путям в таблице добавляется `/iori/v1`. Общий `OperationService.Get` доступен на корневом пути `/operations/{id}` того же origin. Обычные вызовы несут Bearer Kaname. Мутации создания и записи несут `Idempotency-Key` из записи намерения. Файл `--spec` принимает UTF-8 JSON или один YAML-документ с расширением `.yaml` или `.yml`. YAML преобразуется в ту же декларацию, что JSON. Якоря, псевдонимы, явные теги и повтор ключей отклоняются. Записывайте `schemaVersion` и логические версии как строки в кавычках. Файл `--values-file` принимает UTF-8 JSON. Неизвестные и дублированные поля отклоняются. Версии и ревизии на HTTP передаются каноническими десятичными строками.

| Команда | Запрос и результат |
|---|---|
| `iori app list --project ID` | `GET /applications?projectId=ID`. Возвращает разрешённую страницу `ListApplicationsResponse`. `--page-size N` передаёт `pageSize`, `--page-token TOKEN` — `pageToken`. Отсутствие `nextPageToken` завершает список. |
| `iori env list --app ID` | `GET /environments?applicationId=ID`. Возвращает разрешённую страницу `ListEnvironmentsResponse`. `--page-size N` передаёт `pageSize`, `--page-token TOKEN` — `pageToken`. Отсутствие `nextPageToken` завершает список. |
| `iori app create --project ID --name NAME --env-name NAME` | `POST /applications` с `projectId`, `name`, `initialEnvironmentName`. В `ApplicationReservationReceipt` доступны `.application.applicationId` и `.initialEnvironment.environmentId`. Квитанция фиксирует резервирование. Провижионер отдельно регистрирует эти ID в Kaname и подтверждает их в Iori. |
| `iori env create --app ID --name NAME` | `POST /environments` с `applicationId`, `name`. В `EnvironmentReservationReceipt` находится `.environment.environmentId`. Регистрация этого Environment проверяется отдельно. |
| `iori config create --env ID --name NAME --values-file FILE` | `POST /configs` с `environmentId`, `name` и полным объектом `values` из файла. Квитанция возвращает точные ID, версию и регистрационное состояние Config. |
| `iori secret create --env ID --name NAME --values-file FILE` | `POST /secrets` с теми же полями отдельного Secret. Значения идут в Vault. Квитанция содержит метаданные и имена ключей. |
| `iori spec validate --env ID --spec FILE` | `POST /environments/{environment_id}:validateSpec`. Тело — непосредственно `ApplicationSpec` из файла. Ответ `ValidateSpecReply` показывает нормализованную декларацию и версию правил этой проверки. Записи и квитанции здесь отсутствуют. |
| `iori spec history --env ID` | `GET /environments/{environment_id}/specRevisions` с правом чтения истории. Через `--page-size N` и `--page-token TOKEN` передаются `pageSize` и `pageToken`. Каждая запись содержит ревизию, время и digest декларации. |
| `iori audit list --env ID` | `GET /environments/{environment_id}/auditEvents` с правом `readAudit`. Возвращает `auditEvents` и при наличии продолжения `nextPageToken`. Через `--page-size N` и `--page-token TOKEN` передаются `pageSize` и `pageToken`. |
| `iori spec show --env ID --revision N` | `GET /environments/{environment_id}/specRevisions/{revision}` возвращает историческую декларацию и отпечатки без значений Vault. |
| `iori deploy --env ID --spec FILE [--wait --timeout 10m] [--intent-file PATH] [--write-precondition-file PATH]` | По умолчанию сначала `GET /environments/{environment_id}` с чтением канонической цели и `writePrecondition` из одного снимка. Затем `POST /environments/{environment_id}:replaceSpec` с полным телом `{"writePrecondition": "…", "spec": {…}}`. Результат `saved` или `already_current` возвращает ревизию в `ReplaceSpecReceipt`. `--wait` проверяет эту числовую ревизию. |
| `iori status --env ID [--revision N] [--watch --timeout 10m]` | `GET /environments/{environment_id}/status` для текущей декларации. `--revision N` передаёт `?revision=N`. `--watch` закрепляет переданный номер либо номер из первого успешного ответа, затем опрашивает только его. |
| `iori operation get --id ID` | `GET /operations/{id}` на том же origin. Восстанавливает типизированную квитанцию для допущенного владельца операции. |
| `iori resume --intent-file PATH [--wait --timeout 10m]` | Восстанавливает исходную цель, операцию и ключ. При известном ID читает `GET /operations/{id}`. При неопределённом результате и доступном исходном запросе повторяет тот же метод с тем же ключом и входом. Если намерение связано со `spec`, `--wait` берёт только ревизию из восстановленной квитанции. |
| `iori rollback --env ID --to N [--wait --timeout 10m] [--intent-file PATH]` | Читает `GET /environments/{environment_id}/specRevisions/{revision}` для N и `GET /environments/{environment_id}` для текущей базы. Клиент собирает декларацию по правилу возврата и сохраняет её через тот же `:replaceSpec`. |
| `iori promote --from-env SRC --revision R --env DST --spec FILE [--wait --timeout 10m] [--intent-file PATH]` | Читает декларацию `.../specRevisions/{R}` и статус `.../status?revision=R` для источника. Нужен `ready` именно для R в момент проверки. Для двух разных окружений сверяет одинаковый набор долгоживущих `componentId`, виды и неизменяемые digest. Полная декларация назначения проходит обычный `:replaceSpec` со своей базой. |

Продвижение опирается на проверенный снимок источника. До первой отправки CLI фиксирует origin, ID и ревизию источника, подтверждённое поколение, `evaluatedAt`, `lastObservation.observedAt` и `lastObservation.reportOperationId`, а также сопоставленные `componentId`, виды и digest. Снимок связан с целью, точным телом записи и её ключом. Источник может измениться после проверки. Повтор того же намерения использует тот же подтверждённый снимок и может впервые зафиксировать запись назначения, если исходная отправка до сервера не дошла. Iori снова проверяет актуальный допуск и предпосылку назначения. Новый `promote` требует нового чтения источника. В квитанции `ReplaceSpec` и в статусе остаются факты назначения. Подтверждение источника хранится в записи намерения CLI. Для Job отдельно проверяются полная декларация назначения и её `runKey`.

Правило автоматического `rollback` версии `1` берёт все `web` и `worker` из выбранной исторической декларации и все Job из закреплённой текущей декларации. Полученный список сортируется по `componentId`. CLI прекращает сборку до создания записи намерения и отправки `ReplaceSpec`, если ID долгоживущего компонента совпал с ID текущего Job, итоговый список пуст либо превышает 32 компонента. Локальный отказ даёт код `2` и конкретный ID конфликта или размер набора. Для такого случая владелец готовит явную полную декларацию, сохраняет допустимые текущие Job и запускает обычный `deploy` со свежей предпосылкой. Исторические Job, автоматическое переименование и удаление текущего Job при сборке отсутствуют. При `resume` используется сохранённая версия правила и обе закреплённые ревизии.

### Предпосылка для CI с одним `writeSpec`

`--write-precondition-file PATH` задаёт разрешённый снимок, переданный доверенным читателем. CLI использует его для `:replaceSpec` без собственного чтения `GetEnvironment`. Снимок содержит точный HTTPS origin Iori, `environmentId` и выданное сервером непрозрачное `writePrecondition`. Читатель получает адрес и предпосылку одной операцией чтения и передаёт их по доверенному каналу. Цель, origin и наличие токена проверяются локально перед записью. Iori сам проверяет субъект CI, точное `writeSpec`, область токена и CAS. Для `--wait` CI требуется отдельное `readRevisionStatus` на окружении.

```json
{
  "apiOrigin": "https://iori.example.org",
  "environmentId": "ien-0123456789abcdefg",
  "writePrecondition": "opaque_from_authorized_reader"
}
```

Конфликт `SPEC_CONFLICT` завершает исходное намерение отказом. Разрешённый читатель перечитывает окружение, сравнивает изменения и после согласования передаёт новую базу. Запись происходит как новое намерение с новым ключом. Совпадение текста локального файла с текущей декларацией при устаревшей предпосылке не даёт обход CAS. [Предпосылка и повторы](../product/production/api-contract.md)

### Журналы окружения

Команды выполняют один авторизованный GET к API профиля Iori и печатают одну JSON-страницу.

| Команда | Запрос |
|---|---|
| `iori logs ingress --env ID` | `GET /iori/v1/environments/{id}/ingressLogs` |
| `iori logs build --env ID` | `GET /iori/v1/environments/{id}/buildLogs` |
| `iori logs app --env ID` | `GET /iori/v1/environments/{id}/applicationLogs` |
| `iori logs db --env ID --database NAME` | `GET /iori/v1/environments/{id}/databaseLogs` с обязательным параметром `database` |

По умолчанию `--since 5m` читает последние пять минут. Задайте положительную длительность до `15m` или обе явные границы `--start` и `--end` в целых Unix-секундах. Конец интервала исключён, длина интервала ограничена 15 минутами. Относительный интервал заканчивается ближайшей прошедшей границей секунды, дробная длительность округляется вверх до целой секунды. Все команды передают `start`, `end` и `limit`. `--limit` принимает от 1 до 100, по умолчанию 100. `--database` доступен только у `logs db`.

JSON содержит `start`, `end`, `limit` и массив `events`. У `ingress` поля события `timestamp`, `method`, `status`, `durationMs`, `bytesReceived` и `bytesSent`. У `build`, `app` и `db` поля `timestamp`, `podName`, `container`, `stream` и `message`. Пустая страница содержит `"events":[]`.

### Vault и чтение метаданных

`--values-file` указывает обычный файл владельца процесса с правами `0400` или `0600`. Он содержит один непустой объект `map<string,string>`. Карта целиком образует одну версию. Пустая строка допустима как значение конкретного ключа. Имена ключей берутся из допустимой схемы, служебный префикс `_iori_operation_` зарезервирован. Значения из файла не попадают в декларацию, stdout, журналы и записи намерений. Успех `create` выдаёт точный ID, версию и имена ключей. При опущенном `--name` сервер использует ID как имя. Пока состояние `pending`, использовать объект в новой декларации нельзя. После регистрации автор с отдельным правом использования задаёт привязку собственного Environment вида `{kind, envName, ref: {id, version}, key}`. Для обычной переменной применяется `kind=config`, для секрета — `kind=secret`. `version` выбирается из квитанции либо разрешённых метаданных. Включение другой версии делается новой декларацией. Владелец рантайма готовит профиль доступа из принятой декларации, а контроллер передаёт в Deployment параметры Injector и ссылку на заранее подготовленный ServiceAccount. [Vault CRUD и применение](../product/production/vault-contract.md)

| Команда для существующего объекта | Запрос и граница выдачи |
|---|---|
| `iori config list --env ID` и `iori secret list --env ID` | `GET /configs?environmentId=ID` либо `GET /secrets?environmentId=ID`. Родительская проверка списка и решения по каждому объекту определяют выдачу метаданных. |
| `iori config get --config ID` и `iori secret get --secret ID` | `GET /configs/{config_id}` либо `GET /secrets/{secret_id}` по точному праву. Возвращаются метаданные и имена ключей. |
| `iori config get --config ID --include-values --out-file PATH` | `GET /configs/{config_id}?includeValues=true`. Требуются `readConfig`, отдельное точное `readConfigValues` и полномочие этого актора на чтение версии в Vault. Сервер выбирает текущую версию, повторно проверяет доступ и актуальность этой версии перед выдачей. CLI помещает карту только в указанный защищённый файл. Новый вызов после обновления может прочитать уже следующую версию. |
| `iori secret read --secret ID --version N --out-file PATH` | `POST /secrets/{secret_id}:readValue` с `{"version":"N"}`. Требуются точное `readSecretValue` и полномочие того же актора на эту версию в Vault. Метод читает значения указанной версии и метаданные. Idempotency-Key для этого чтения отсутствует. |
| `iori config update --config ID --expected-version N --values-file FILE` и `iori secret update --secret ID --expected-version N --values-file FILE` | `PATCH /configs/{config_id}` либо `PATCH /secrets/{secret_id}` с `expectedVersion` и полным `values`. Номер задаётся явно. Квитанция сообщает новую зафиксированную версию. |
| `iori config delete --config ID --expected-version N` и `iori secret delete --secret ID --expected-version N` | `DELETE /configs/{config_id}?expectedVersion=N` либо `DELETE /secrets/{secret_id}?expectedVersion=N`. Опирается на точную версию и сохранённый ключ. Удерживающее использование даёт `VAULT_ITEM_IN_USE`. |

Защищённый файл значений создаётся с правами `0600` либо эквивалентным ограничением доступа. При существующем пути CLI завершает вызов до чтения значений. При успехе stdout содержит метаданные. Полученную карту клиент выводит только в указанный файл. В профиле `protected-oauth` CLI передаёт Iori токены одного субъекта для аудиторий Iori и защищённого KV-ресурса. Iori вычисляет физический путь и параметры допуска по канонической цели и действующему праву инициатора. [Точные методы Vault](../product/production/api-contract.md#секреты-и-конфигурация-в-vault)

Для восстановления мутации Vault используйте `iori resume --intent-file PATH`. После подтверждения CLI читает сохранённый ID операции. Если ID ещё неизвестен, CLI сверяет каноническую карту из исходного файла для Create и Update и снова отправляет исходный запрос. Delete повторяется по сохранённым ID и версии. Порядок ключей и пробельное оформление JSON можно менять. Изменение значения останавливает повтор до запроса. Ключ HMAC находится в отдельном файле `.iori-intent-vault-key-v1` каталога состояния Iori и нужен вместе с журналом для восстановления. Флаг `--wait` относится к ожиданию ревизии приложения.

### Команды обслуживания

`iori admin vault-intent close` использует отдельный адрес обслуживания, mTLS и действующий токен оператора Kaname с правом `v_closevaultintent` на точном Environment. `iori admin database-qualification install` проверяет подписанный артефакт допуска перед его установкой. Параметры обеих команд перечислены в `iori admin --help`. [Закрытие намерения Vault](platform.md#закрыть-зависшее-намерение-vault) · [Установка допуска CNPG](../../deploy/database-qualification/README.md)

## Намерение и восстановление квитанции

Ключ одной мутации создаётся до первого запроса и связан с одним намерением. Запись намерения сначала атомарно фиксируется локально. `--intent-file PATH` указывает новый путь с эксклюзивным созданием. При отсутствии флага CLI сохраняет новый файл в `${XDG_STATE_HOME:-$HOME/.local/state}/iori/intents/` и сообщает путь в stderr до отправки. Владелец использует защищённый каталог и файл с правами `0600` либо эквивалентным ограничением. Существующий путь означает восстановление через `resume` или отдельное новое намерение по другому пути. CLI сериализует продолжения одного файла и атомарно обновляет только состояние того же намерения.

Запись сохраняет версию формата и кодирования запроса, origin API, канонические ID исходного субъекта и клиента Kaname, точный метод и адрес, ключ, предусловие, хеш стабильного тела и источник для его воспроизведения. Источник для `deploy` — путь к исходному `--spec`. Для `rollback` — закреплённые номера исторической и базовой ревизий и версия клиентского правила сборки. Для `promote` сохраняются подтверждённый снимок источника и ссылка на исходный целевой файл. При известном результате записываются `operation.id`, ревизия при её наличии и допустимая корреляция попытки. Сырой bearer, Vault-значения, полные HTTP-тела и ответы с чувствительными данными в запись не входят. Для сверки тела с `--values-file` применяется локальный HMAC с ключом в отдельном защищённом состоянии клиента, который исключается из артефактов CI.

| Наблюдение | Поведение `resume` |
|---|---|
| Известен `operation.id` | Выполняет авторизованный `GET /operations/{id}` на исходном origin. Сверяет тип результата и каноническую цель. Подтверждённая квитанция восстанавливает тот же ID, исход и ревизию. |
| Ответ потерян и ID операции неизвестен | Проверяет совпадение исходного origin, канонических ID субъекта и клиента, цели и отпечатка. Воспроизводит исходное тело, предусловие и `Idempotency-Key`. Для `rollback` перечитывает закреплённые историческую и базовую ревизии. Отдельные `ValidateSpec`, чтение новой базы и повторная проверка текущего статуса источника продвижения перед точным повтором отсутствуют. Версию сравнения уже принятого запроса определяет его квитанция. |
| Изменился или потерян вход, нужный для воспроизведения точного тела | Останавливается до мутации. При доступной квитанции или исходной аудитной корреляции можно доказать результат. Совпавшая текущая конфигурация сама по себе подтверждает только содержимое. Для `promote` смена текущего статуса исходного Environment не меняет сохранённый снимок и не относится к потере входа. Новую запись владелец инициирует заново с согласованной текущей базой и новым ключом. |
| Свежее право, срок удостоверения или точный объект недоступны | Возвращает тип отказа. Локальная запись сохраняется для разрешённого продолжения. Свежий токен исходной пары субъект/клиент допустим. При другом субъекте или клиенте продолжение прекращается до запроса. |
| `IDEMPOTENCY_CONFLICT` либо `SPEC_CONFLICT` | Сохраняет исходный журнал, корреляцию и тип конфликта. Изменение тела, цели либо базы требует нового намерения. |

Для `app create` и `env create` журнал сохраняет канонический ID родителя и исходные поля имён. Если ответ потерялся до получения ID, `resume` повторяет тот же POST с тем же ключом. После получения `operation.id` он сверяет сохранённые ID резерва через `GET /operations/{id}`. Имя в доступном родителе может помочь найти собственный черновик при утрате ключа. `NAME_CONFLICT` раскрывает лишь занятость имени. Для восстановления исхода важны квитанция или разрешённая корреляция принятого действия. [Квитанции и восстановление](../product/production/api-contract.md)

## Ожидание нужной ревизии

`deploy`, `rollback` и `promote` без `--wait` заканчиваются после принятой терминальной `Operation` и выводят её квитанцию. `Operation.done=true` подтверждает фиксацию изменения Iori. С `--wait` CLI опрашивает `GetRevisionStatus?revision=N` по номеру из `ReplaceSpecReceipt` и завершает успехом при `result=ready` для этой ревизии. При `already_current` используется возвращённая текущая ревизия и её фактический статус. Историческая готовность, состояние смены назначения, смешанный трафик и непогашенное снятие маршрута остаются диагностикой. Они не завершают ожидание успехом.

`status` без `--watch` делает одно чтение. При опущенном номере он показывает текущую декларацию, включая `spec_absent` с ревизией `"0"`. В режиме `--watch` CLI сначала закрепляет целевой номер. Если номер опущен и декларации ещё нет, команда выводит `spec_absent` и завершает ожидание с кодом 1. Числовое ожидание сохраняет свой номер. Более новая желаемая ревизия даёт `superseded`. Конечный отказ и подтверждённый ранее отказ с `stale / attempt_failed` завершают попытку. `stale / wait` оставляет ожидание до дедлайна либо нового факта.

Дедлайн `--wait` и `--watch` по умолчанию равен `10m`. Он исчисляется от начала опроса по монотонным часам клиента. Интервал запроса по умолчанию `2s`. `Retry-After` и ограниченный разнесённый повтор уменьшают частоту на временных отказах. Отдельный сетевой запрос ограничен оставшимся дедлайном, по умолчанию до `15s`. Таймаут и `Ctrl-C` оставляют квитанцию и URL для продолжения. Они прекращают локальное ожидание. Записи в Iori и работа внешнего контроллера продолжаются по своим контрактам. [Проекция статуса и фактические маршруты](../product/production/api-contract.md#операции-контроллера-и-оператора)

Перед успехом `--wait`, `--watch` и первичной проверкой источника для `promote` CLI дополнительно проверяет остаток свежести `freshUntil − evaluatedAt − RTT` по одному согласованному ответу для нужной ревизии. Он отсчитывается от получения ответа по монотонным часам. При исчерпанном остатке клиент запрашивает новый факт в пределах дедлайна команды. У нового `promote` снимок фиксируется в пределах этого остатка. `resume` продолжает прежнее намерение по уже сохранённому снимку. Одноразовый `status` показывает полученный серверный снимок и время оценки. [Та же граница в портале](../product/production/release-design.md#передача-проверки-ревизии)

### Выход и потоки

stdout содержит результат команды, stderr — ход работы, диагностические причины, безопасные идентификаторы и путь записи намерения. В `--output json` stdout содержит один JSON-документ. `app list`, `env list`, `spec history`, `spec show` и `status` выдают соответствующий серверный ответ. `operation get` и мутации выдают `{"operation":…}`. Для записи декларации добавляется `"revision"`, равная `.operation.response.revision`. При полученном результате ожидания добавляется `"status"`. Для чтения статуса `--watch` выдаёт итоговый доступный факт один раз, а промежуточные изменения показывает в stderr. Если запись принята, а последующее чтение закрыто, квитанция остаётся доступной в stdout и исход ожидания отражается кодом выхода. Корреляция берётся из `X-Request-Id` и `operation.id`. Неподтверждённый результат запроса не оформляется квитанцией.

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

1. Команда CI собирает и публикует артефакт вне Iori. В `spec.json` используется неизменяемая OCI-ссылка `registry/repository@sha256:…`. Окружение находится по ID. Для нового приложения `app create` резервирует сразу App и первое Env. Внешний клиент заканчивает подтверждение регистрации, а оператор обеспечивает назначения и полномочия. Запросы к существующим окружениям используют их канонические ID.
2. Автор создаёт нужные Vault-объекты в том же Environment и после регистрации закрепляет их точные версии и ключи в `spec.json`. `spec validate` проверяет форму декларации и доступность зависимостей для этой попытки. `deploy` берёт актуальную предпосылку либо переданный снимок и фиксирует намерение. Контроллер читает принятую декларацию, проходит барьер и подтверждает эффект в рантайме.
3. Клиент читает именно эту ревизию. При потере HTTP-ответа `resume` восстанавливает квитанцию и продолжает ожидание нужной ревизии. При отказе автор передаёт оператору окружение, ревизию, назначение, время и корреляцию в доступной ему области. Версию, фактически обслуживающую трафик, CLI показывает отдельно из наблюдений.
4. `rollback` берёт настройки долгоживущих компонентов из доступной выбранной ревизии и сохраняет определения и ключи Job из текущей декларации. Изменение проходит текущую валидацию, ссылки и CAS целевого окружения. `saved` даёт новую ревизию, `already_current` возвращает текущую. `--wait` проверяет возвращённую ревизию. Данные БД восстанавливает их внешний владелец.
5. При `promote` источник подтверждается для закреплённой ревизии R. Пока статус источника не даёт `ready` для R, команда сообщает доступный исход и сохраняет целевое окружение. Для назначения используется отдельная полная декларация с теми же проверенными digest и собственными разрешёнными привязками, предпосылкой и ключом. Сохранение и готовность назначения подтверждаются отдельно.

Для примера `intent_file` указывает на новый путь в защищённом каталоге состояния вне репозитория.

```sh
iori env list --app "$application_id" --output json
iori spec validate --env "$staging_id" --spec spec.json
iori deploy --env "$staging_id" --spec spec.json --intent-file "$intent_file" --wait
iori status --env "$staging_id" --revision 17
```

При неоднозначном ответе от `deploy` сохранённый путь передаётся в `resume`.

```sh
iori resume --intent-file "$intent_file" --wait --timeout 10m
```

Приёмка CLI проверяет стыки с OCI-реестром, Kaname, Vault и чтением нужной ревизии. Для пар используются потеря ответа до и после фиксации, конфликт базы, отказ чтения после квитанции, смена назначения, замещение, таймаут, отсутствие вывода значения и невозможность продолжить намерение под другой идентичностью. Сборка бинарника, мост портала и живой прогон E1–E4 относятся к будущей поставке. [Матрица приёмки](../product/production/quality.md)
