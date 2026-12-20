# Первый вход и работа с командой через Iori CLI

Возьмите у оператора доверенный профиль Iori. Он содержит адреса Iori и Kaname, параметры браузерного входа и цепочку доверия вашей установки. Для локальной регистрации и восстановления CLI должен видеть публичный HTTPS-адрес Kaname из поля `issuer`. Браузеру также нужен доступ к порталам из профиля.

```bash
export IORI_PROFILE=work
iori profile set "$IORI_PROFILE" --trust-file ./iori-trust.json
```

Если оператор выдал адреса API и портала отдельно, добавьте к `profile set` оба параметра `--api-url` и `--portal-url`. Вместо переменной `IORI_PROFILE` можно передавать `--profile work` в каждой команде.

## Регистрация, вход и восстановление

Для нового пользователя выполните `iori auth register`. Если вас пригласили, введите тот же адрес, на который пришло приглашение. CLI запросит адрес, пароль с подтверждением и код из письма Kaname. Дождитесь сообщения `Email verified`. Kaname создаёт личный аккаунт с проектом `default`. Подтверждение живого приглашения также активирует членство в командном аккаунте.

Если регистрация прервалась после отправки пароля, продолжите с паролем и уже полученным кодом. Флаг `--resend` явно запрашивает новое письмо. Используйте актуальный код, если Kaname выпустил новый. Владелец аккаунта может заново пригласить вас, если истёк срок самого приглашения.

```bash
iori auth verify-email
iori auth verify-email --resend
```

После подтверждения войдите. Существующий пользователь начинает с этого шага. Выполните оба входа одним пользователем. Основной вход нужен для Iori, регистрационный нужен для каталога и команд, которые обращаются к Kaname.

```bash
iori auth login --acr 2
iori auth login --registration --acr 2
iori auth status
```

На первом браузерном входе подключите аутентификатор в Kaname, подтвердите его одноразовым кодом и сохраните резервные коды. Если браузер остался в сессии другого пользователя или на уровне ACR 1, откройте страницу входа Kaname, войдите нужным пользователем, подтвердите второй фактор и повторите команды CLI. Для браузера на другой машине используйте `iori auth login --no-browser --help` и настройте доступ к loopback callback.

Если вы забыли пароль, сначала запросите восстановление. Команда предлагает проверить почту при наличии такой возможности у адреса. По её выводу нельзя подтвердить доставку письма. После получения кода завершите восстановление, затем снова пройдите браузерный вход. Второй фактор продолжает действовать. Если аутентификатор недоступен, на его шаге в Kaname можно использовать сохранённый резервный код.

```bash
iori auth recover
iori auth recover --complete
iori auth login --acr 2
iori auth login --registration --acr 2
```

При обрыве после `recover --complete` проверьте вход с новым паролем. Если код уже использован или истёк и вход по-прежнему недоступен, начните новый запрос. Команды подтверждения и восстановления вводят пароль и код скрыто через терминал. Флаг `--email` удобен для адреса, который допустимо оставить в истории команд.

## Вход через установленный `iori-admin-0`

Оператор предоставляет локальный канал к Pod и порт браузерного callback. В примерах административный канал слушает `127.0.0.1:17240`, а callback слушает `127.0.0.1:48123`. Используйте CLI из комплекта той же ревизии. [Подключение к установленному CLI](cli.md#регистрация-и-вход)

```bash
iori admin attach --port 17240 auth register
iori admin attach --port 17240 auth verify-email
iori admin attach --port 17240 auth recover
iori admin attach --port 17240 auth recover --complete
```

Для регистрации выполните первую команду. Для продолжения подтверждения используйте вторую и добавьте `--resend`, если нужен новый код. Для сброса пароля используйте две команды восстановления и код из своего письма. Вводите адрес, пароль и код в скрытых подсказках. Выберите тот же локальный порт, который открыл оператор. При `HTTP 401` введите правильный пароль или начните восстановление.

Одноразовый процесс обращается к публичному issuer Kaname и использует CA установленного профиля. В Kind это `https://kaname.prt-kaname.svc.cluster.local:9096` через Envoy и прикладной шлюз Iori. После подтверждения откройте консоль и завершите оба браузерных входа с MFA. Если консоль уже открыта, выйдите из неё перед одноразовой командой.

```bash
iori admin attach --port 17240 console
```

```text
auth login --acr 2
auth login --registration --acr 2
get accounts -o name
get projects --account account/ACCOUNT_ID -o wide
context use --account account/ACCOUNT_ID --project project/PROJECT_ID
context current -o name
```

Для своего нового проекта владелец выдаёт установке права на чтение через `project grant --project project/PROJECT_ID --confirm project/PROJECT_ID`. Затем проверьте список приложений и завершите сеанс.

```text
get apps
exit
```

Подставьте точные ID из каталога. Новый сеанс начинает с установленного профиля и заново запрашивает вход. Выбор проекта и приватные файлы относятся к одной консоли.

Для отдельной проверки на установленном изолированном Kind запустите следующий сценарий из комплекта. Он проверяет HTTP 401 и штатные подсказки, успешное подтверждение известного адреса, выбор проекта для двух пользователей, закрытие одной консоли перед следующей и повторный вход первого пользователя с одноразовым резервным кодом Kaname. Сценарий выдаёт штатные права чтения проекта установленным читателю и контроллеру и заканчивается проверкой списка приложений.

```bash
python3 -B "$IORI_PACKAGE/deploy/iori/tests/accept_openbao_kind.py" \
  --context "$IORI_CONTEXT" --package "$IORI_PACKAGE" \
  --registry "$IORI_BOOTSTRAP_REGISTRY" --scenario admin-auth-context
```

Если в стенде уже есть выпущенные адреса managed HTTPS, добавьте по одному `--managed-https-route ACCOUNT/PROJECT/APP/ENV` из подтверждённых квитанций. Harness сверяет эти сертификаты с установленным комплектом.

Чтобы проверить успешный сброс пароля, отдельно пройдите `auth recover` и `auth recover --complete` с доступным почтовым ящиком и затем оба браузерных входа. Автоматический сценарий проверяет общий ответ на запрос восстановления без чтения почты.

## Выбор аккаунта и проекта

Скопируйте точные ID из каталога. У проектов из разных аккаунтов может быть одинаковое имя `default`.

```bash
iori get accounts -o name
iori get projects --account account/ACCOUNT_ID -o wide
iori context use --account account/ACCOUNT_ID --project project/PROJECT_ID
iori context current -o name
iori get apps -o name
```

Можно передать только `--project project/PROJECT_ID`. CLI сверит текущую видимость проекта в Kaname и возьмёт его точный Account ID. Для доступа к каталогу по одному аккаунту используйте `get projects --account account/ACCOUNT_ID`. Команда `context use --account account/ACCOUNT_ID` сохранит выбор аккаунта до выбора проекта.

Контекст хранит локальный выбор для `get apps` только в текущем профиле и для вошедшего пользователя. Передать другой проект на один запрос можно через `get apps --project project/PROJECT_ID`. Команда `context clear` сбрасывает сохранённый выбор. Команды записи принимают точные ID. Права по-прежнему проверяются сервером при каждом запросе.

Для операции, требующей определённого аккаунта в удостоверении, выполните `iori auth status --account account/ACCOUNT_ID`. У этой проверки свой результат, поскольку удостоверение подписывает Kaname. При `account-mismatch` войдите в соответствующую сессию Kaname и проверьте вывод снова. Если расхождение сохраняется, передайте оператору фактический и ожидаемый Account ID из диагностики.

В готовом проекте откройте приложение через `iori describe app/APP_ID`, найдите среду через `iori get envs --app app/APP_ID -o name` и проверьте её через `iori describe env/ENV_ID`. Для первого запуска в новом проекте выполните [выдачу прав установки, регистрацию App и Env и назначение контроллера](cli.md#первый-project-app-и-environment). Затем примените полную декларацию и дождитесь статуса её ревизии.

```bash
iori apply env/ENV_ID -f spec.yaml --if-empty --wait --intent-file first-deploy.json
iori status env/ENV_ID --revision REVISION
```

## Приглашение и права на ресурсы Iori

Владелец или уполномоченный редактор аккаунта приглашает коллегу. Передайте адрес в приватном файле с одной строкой и сохраните квитанцию. После `succeeded` возьмите из неё `operationId` и `result.userId`. Дождитесь `ACTIVE` в текущем членстве перед выдачей роли.

```bash
iori member invite --account account/ACCOUNT_ID --email-file ./invite-email --intent-file invite.json -o json
iori member status --operation OPERATION_ID -o json
iori get member/USER_ID --account account/ACCOUNT_ID
```

При разрыве повторите исходную команду с тем же файлом намерения. `member status` читает квитанцию принятой операции. `get member` показывает текущее членство. Для нового приглашения после истечения срока используйте новый файл намерения.

Для навигации по одному проекту выдайте `iam.project.view`. Для диагностики конкретного окружения добавьте `iori.observer` с точными App и Env. Используйте `iori.operator`, если коллеге нужны операции в этом окружении. [Проверки доступа для каждой роли](cli.md#командный-аккаунт-и-доступ-коллеги-к-проекту)

```bash
iori grant create --account account/ACCOUNT_ID --project project/PROJECT_ID \
  --user member/USER_ID --role iam.project.view --intent-file project-view.json
iori grant create --account account/ACCOUNT_ID --project project/PROJECT_ID \
  --user member/USER_ID --role iori.observer --app app/APP_ID --env env/ENV_ID \
  --intent-file observe-env.json
iori get grants --project project/PROJECT_ID -o wide
iori get grant/BINDING_ID --project project/PROJECT_ID -o wide
```

При смене роли у каждой выдачи свой ID. Создайте новую, проверьте её цель и доступ коллеги, затем отзовите прежнюю. Если прежнее право нужно закрыть сразу, сначала отзовите его и подтвердите состояние. Выдача и отзыв выполняются отдельными авторизованными операциями.

```bash
iori grant revoke grant/BINDING_ID --project project/PROJECT_ID \
  --confirm grant/BINDING_ID --intent-file revoke.json
iori get grant/BINDING_ID --project project/PROJECT_ID
```

После отзыва проверьте `REVOKED` по тому же ID и доступ в сеансе коллеги. Для отзыва `iori.operator` используйте подсказку из квитанции создания. Она добавляет точные `--account`, `--app` и `--env`. Сохраните отдельный файл намерения для каждой операции.
