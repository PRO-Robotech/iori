# Каталог Iori для Kaname

[`iori.iam.yaml`](iori.iam.yaml) — документ модуля `iori` редакции 1 для Kaname
`979a77fc8f713938e019e0b34ee5e5b16e853ab3`. [`policy-targets.json`](policy-targets.json)
содержит публичные и приватные RPC, точные типы целей и дополнительные
проверки по [контракту API](../../docs/product/production/api-contract.md) и
[контракту интеграции](../../docs/product/production/integration-contracts.md).

Kaname обрабатывает каталог Iori, назначения и обычных OAuth-клиентов.
Внешний провижионер Iori связывает эти решения IAM с политиками Vault.
Доверие к issuer и JWKS, сопоставление субъектов и управление политиками
Vault настраиваются в интеграции Iori.
[Граница интеграции](../../docs/product/production/vault-contract.md#роли-и-удостоверения)

## Локальная проверка

Из корня Iori, с локальным клоном Kaname, который содержит закреплённый коммит.

```sh
./deploy/kaname/validate.sh ../kaname
```

Команда сверяет исходные и сгенерированные protobuf-дескрипторы, вывод
`catalogderive.Derive` из corelib `v1.16.1` и карту политики. Затем она проверяет
OpenAPI, разбирает публикацию парсером Kaname, строит каталог и проверяет планы
решения по модели Kaname из временной копии закреплённого коммита. Проверка
читает локальные файлы и не требует запущенного Kaname, Vault или базы данных.

## Подготовить писателя регистрации

На новой установке владелец Kaname добавляет
[`iori-installation.iam.yaml`](iori-installation.iam.yaml) в каталог доставки
первого запуска. Для нативной установки это `manifests.dir` при
`manifests.required: true`. В Helm это `moduleManifests.dir` и
`moduleManifests.configMaps[].keys`. Штатный посев создаёт системный
ServiceAccount `kacho-iori` с детерминированным ID. После применения каталога
доставки оператор выполняет `kaname-migrator authority-bundle bootstrap-publication
--manifest-dir <каталог-доставки>`. Для последующих Plan/Apply используется
отдельный [`iori.iam.yaml`](iori.iam.yaml).

На закреплённой ревизии участник с активной опубликованной моделью пропускает
применение доставленных посевов. Для уже работающей установки владелец Kaname
предъявляет поддерживаемый путь добавления идентичности и сверяет её наличие до
настройки писателя. [Загрузка посева в Kaname](https://github.com/PRO-Robotech/kaname/blob/979a77fc8f713938e019e0b34ee5e5b16e853ab3/cmd/kaname/serve.go#L592-L642)

Для выпуска после применения посева владелец Kaname включает проверенную
SPIFFE-идентичность процесса регистрации в реестр с профилем `module-writer`
для `iori`. В `registration-account-writers.assignments` он указывает отдельное
назначение с `assignment_id`, фактическим `account_id` и `module: iori` для каждого
допущенного Account. На новом изолированном стенде для проверки области задайте
`retire-cluster-writer: true`. Живой прогон сверяет `fga_writer` на указанном
Account и отказ на соседнем Account. Каналы чтения API и исходные удостоверения
пользователей имеют собственные профили. [Чек-лист выпуска](../../docs/product/production/release-checklist.md#1-kaname-доступ-и-выбор-кандидата) · [Матрица профилей](../../docs/product/production/kaname-adapter.md)

### Первая регистрация в FULL

В сборке Kaname с поддержкой `initial_registration_scopes` дополните
установочный план точными Project и типами. Сохраните назначения других
Account и модулей. Для Helm поместите содержимое блока
`registration-account-writers` в `registrationAccountWriters`.

```yaml
registration-account-writers:
  retire-cluster-writer: true
  assignments:
    - assignment_id: iori-registration-project-scope-v1
      account_id: ACCOUNT_ID
      module: iori
      initial_registration_scopes:
        - project_id: PROJECT_ID
          resource_types:
            - iori.application
            - iori.environment
            - iori.secret
            - iori.config
  disabled: []
```

При изменении области примените новое `assignment_id` для того же Account
и модуля. Kaname заменяет прежнее назначение в одной транзакции. Пустой
`initial_registration_scopes` снимает допуск к первой регистрации и
сохраняет базовый `fga_writer` с обычной проверкой `Grant`. Перед выводом
новой схемы в работу проверьте первую регистрацию App и отдельно Env,
Secret и Config, а также отказ на соседнем Project, для типа вне списка
и после снятия области. [Семантика допуска](../../docs/product/production/kaname-adapter.md#d2-допуск-первой-регистрации-в-full)

При плановом перезапуске после смены активной публикации владелец миграций
подтверждает seed для точных ревизии и digest. Для процесса без смонтированных
манифестов доставки используйте встроенный IAM seed.

```sh
kaname-migrator authority-bundle stage-module-seed --full --publication \
  --expected-revision "$active_revision" --expected-digest "$active_digest" \
  --image-only
```

Команда использует штатный `MIGRATOR_DSN` владельца миграций. При наличии
смонтированных установочных манифестов замените `--image-only` на
`--manifest-dir` с тем же доверенным каталогом, который читает служба.
Проверьте в квитанции профиль FULL и координаты активной публикации,
затем перезапустите процесс с обычными runtime и executor LOGIN.

## Настроить чтение регистрации и решений IAM

Используйте сборку Kaname со штатным `CheckRegistration` и поддержкой
`authn.iori-project-grants`. Назначьте разные клиентские mTLS-удостоверения
вызовам `Check` и `CheckRegistration`. В следующем фрагменте Helm замените
`PROJECT_ID` и `ACCOUNT_ID` каноническими идентификаторами. Сохраните остальные
установочные записи в `moduleIdentities` и `clientIssuers`.

```yaml
authn:
  moduleIdentities:
    - "iori-check/kacho-iori=iori-check@iori-ca"
    - "iori-registration/kacho-iori=iori-registration-read@iori-ca"
  clientIssuers:
    - "iori-ca=/etc/kaname/tls/client/iori-ca.pem"
  ioriProjectGrants:
    - "iori-check/kacho-iori=PROJECT_ID/ACCOUNT_ID"
    - "iori-registration/kacho-iori=PROJECT_ID/ACCOUNT_ID"
```

Укажите путь к смонтированному центру в `clientIssuers` и включите этот центр
в клиентский trust store внутреннего gRPC-слушателя Kaname. У сертификатов
совпадают с реестром namespace, ServiceAccount и issuer. Для каждого следующего
разрешённого Project добавьте отдельную запись с его Account для каждого
вызывающего peer. Записи ограничивают служебный канал Iori. Решение `Check`
по-прежнему учитывает действующее право исходного пользователя либо ServiceAccount.

Для установки без Helm те же списки задаются в `authn.module-identities`,
`authn.client-issuers` и `authn.iori-project-grants`. В Iori закрепите
выпущенный дескриптор Kaname и профиль второго сертификата в
`runtime.kanameAuthorities.registration`. Проверку `IsRevoked` направьте через
`runtime.publicKaname.sessionRevocation` с собственным endpoint и удостоверением,
допущенным к проверке отзыва. После запуска проверьте штатный
`Check` и `CheckRegistration` на выбранном Project, отказ на соседнем Project
и взаимный отказ при использовании каждого сертификата на чужом RPC.
[Настройка API Iori](../../docs/deployment/api.md#пин-нативных-rpc-kaname)

Владелец выпуска Kaname собирает дескриптор с зависимостями из каталога `proto`
того же исходного коммита, из которого собраны сервер и мигратор.

```sh
buf build --path kaname/cloud/iam/v1/internal_iam_service.proto \
  --as-file-descriptor-set --exclude-source-info -o kaname-api.pb
sha256sum kaname-api.pb
```

Для новой базы до первой миграции владелец схемы выполняет
`kaname-migrator up --fresh-iori-history` до посева, публикации модуля Iori и
запуска Helm. Последующие init-контейнеры выполняют обычный `up`. После
переноса или восстановления базы проверка регистрации требует отдельного
подтверждения полноты истории на доступном primary.

## Выдачи

Перечисляйте точные строчные токены действий в `Role.rules` и регистрируйте
объект под его исходным Project. Например, право CI на запись декларации и
целевая часть AccessBinding в этом Project выглядят так:

```json
{"module":"iori","resources":["environment"],"verbs":["writespec"]}
```

```json
{"scopeType":"iam.project","scopeId":"PROJECT_ID","target":{"resources":{"resources":[{"type":"iori.environment","id":"ENVIRONMENT_ID"}]}}}
```

При создании AccessBinding подставьте реальные ID, идентичность CI и ID этой
роли. У модели `v_writespec` отдельный класс. Нативные `viewer` и `editor` на
Project используются для просмотра списка приложений и резервирования. Каждая
строка списка проверяется отдельно. Широкие правила Kaname с `*` по-прежнему
могут материализовать модульные права по своему явному правилу. Сопоставляйте
развёрнутые права действующих административных ролей с требуемой областью
перед живой приёмкой.

| Кому | Точные права и предикаты |
|---|---|
| Провижионер | На Application выдаются `confirmapplicationregistration` и `confirmenvironmentregistration` по требуемой команде, конкретному пользователю или ServiceAccount из проверенного профиля. Для исходного инициатора первого Environment провижионер проверяет `editor` на Project, для дополнительного — `reserveenvironment` на Application. Iori независимо проверяет исходное право при первой активации Environment и `editor` при подтверждении Application. |
| Писатель Kaname | Профиль `module-writer` Iori, `fga_writer` на точном Account и подтверждённое право `Grant` на эффекты первой записи в `FULL`. Регистрация использует структурный указатель из каталога. |
| Создатель и поддержка | Для точных черновиков Application действуют `editor` сохранённого создателя и `admin` допущенной поддержки на Project. Для черновика Environment действуют `readdraft` сохранённого создателя и `supportdraft` допущенной поддержки на исходном Application. Поддержка проходит отдельные условия точечного доступа и аудита. |
| Контроллер | Отдельные `readcontrollertarget`, `reportassignmentbarrier` и `reportstatus` на конкретном Environment для ServiceAccount. Приватный список требует также `v_get` на Project. Каждый вызов проходит профиль mTLS и подходящее текущее назначение. |
| Пользователь Secret и Config | Отдельное `readsecretvalue` на Secret, отдельное `readconfigvalues` вместе с `readconfig` на Config при `includeValues=true`. Для ссылки действуют `writespec` на Environment и точное `usesecret` или `useconfig` на объекте привязки. Kaname проверяет право исходного субъекта на прикладной ресурс. |
| Оператор обслуживания | `closevaultintent` на Environment и отдельное удостоверение закрытого контура для точного намерения. |

Живая приёмка D2 отдельно подтверждает Plan/Apply, действующую редакцию и digest,
материализацию выдачи и отказ на соседней цели. После Apply защищённые чтения
могут временно вернуть `503`, пока рабочий Kaname перечитывает опубликованный
снимок. Перед вызовами Iori дождитесь `200` от `GET /iam/v1/permissionCatalog`
с точными четырьмя типами Iori и проверьте закреплённые ревизию и digest через
`CheckRegistration`. Для контроллерских действий
сверьте эффективный `Check` для точного ServiceAccount, пользователя и группы
при одинаковой цели. В закреплённом Kaname материализация `AccessBinding`
учитывает класс действия. Проверка `Check` также учитывает административный допуск.
Профиль контроллера получает только указанные права. Контракт Iori требует
независимой проверки типа ServiceAccount, mTLS-профиля и текущего назначения. Расхождения фактической
выдачи с матрицей проверяет владелец Kaname перед допуском D2. [Контракт адаптера](../../docs/product/production/kaname-adapter.md)
