# Каталог Iori для Kaname

[`iori.iam.yaml`](iori.iam.yaml) — документ доставки модуля `iori` редакции 12.
Он объявляет каталог действий и системные роли Iori. [`policy-targets.json`](policy-targets.json)
содержит публичные и приватные RPC, точные типы целей и дополнительные
проверки по [контракту API](../../docs/product/production/api-contract.md) и
[контракту интеграции](../../docs/product/production/integration-contracts.md).

Kaname обрабатывает каталог Iori, назначения и обычных OAuth-клиентов.
Профиль `iori-check` берёт допустимые пообъектные действия из активного каталога,
а виды их субъектов из модели той же публикации. Вызов проверяет текущую
регистрацию ресурса и область Account и Project перед решением IAM. Для
`readIngressLogs`, `readBuildLogs`, `readApplicationLogs` и
`readDatabaseLogs` допустим пользовательский субъект. Права выдаются
по отдельности на `iori_environment`.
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
`catalogderive.Derive` из corelib `v1.16.3` и карту политики. Затем она проверяет
OpenAPI, разбирает публикацию парсером Kaname, строит каталог и проверяет планы
решения по модели Kaname из временной копии закреплённого коммита.
Базовый прогон читает локальные файлы. Без подключения к PostgreSQL он
помечает отдельный сценарий прав на миграцию как пропущенный.

Для проверки прав задайте `IORI_PUBLICATION_POSTGRES_DSN` в окружении теста
и повторите команду. Нужна отдельная пустая тестовая база на закреплённом
PostgreSQL 16.16 с локалью `en_US.utf8`. Тест выполняет миграции Kaname,
создаёт Account и публикует модель Iori. Он проверяет права владельца,
отказ для постороннего, выдачу участнику права на одну из двух баз и отзыв.
ServiceAccount с `iori.workload_use` получает только право использования
выбранной базы. Штатные решения Kaname проверяются на PostgreSQL. Регистрация
через публичный Gateway и подтверждение Job из `admin` проверяются на стенде.
После прогона тестовая база содержит данные этого сценария.

## Идентичности регистрации

На новой установке владелец Kaname добавляет
[`iori-installation.iam.yaml`](iori-installation.iam.yaml) в каталог доставки
первого запуска. Для нативной установки это `manifests.dir` при
`manifests.required: true`. В Helm это `moduleManifests.dir` и
`moduleManifests.configMaps[].keys`. Штатный посев создаёт в аккаунте `system`
две учётные записи. У писателя `kacho-iori` ID `svad2df9535e44a824ac`. У читателя
`kacho-iori-registration-reader` ID `svadb6b252c4ed0dc58f`. Посев создаёт только
идентичности. После применения каталога доставки оператор выполняет
`kaname-migrate authority-bundle bootstrap-publication
--manifest-dir <каталог-доставки>`. Для последующих Plan/Apply каталога действий
Kaname принимает документ с типами и действиями. Раздел `roles` манифеста
доставки применяет владелец Kaname.

Участник с активной публикацией Kaname выбирает соответствующие ей доставленные
манифесты. После применения ролей он выполняет подписанный посев. Для работающей
установки владелец Kaname включает документ установки Iori в подтверждённую
доставку и сверяет наличие идентичности до настройки писателя. [Загрузка посева в Kaname](https://github.com/PRO-Robotech/kaname/blob/c6a9a0d513bb9957e395435aa65e965127b4b161/cmd/kaname/serve.go#L695-L720)

Для выпуска после применения посева владелец Kaname включает проверенную
SPIFFE-идентичность процесса регистрации в реестр с профилем `module-writer`
для `iori`. В `registration-account-writers.assignments` он указывает отдельное
назначение с `assignment_id`, фактическим `account_id` и `module: iori` для каждого
допущенного Account. На новом изолированном стенде для проверки области задайте
`retire-cluster-writer: true`. Живой прогон сверяет `fga_writer` на указанном
Account и отказ на соседнем Account. Каналы чтения API и исходные удостоверения
пользователей имеют собственные профили. [Матрица профилей](../../docs/product/production/kaname-adapter.md)

### Точная выдача читателю на Project

После самостоятельной регистрации владелец аккаунта входит с
OAuth-удостоверением для публичного IAM Kaname и получает канонический ID
своего Project. В установке с профилем `registration-reader` он назначает
читателю системную роль `iam.project.view` через штатный
`POST /iam/v1/accessBindings`. Подставьте один и тот же ID Project в якорь
и единственную цель.

```json
{
  "roleId": "rol7ad445624b1d0e9a1",
  "subjects": [{"type": "SUBJECT_TYPE_SERVICE_ACCOUNT", "id": "svadb6b252c4ed0dc58f"}],
  "scopeType": "iam.project",
  "scopeId": "PROJECT_ID",
  "target": {"resources": {"resources": [{"type": "iam.project", "id": "PROJECT_ID"}]}}
}
```

Дождитесь успешной операции через `GET /operations/{id}` и подтверждения
`CheckRegistration` в этом Project. Для отзыва используйте возвращённый ID
выдачи в `POST /iam/v1/accessBindings/{id}:revoke` и дождитесь завершения
операции. Следующее чтение тем же читателем закрывается. Для выдачи и отзыва
нужен HTTPS-доступ к штатному публичному IAM Kaname. Профиль Kind для каталога
открывает `GET /iam/v1/me` и `GET /iam/v1/projects`. [Подключение mTLS читателя](../kind-mvp/prerequisites/kaname/README.md#профиль-читателя-регистрации)

### Нативная регистрация Config и Secret

После успешного Create исходный пользователь выполняет
`iori config confirm-registration --operation ID` или
`iori secret confirm-registration --operation ID` с той же учётной записью
Iori и сеансом `iori auth login --registration`. Команда читает квитанцию
Create, регистрирует объект в его Environment через
`POST /iam/v1/childRegistrations:register` и передаёт Iori точную версию Kaname.
Нужны `admin` в этом Project и `createConfig` или `createSecret` на этом
Environment. При потере ответа повторите ту же команду. По ID подтверждения
квитанцию возвращает `iori operation get --id ID`.

## Выдачи

Владелец Project создаёт привязки штатным `POST /iam/v1/accessBindings` с
`scopeType: iam.project` и `scopeId` своего Project.

| Роль | Канонический `roleId` | Субъект и элементы `target.resources.resources` |
|---|---|---|
| `iori.operator` | `role02c272c55c094e54` | Пользователь. `iori.application:APP_ID` и `iori.environment:ENV_ID`. |
| `iori.observer` | `rol3fefd7d72cd8f3a8b` | Пользователь. `iori.application:APP_ID` и `iori.environment:ENV_ID` того же приложения. |
| `iori.image_user` | `rol125f4a663a1b4206d` | Пользователь или CI. `iori.application:APP_ID`. |
| `iori.image_publisher` | `role154357b4cfd85be9` | Пользователь. `iori.application:APP_ID`. |
| `iori.workload_use` | `rol194df6dc521732ed8` | Федеративный ServiceAccount приложения. Конкретный `iori.secret:SECRET_ID` или `iori.config:CONFIG_ID`. |
| `iori.controller` | `rol862867c9af78ae1ff` | Сервисный аккаунт контроллера. `iori.environment:ENV_ID`. |

Указывайте тип и ID отдельными полями каждого элемента цели. Обе команды
подтверждения регистрации относятся к Application. Вложенные правила роли
`iori.operator` дают доступ к зарегистрированным Secret и Config внутри
выбранного Environment, включая созданные позже. Для чтения Project
контроллер получает отдельную точную выдачу `iam.project.view`, как и читатель
регистрации.

Для `iori.observer` владелец Project создаёт явную привязку к зарегистрированным
Application и одному его Environment в этом Project. Укажите пользователя в
`subjects[]` и оба объекта в `target.resources.resources`.

```json
{
  "roleId": "rol3fefd7d72cd8f3a8b",
  "subjects": [{"type": "SUBJECT_TYPE_USER", "id": "USER_ID"}],
  "scopeType": "iam.project",
  "scopeId": "PROJECT_ID",
  "target": {
    "resources": {
      "resources": [
        {"type": "iori.application", "id": "APP_ID"},
        {"type": "iori.environment", "id": "ENV_ID"}
      ]
    }
  }
}
```

На указанном Application роль даёт `readapplication` и `listenvironments`.
В списке Iori проверяет право чтения отдельно на каждом Environment.
На указанном Environment роль даёт `readenvironmentsummary`, `readassignment`,
`readrevisionstatus` и `readingresslogs`. `readenvironmentsummary` открывает
метаданные подтверждённого Environment в списке и при точечном чтении.
Текущая декларация, идентификаторы заказов базы и предпосылка записи выдаются
по `readenvironment`. История декларации, журналы workload и базы, аудит,
Secret, Config и операции записи требуют отдельных прав.

Для образа из управляемого репозитория приложения выдайте `iori.image_user`
на точный Application. Kaname проверяет `useImageRepository` для исходного
субъекта запроса. Выдача `writeSpec` на Environment и выдача для чтения
образа оформляются отдельно. Путь в реестре следует из канонического адреса
Application. Одна выдача действует во всех его окружениях, в которых у
того же субъекта есть `writeSpec`.

Для публикации готового OCI-образа команда `project grant --reservation`
по квитанции первого Application выдаёт `iori.image_publisher` инициатору
резервирования на этот Application. Перед каждой публикацией внешняя служба
проверяет `v_publishimagerepository` на `iori_application:APP_ID` для
проверенного `user:USER_ID` через `Check` с `HIGHER_CONSISTENCY`.

Для инжектора выдайте `iori.workload_use` федеративному ServiceAccount
приложения. Укажите ID его записи Kaname в `subjects[]` с типом
`SUBJECT_TYPE_SERVICE_ACCOUNT`. В `target.resources.resources` перечислите
только зарегистрированные Secret и Config, которые инжектору разрешено
подключать. Для одного Secret отправьте такую выдачу.

```json
{
  "roleId": "rol194df6dc521732ed8",
  "subjects": [{"type": "SUBJECT_TYPE_SERVICE_ACCOUNT", "id": "SERVICE_ACCOUNT_ID"}],
  "scopeType": "iam.project",
  "scopeId": "PROJECT_ID",
  "target": {"resources": {"resources": [{"type": "iori.secret", "id": "SECRET_ID"}]}}
}
```

Для Config укажите `iori.config` и ID Config. Используйте пообъектную цель
для каждой привязки. `allInScope` распространяет выдачу на все текущие и будущие
Secret и Config Project. Инжектор проверяет у ServiceAccount `v_usesecret` или
`v_useconfig` для каждого объекта. Эти действия разрешают подключение данных
к workload. Текущая модель Kaname также выводит отношения `editor` и `viewer`
на каждой указанной цели. Методы Iori проверяют отдельные действия `v_*` для
чтения значений, изменения ресурса и записи декларации. Право выдавать доступ
проверяется Kaname в области Project или Account.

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
| Писатель Kaname | Профиль `module-writer` Iori и `fga_writer` на точном Account. Регистрация использует только структурный указатель из каталога. |
| Создатель и поддержка | Для точных черновиков Application действуют `editor` сохранённого создателя и `admin` допущенной поддержки на Project. Для черновика Environment действуют `readdraft` сохранённого создателя и `supportdraft` допущенной поддержки на исходном Application. Поддержка проходит отдельные условия точечного доступа и аудита. |
| Контроллер | Отдельные `readcontrollertarget`, `reportassignmentbarrier` и `reportstatus` на конкретном Environment для ServiceAccount. Приватный список требует также `v_get` на Project. Каждый вызов проходит профиль mTLS и подходящее текущее назначение. |
| Пользователь Secret и Config | Отдельное `readsecretvalue` на Secret, отдельное `readconfigvalues` вместе с `readconfig` на Config при `includeValues=true`. Для ссылки действуют `writespec` на Environment и точное `usesecret` или `useconfig` на объекте привязки. Kaname проверяет право исходного субъекта на прикладной ресурс. |
| Заказчик базы данных | `writespec` и `requestdatabase` на точном Environment. Iori проверяет `v_requestdatabase` у исходного субъекта при добавлении новой заявки. Для сохранения ранее принятых заявок достаточно `writespec`. |
| Оператор обслуживания | `closevaultintent` на Environment и отдельное удостоверение закрытого контура для точного намерения. |

Живая приёмка D2 отдельно подтверждает Plan/Apply, действующую редакцию и digest,
материализацию выдачи и отказ на соседней цели. Для контроллерских действий
сверьте эффективный `Check` для точного ServiceAccount, пользователя и группы
при одинаковой цели. В закреплённом Kaname материализация `AccessBinding`
учитывает класс действия. Проверка `Check` также учитывает административный допуск.
Профиль контроллера получает только указанные права. Контракт Iori требует
независимой проверки типа ServiceAccount, mTLS-профиля и текущего назначения. Расхождения фактической
выдачи с матрицей проверяет владелец Kaname перед допуском D2. [Контракт адаптера](../../docs/product/production/kaname-adapter.md)
