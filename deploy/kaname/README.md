# Каталог Iori для Kaname

[`iori.iam.yaml`](iori.iam.yaml) — документ модуля `iori` редакции 1 для Kaname
`979a77fc8f713938e019e0b34ee5e5b16e853ab3`. [`policy-targets.json`](policy-targets.json)
содержит публичные и приватные RPC, точные типы целей и дополнительные
проверки по [контракту API](../../docs/product/production/api-contract.md) и
[контракту интеграции](../../docs/product/production/integration-contracts.md).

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
| Писатель Kaname | Профиль `module-writer` Iori и `fga_writer` на точном Account. Регистрация использует только структурный указатель из каталога. |
| Создатель и поддержка | Для точных черновиков Application действуют `editor` сохранённого создателя и `admin` допущенной поддержки на Project. Для черновика Environment действуют `readdraft` сохранённого создателя и `supportdraft` допущенной поддержки на исходном Application. Поддержка проходит отдельные условия точечного доступа и аудита. |
| Контроллер | Отдельные `readcontrollertarget`, `reportassignmentbarrier` и `reportstatus` на конкретном Environment для ServiceAccount. Приватный список требует также `v_get` на Project. Каждый вызов проходит профиль mTLS и подходящее текущее назначение. |
| Пользователь Vault | Отдельное `readsecretvalue` на Secret, отдельное `readconfigvalues` вместе с `readconfig` на Config при `includeValues=true`. Для ссылки действуют `writespec` на Environment и точное `usesecret` или `useconfig` на объекте привязки. Решение и делегирование Vault относятся к исходному субъекту и точной версии. |
| Оператор обслуживания | `closevaultintent` на Environment и отдельное удостоверение закрытого контура для точного намерения. |

Живая приёмка D2 отдельно подтверждает Plan/Apply, действующую редакцию и digest,
материализацию выдачи и отказ на соседней цели. Для контроллерских действий
сверьте эффективный `Check` для точного ServiceAccount, пользователя и группы
при одинаковой цели. В закреплённом Kaname материализация `AccessBinding`
учитывает класс действия. Проверка `Check` также учитывает административный допуск.
Профиль контроллера получает только указанные права. Контракт Iori требует
независимой проверки типа ServiceAccount, mTLS-профиля и текущего назначения. Расхождения фактической
выдачи с матрицей проверяет владелец Kaname перед допуском D2. [Контракт адаптера](../../docs/product/production/kaname-adapter.md)
