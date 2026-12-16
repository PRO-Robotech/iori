# Пустые разделы OpenBao для ссылок на БД

На новом PVC OpenBao 2.7.3 создаёт KV v2 `iori-d5-kv` и cert auth `iori-d5-cert` в корневом пространстве имён. Сервисные токены D5 действуют до 30 секунд. Политики и записи отдельных заказов добавляются при регистрации заказов.

В Kind `postStart` инициализирует Shamir с порогом три из пяти, сохраняет доли в `prt-openbao/openbao-shamir`, распечатывает сервер и применяет запросы JWT и D5. Затем он отзывает начальный root-токен. При повторном запуске с тем же PVC обработчик распечатывает сервер сохранёнными долями.

Установите Helm-релизы сертификатов, материалов OpenBao и JWT перед запуском OpenBao. `IORI_ADAPTER_IMAGE` содержит ссылку по digest на образ адаптера из того же релиза Iori.

```bash
prereq="$PWD/deploy/kind-mvp/prerequisites"
d5="$prereq/helm/openbao-d5-bootstrap"

helm install openbao-d5-bootstrap "$d5" -n prt-openbao --wait --set kindMaterials=true
helm install openbao "$prereq/helm/openbao-0.30.8.tgz" -n prt-openbao --wait \
  -f "$prereq/openbao.yaml" -f "$prereq/openbao-kind.yaml" -f "$d5/openbao-values.yaml" \
  --set-string "ioriAdapterImage=$IORI_ADAPTER_IMAGE"
```

Сервер монтирует оба JSON как обязательные файлы. Init ACL-синхронизатора проверяет доступность доверенного issuer после установки Kaname.

До регистрации заказов запустите API с `platform.references.databases.emptyCatalog: true`. После разрешённого заказа владелец конфигурации OpenBao регистрирует точный KV-путь, отдельные роли и политики выпуска и проверки. Контроллер публикует значение по этому пути с `cas: 0` и правом только на создание. Для включения чтения ссылок требуется фактический `accessor` этого KV mount и остальные закреплённые данные заказа. Регистрация владельца, политика аудита запросов записи и активация подписанной аренды выполняются отдельно. [Запись в KV v2](https://openbao.org/docs/api/secret/kv/kv-v2/#createupdate-secret)

## Удостоверения владельцев проекции

В Kind статус `Ready` требуется у четырёх рабочих сертификатов `iori-kind-iori-projection-*` и у `Certificate/iori-kind-iori-projection-install-readback` в `prt-iori`. D5 сверяет JWT ConfigMap релиза `openbao-jwt-authority`, установленного с `kindMaterials=true`.

Этот режим берёт четыре публичных листа проекции из cert-manager, сверяет обе пары digest с установленным JWT ConfigMap и готовит закрытый каталог с отложенной активацией пользовательской роли. Пару проверяющего удостоверения чарт монтирует через `Secret/openbao-iori-projection-verifier` для init-контейнера Iori. Helm использует уже выпущенный cert-manager ключ проверяющего удостоверения во всех режимах с включённой проекцией.

ConfigMap `openbao-iori-d5-bootstrap` содержит `bootstrap-requests.json` для закрытого профиля. Сначала массив задаёт D5 KV и cert auth, затем mount проекции, её точные ACL, роли, entities, aliases и временное проверяющее удостоверение. Каждый элемент содержит `path` и `data`. Для ACL и привязок установщик подставляет только фактически полученные от OpenBao accessors и ID в указанные поля. JSON публикует публичные сертификаты и параметры доступа. `iori-d5.hcl` сохраняется для профилей с нативной самоинициализацией.

### Внешние профили с предварительно выпущенными сертификатами

Внешний профиль включает `projectionCertificateAuth.enabled` и передаёт через `projectionCertificateAuth.certificates` четыре публичных PEM-сертификата c ClientAuth и разными ключами. CN каждого сертификата соответствует его роли.

| Ключ values | CN, роль cert auth и имя ACL |
| --- | --- |
| `proofMetadata` | `iori-projection-proof-metadata` |
| `proofProfileRead` | `iori-projection-proof-profile` |
| `reconcileMetadata` | `iori-projection-reconcile-metadata` |
| `reconcileProfileRead` | `iori-projection-reconcile-profile` |

### Старт без зарегистрированных субъектов

Для первого запуска до появления пользователей укажите `projectionCertificateAuth.closedBootstrap: true`, точные `installationId` и `profileDigest` того же релиза Iori, четыре публичных сертификата и пустые массивы `subjects: []` и `groupIds: []`. Роли метаданных получат права только на политики с префиксом `sys/policies/acl/iori-workload-v1-soc`. Читателю доступно только чтение, синхронизатору также доступны создание и обновление. Два отдельных удостоверения чтения JWT-профилей получат чтение mount, config и роли `kaname` для каждого из `iori-kind` и `iori-workload`.

Init ACL-синхронизатора проверяет эти ACL и доверенный Kaname, затем публикует квитанцию с явным `subjects: {}`. Каталог синхронизатора для этой квитанции имеет вид `{"version":1,"subjects":[]}`. В конфигурации защищённого API проекции укажите явный пустой массив `vaultProjectionAuthority.projects: []`. API сохраняет отдельный mTLS listener и отклоняет все запросы к проектам. Этот профиль закрывает доступ к данным Vault при старте. Для выдачи первому пользователю применяется авторизованная регистрация с проверкой точного Kaname Account/Project и привязкой JWT alias. Для workload профиль `iori-workload` выбирает управляемую ACL по подписанному идентификатору ключа Kaname.

Включайте `projectionCertificateAuth.humanIdentityLookup: true` вместе с `humanTokenPolicies` JWT-профиля. Читатель метаданных получает чтение `sys/policies/acl/iori-human-v1-<sha256(installationId)>-usr*`, а синхронизатор также создание и обновление. OpenBao подставляет фактический accessor `iori-kind` в ACL обоих читателей JWT-профиля. Действие `update` на `identity/lookup/entity` разрешает HTTP POST поиска с двумя обязательными параметрами, `alias_name` с префиксом `usr` и `alias_mount_accessor` текущего `iori-kind`. При установке проверяющее удостоверение сверяет точный `client_id` роли `kaname` и полный набор разрешений, затем отзывает собственный токен.

При отложенной регистрации Vault OAuth включите также `projectionCertificateAuth.humanRoleActivation: true`. Проверяющее удостоверение получает `create` и `read` для точного пути `auth/iori-kind/role/kaname` на срок установочного ACL. После подтверждения настроек обоих JWT mount и ACL читателей init проверяет существующую роль либо создаёт её по смонтированному `client-id`, затем читает результат. В запечатанной квитанции `humanTokenPolicies` содержит ID установки и подтверждённый ID клиента. [Отложенная регистрация](../openbao-jwt-bootstrap/README.md)

### Внешний HCL-профиль с зарегистрированными субъектами

Для регистрации на новом PVC установочный владелец указывает `installationId`, `profileDigest` и точные пары `subjectId` и `jwtSub` в `projectionCertificateAuth`. Возьмите `subjectId` из каталога Iori, `jwtSub` из утверждённой идентичности Kaname и `profileDigest` из профиля того же релиза Iori. Для пользователя с `sub=usr-0123456789abcdefg` пара выглядит так.

```yaml
subjects:
  - subjectId: user:usr-0123456789abcdefg
    jwtSub: usr-0123456789abcdefg
```

Тип субъекта в каталоге Iori входит в ключ политики. Суффикс `subjectId` после двоеточия должен совпадать с JWT `sub` с учётом регистра. Роли и выдачу токенов определяет Kaname. OpenBao создаёт пустую политику со стабильным именем Iori, назначает её новой entity и связывает entity с точным JWT alias. ACL чтения использует UUID из ответов самоинициализации. Для уже выделенных координат поддерживаются записи с `entityId`, `aliasId` и точным именем `policy` формата `iori-prj-v1-<64 hex>`. UUID групп для чтения их метаданных перечисляются в `groupIds`.

Во внешнем HCL-профиле `zz-jwt-authority.hcl` настраивает JWT после создания `iori-kind`, затем `iori-d5.hcl` получает его accessor и регистрирует aliases из каталога. Init-контейнер `openbao-readback` в `iori-acl-controller` сверяет настройки и роли обоих JWT mount по публичному профилю. Проверочному удостоверению разрешено чтение трёх точных путей каждого JWT mount. [Профиль JWT](../openbao-jwt-bootstrap/README.md)

Для зарегистрированных субъектов читатель также получает чтение точных объектов из каталога. Синхронизатор дополнительно получает создание и обновление их управляемых ACL. OpenBao выдаёт сервисные токены с явным максимумом 30 секунд без `default`. Приватные рабочие ключи передаются только релизу нагрузки Iori в `prt-iori`. [Вход по сертификату](https://openbao.org/docs/api/auth/cert/)

Управляемая ACL нового субъекта создаётся с обязательным CAS. Провижионер использует версию прочитанной политики при каждом обновлении и подтверждает новую версию до публикации квитанции. Политика с положительной версией получает обязательный CAS при первой сверке. Для политики с версией `0` нужна отдельная миграция. После включения обязательного CAS OpenBao отклоняет записи предыдущего провижионера, который не передаёт версию. [CAS политик OpenBao](https://openbao.org/docs/api/system/policies/#createupdatepatch-acl-policy)

Init-контейнер `iori-vault-projection-reconcile` проверяет cert mount, четыре роли, entity, aliases и документы политик. Запустите его в течение часа после подготовки bootstrap, пока действует проверочный ACL. Он отзывает проверочный токен и запечатывает `profile.json` в `prt-iori/openbao-iori-projection-cert-profile`. Для JWT-субъектов квитанция содержит `jwtSub`, `entityId`, `aliasId` и `policy` для каждого `subjectId`. Передайте адрес Kubernetes API в `vaultProjection.readback.apiServerIP`. При проверке CNI после DNAT укажите также `apiServerNodeIP` и `apiServerNodePort`. [Установка проекции Iori](../../../../iori/README.md#нативная-проекция-vault)

Локальная проверка шаблонов и разбора ответа использует `python3 -B "$d5/tests/render.py"` с установленными Helm, OpenSSL и PyYAML.
