# Пустые разделы OpenBao для ссылок на БД

На новом PVC OpenBao 2.7.3 создаёт в корневом пространстве имён KV v2 `iori-d5-kv` и cert auth `iori-d5-cert` со сроком действия сервисных токенов до 30 секунд. Установка создаёт только неизменяемый ConfigMap. Политики, сертификаты, роли и записи заказов добавляются при отдельной регистрации. OpenBao выполняет эти операции при нативной самоинициализации с ключом автозапечатывания и отзывает временный root-токен. [Самоинициализация OpenBao](https://openbao.org/docs/configuration/self-init/)

После Helm-релизов материалов OpenBao и подготовки JWT выполните команды до первого запуска OpenBao на новом PVC. `OPENBAO_CHART` указывает на закреплённый архив `openbao-0.30.8.tgz`.

```bash
prereq="$PWD/deploy/kind-mvp/prerequisites"
d5="$prereq/helm/openbao-d5-bootstrap"

helm install openbao-d5-bootstrap "$d5" -n prt-openbao --create-namespace --wait
helm install openbao "$OPENBAO_CHART" -n prt-openbao --create-namespace --wait \
  -f "$prereq/openbao.yaml" -f "$prereq/openbao-kind.yaml" -f "$d5/openbao-values.yaml"
```

Сервер монтирует ConfigMap как обязательный том. Фаза настройки JWT после установки Kaname проходит как обычно. На уже инициализированном PVC новая конфигурация `initialize` не выполняется.

До регистрации заказов запустите API с `platform.references.databases.emptyCatalog: true`. После разрешённого заказа владелец конфигурации OpenBao регистрирует точный KV-путь, отдельные роли и политики выпуска и проверки. Контроллер публикует значение по этому пути с `cas: 0` и правом только на создание. Для включения чтения ссылок требуется фактический `accessor` этого KV mount и остальные закреплённые данные заказа. Регистрация владельца, политика аудита запросов записи и активация подписанной аренды выполняются отдельно. [Запись в KV v2](https://openbao.org/docs/api/secret/kv/kv-v2/#createupdate-secret)

## Удостоверения владельцев проекции

Для чистого Kind передайте в первый релиз `openbao-d5-bootstrap` файл `PROJECTION_CERT_VALUES` с `projectionCertificateAuth.enabled: true`. В `projectionCertificateAuth.certificates` передайте четыре публичных PEM-листа c ClientAuth и разными ключами. CN должен соответствовать имени роли.

| Ключ values | CN, роль cert auth и имя ACL |
| --- | --- |
| `proofMetadata` | `iori-projection-proof-metadata` |
| `proofProfileRead` | `iori-projection-proof-profile` |
| `reconcileMetadata` | `iori-projection-reconcile-metadata` |
| `reconcileProfileRead` | `iori-projection-reconcile-profile` |

Каждая запись `projectionCertificateAuth.subjects` содержит точный `entityId`, `aliasId` и управляемое имя `policy` формата `iori-prj-v1-<64 hex>`. Для чтения метаданных групп перечислите их UUID в `groupIds`. Это координаты заранее выделенных областей чтения. Этот этап регистрирует служебные cert-идентичности и их политики. Регистрацию прикладных субъектов и их JWT-привязок выполняет установочный владелец отдельно.

Читатель получает только чтение названных объектов. Провижионер дополнительно получает создание и обновление только названных ACL. Оба отдельных удостоверения чтения JWT-профиля имеют чтение на трёх точных путях JWT mount. OpenBao выдаёт сервисные токены с явным максимумом 30 секунд без `default`. Приватные рабочие ключи передаются только релизу нагрузки Iori в `prt-iori`. [Вход по сертификату](https://openbao.org/docs/api/auth/cert/)

```bash
helm install openbao-d5-bootstrap "$d5" -n prt-openbao --create-namespace --wait \
  -f "$PROJECTION_CERT_VALUES"
helm install openbao "$OPENBAO_CHART" -n prt-openbao --create-namespace --wait \
  -f "$prereq/openbao.yaml" -f "$prereq/openbao-kind.yaml" -f "$d5/openbao-values.yaml"
helm install openbao-projection-verify "$d5" -n prt-openbao --wait --wait-for-jobs \
  --set phase=verify-projection \
  --set-string "projectionCertificateAuth.kubernetes.apiServerIP=$IORI_KUBE_API_IP"
```

При подмене Service IP на адрес узла в сетевой политике укажите также `projectionCertificateAuth.kubernetes.apiServerNodeIP` и `apiServerNodePort`. Запустите проверку в течение часа после подготовки bootstrap. Срок ограничивает чтение проверочного ACL. Job проверяет точный cert mount, четыре роли, изолированные entity, их aliases и фактический документ каждой политики. Он отзывает проверочный токен и публикует `profile.json` в неизменяемом ConfigMap `prt-openbao/openbao-iori-projection-cert-profile`. В нём только имена ролей и политик, UUID entity и отпечатки открытых сертификатов. Релиз проекции принимает его после появления метки `iori.pro-robotech.io/openbao-projection-ready: "true"`. [Чтение cert role](https://openbao.org/docs/api/auth/cert/#read-a-ca-certificate-role) · [Чтение entity по имени](https://openbao.org/docs/api/secret/identity/entity/#read-entity-by-name)

Локальная проверка шаблонов и разбора ответа использует `python3 -B "$d5/tests/render.py"` с установленными Helm, OpenSSL и PyYAML.
