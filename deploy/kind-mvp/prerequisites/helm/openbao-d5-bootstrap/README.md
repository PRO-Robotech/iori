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
