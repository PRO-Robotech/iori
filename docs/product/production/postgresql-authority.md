# Операционный интерфейс допуска PostgreSQL

Клиент Iori читает допуск primary и удалённое подтверждение WAL у независимого операционного авторитета. Владельцы PostgreSQL и SRE устанавливают этот авторитет, управляют ограждением прежнего писателя и подтверждают удалённую копию и родословную WAL при смене конфигурации. Приёмка интерфейса требует показать эти действия на той же конфигурации, которая обслуживает Iori. [Топология и восстановление](implementation.md#3-доступность-резервирование-и-возврат-записи)

## Транспорт и установка

Используется `POST /v1/wal/verify` с JSON по mTLS. Конфигурация Iori закрепляет установку, HTTPS origin, выделенный CA, ожидаемый DNS/IP и один точный SPIFFE URI владельца. Владелец проверяет клиентское удостоверение Iori и допуск к этой установке. У запроса есть новый `requestId` и общий дедлайн. Iori не следует перенаправлениям. Успешный ответ имеет HTTP 200, `Content-Type: application/json` и тело до 16 КиБ. При недоступности кворума, двусмысленном подтверждении или неполной проверке владелец возвращает отказ.

## Запрос и ответ

| Поля запроса | Значение |
|---|---|
| `version`, `requestId`, `installationId`, `phase` | Версия `1`, новый UUID, точная установка и фаза `open` или `confirm`. |
| `primary` | Наблюдение со стороны Iori на SQL-соединении. Поля `nodeName`, `systemIdentifier`, `timeline`, `serverAddress`, `recovery`, `synchronousStandbyNames`, `fsync`, `fullPageWrites`. Владелец сверяет наблюдение с текущим допуском независимо. |
| `generation`, `standbyChannel`, `insertLsn` | Только для `confirm`. Поколение и канал из результата `open`. Граница WAL снята Iori на том же PostgreSQL-соединении после результата транзакции. |

Ответ повторяет `version`, `requestId`, `installationId` и `phase`, содержит `observedAt` и `approval`. `observedAt` указывает момент проверки в UTC. Iori требует измерение в пределах попытки с допуском расхождения часов 250 мс. `approval` содержит текущие `generation`, `primary` и `standby` с полями `applicationName`, `channel`, `remote`. Поколение и системный идентификатор передаются десятичными строками, timeline — восьмизначным именем из PostgreSQL WAL. `channel` обозначает точный зарегистрированный поток репликации с подтверждённым удостоверением. Имя `application_name` сверяется с единственным именем в `synchronous_standby_names`.

В ответе `confirm` обязателен объект `flush` с полями `channel`, `systemIdentifier`, `timeline`, `flushLsn`, `authenticated`. Прежде чем ответить, владелец читает авторитетный допуск и измеряет `flush_lsn` одного аутентифицированного потока назначенной удалённой копии. Сопоставление потока нельзя выводить из одного `application_name`. Дубликаты подходящих записей или неопределённость происхождения служат отказом. Iori сравнивает актуальное поколение, область, физическую линию WAL и числовую позицию `flushLsn` с исходной границей.

Локально Iori помнит наибольшее поколение, полученное от владельца, чтобы отвергать регрессии и противоречивые ответы. Для каждого защищённого результата нужен отдельный актуальный ответ владельца. Монотонность между процессами и после перезапуска обеспечивает сам внешний кворум. Любая смена утверждённого primary, линии WAL или назначенного потока требует нового поколения по штатной процедуре. [Условия отказа и возврата](quality.md#отказоустойчивость-восстановление-и-ёмкость)

## Наблюдение PostgreSQL владельцем допуска

`walauthority.NewOwner` читает текущую запись установки из независимого линейризуемого источника до и после наблюдения PostgreSQL. Оба чтения должны вернуть одинаковый допуск. `Revision` относится к записи, а `Generation` к разрешённой конфигурации, которую оператор публикует после ограждения и проверки WAL. Вне этого обработчика остаются кворум, изменение допуска и управление primary. [Обработчик](../../../internal/walauthority/owner.go)

Для `PostgresObserver` установите SQL-проекции в операторской БД primary. Они должны попасть на standby через ту же физическую репликацию. Создайте выделенную login-роль без административных прав и членства в других ролях. Передайте её в `wal_observer`. Повтор установки меняет прямые разрешения проекций на заданную роль и отзывает предыдущие.

```bash
psql "service=iori-wal-install" --set wal_observer=iori_wal_reader \
  --file deploy/postgresql/wal-observation.sql
```

Профиль владельца закрепляет отдельные прямые SQL-адреса, CA, имя сервера и SHA-256 конечного сертификата каждого узла. Укажите в `primary_conninfo` те же host и port, которые владелец использует для чтения primary. `channel` соответствует имени физического слота. Для WAL-клиента standby закрепите роль PostgreSQL и полные issuer DN, subject DN и уникальный серийный номер сертификата. Настройте `hostssl` с проверкой клиентского сертификата для репликации. Формат DN сверяйте с фактическим `pg_stat_ssl`. Используйте короткие DN, которые PostgreSQL отображает целиком. [Проверки адаптера](../../../internal/walauthority/postgres_observer.go)

Проверка сопоставляет назначенный physical slot, живой PID отправителя, удостоверение WAL-клиента и статус приёмника. Второй поток с тем же `application_name` закрывает подтверждение. Совпадают идентификатор системы, timeline и адрес источника. Подтверждённая граница — меньший из показанных отправителем и получателем flush LSN. Обе позиции наблюдаются при включённом `fsync`. Синхронизируйте часы. Настройте heartbeat репликации ниже выбранного предела свежести наблюдения, максимум одна минута. Перед отключением `fsync` или изменением доверия закройте допуск. Перед открытием нового поколения оператор подтверждает устойчивость сохранённого WAL на утверждённой конфигурации.

## Установка владельца WAL

`iori-wal-owner --config /etc/iori/wal-owner.json` обслуживает закрытый mTLS endpoint. Подготовьте сертификат listener с URI из профиля `platform.wal.owner.peerUri` в Iori. `callerUri` задаёт точный URI сертификата, который Iori предъявляет владельцу. CA и ключи входа, etcd и SQL задаются раздельно. Используйте закрытые файлы или read-only проекцию Kubernetes Secret.

Для кворума создайте отдельное mTLS-удостоверение с CN пользователя etcd, у которого есть право `read` на единственный точный ключ установки. Установите адрес, member ID и SHA-256 DER сертификата каждого разрешённого участника. `clusterId` и `memberId` передаются строчными шестнадцатеричными строками без префикса и ведущих нулей. Владелец использует нативный gRPC и линейризуемое чтение текущего значения по точному ключу. [Сертификатный CN и RBAC etcd](https://etcd.io/docs/v3.7/op-guide/authentication/rbac/#using-tls-common-name)

Владелец проверяет срок цепочки сертификатов при использовании уже установленного mTLS-соединения с Iori, при чтении из etcd и при SQL-наблюдении. Замена этих файлов и пинов применяется при запуске реплики с обновлённым профилем. Сертификат физического WAL-клиента ротируется в ходе операторской процедуры смены доверия и допуска.

Пример структуры профиля с условными значениями для сертификатов и ID

```json
{
  "version": 1,
  "installationId": "iori-production",
  "callerUri": "spiffe://platform.example/iori/api",
  "timeout": "3s",
  "listen": {
    "address": "0.0.0.0:8443",
    "certificateFile": "/etc/iori/wal-owner.pem",
    "keyFile": "/etc/iori/wal-owner.key",
    "clientCAFile": "/etc/iori/iori-client-ca.pem"
  },
  "quorum": {
    "key": "/iori-wal/iori-production/admission",
    "clusterId": "7cd9",
    "timeout": "1s",
    "endpoints": [
      {"address": "etcd-0.ops.example:2379", "memberId": "1a", "certificateSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
      {"address": "etcd-1.ops.example:2379", "memberId": "1b", "certificateSha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
      {"address": "etcd-2.ops.example:2379", "memberId": "1c", "certificateSha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}
    ],
    "tls": {
      "certificateFile": "/etc/iori/etcd-reader.pem",
      "keyFile": "/etc/iori/etcd-reader.key",
      "caFile": "/etc/iori/etcd-ca.pem"
    }
  },
  "postgres": {
    "maxReplyAge": "30s",
    "peers": {
      "pg-a": {
        "dsnFile": "/etc/iori/pg-a.dsn",
        "caFile": "/etc/iori/postgres-ca.pem",
        "certificateSha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "replicationClient": {"role": "wal_a", "subjectDn": "/CN=pg-a-wal", "issuerDn": "/CN=wal-ca", "serial": "101"}
      },
      "pg-b": {
        "dsnFile": "/etc/iori/pg-b.dsn",
        "caFile": "/etc/iori/postgres-ca.pem",
        "certificateSha256": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "replicationClient": {"role": "wal_b", "subjectDn": "/CN=pg-b-wal", "issuerDn": "/CN=wal-ca", "serial": "102"}
      }
    }
  }
}
```

При физическом переключении нового писателя допускает отдельный оператор. Он обновляет постоянную запись на том же ключе, сначала закрывая текущее поколение и ограждая прежний primary. Закрытая запись содержит `version`, `installationId`, `generation` и `active: false`. Для открытого поколения добавляются `primary`, `primaryPeerIdentity` и `standby` с `applicationName`, `channel`, `peerIdentity`, `remote: true`. Поля `primary` совпадают с запросом владельца. `generation` — десятичная строка. Порядок изменений наблюдается по `mod_revision` etcd. Пропажа ключа, неизвестная актуальная конфигурация и потеря кворума закрывают результат.
