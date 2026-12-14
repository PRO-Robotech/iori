# Kaname для Kind MVP

Kaname устанавливается отдельным релизом из собственного standalone-чарта. Оператор CloudNativePG устанавливается своим чартом. Этот профиль рассчитан на `kind-iori-mvp` и `iory-system`.

## Новая база

После установки CloudNativePG 1.31.0 проверьте его CRD `Cluster`, `DatabaseRole` и `Database`, затем примените [postgresql.yaml](postgresql.yaml) в `iory-system`. Это отдельный PostgreSQL 16.16 из официального каталога CloudNativePG. Имя кластера `kaname-postgres`, primary Service `kaname-postgres-rw.iory-system.svc`, хранилище `standard` 2 GiB. CNPG создаёт базу `kaname` с владельцем `kaname_migrator` и отдельные обычные LOGIN `kaname_runtime` и `kaname_role_writer`. Клиенты проверяют DNS и сертификат PostgreSQL через `verify-full`. [Официальный каталог образов](https://raw.githubusercontent.com/cloudnative-pg/artifacts/main/image-catalogs/catalog-standard-trixie.yaml) · [CloudNativePG 1.31](https://cloudnative-pg.io/docs/1.31/release_notes/v1.31/) · [Управление PostgreSQL](https://cloudnative-pg.io/docs/1.31/declarative_database_management/)

При переносе действующей базы дождитесь проверенного восстановления, затем переключите DNS в DSN, парольные Secrets и CA одним обновлением Kaname. Сохраните исходные PVC до проверки нового подключения и контрольных данных.

Когда кластер и роли готовы, создайте `kaname-postgres-migration-dsn` с помощью [prepare-dsn-secret.py](prepare-dsn-secret.py). Скрипт считывает `kaname-postgres-app` и `kaname-postgres-writer-password`, сохраняет строки подключения в новый локальный файл режима 0600. Объект содержит `dsn` для init-контейнера и `executor` для этапа подготовки FULL. Используйте приватный каталог для файла и удалите рабочую копию после применения Secret. PostgreSQL runtime в FULL берёт только `kaname-postgres-runtime-password/password`. [Пароли DatabaseRole](https://cloudnative-pg.io/docs/1.31/declarative_role_management/#password-authentication) · [Сертификаты CloudNativePG](https://cloudnative-pg.io/docs/1.31/certificates/)

Профиль получает HTTPS и IAM-материал из объектов площадки.

| Объект | Данные |
| --- | --- |
| Secret `kaname-server-tls` | `ca.crt`, `tls.crt`, `tls.key` для сервера |
| Secret `kaname-client-tls` | `ca.crt`, `tls.crt`, `tls.key` для исходящего mTLS внутренних REST→gRPC |
| Secret `kaname-authn` | `bootstrap-signer.pem`, `jwks-encryption-key-hex`, `second-factor-encryption-key-hex` |
| ConfigMap `kaname-iori-delivery` | `iori.iam.yaml`, `iori-installation.iam.yaml` из `deploy/kaname` |
| SMTP | TLS relay для почтовых кодов. В существующем Kind это `kaname-mailbox.iory-system.svc.cluster.local:2465` |

## Штатный чарт Kaname

Профиль накладывается поверх `deploy/values.prod.yaml` из чарта Kaname с аннотацией `distribution: standalone`. Укажите digest загруженного на узел образа с бинарями `kaname` и `kaname-migrator`.

Штатный профиль отдельно передаёт мигратору DSN. Postrenderer Helm 4 дополняет Deployment томом с публичным `kaname-postgres-ca/ca.crt` и монтирует его в `migrate` и `kaname-local`. Путь совпадает с обоими DSN. Переменная `HELM_PLUGINS` ограничивает использование плагина одним вызовом. [Postrenderer API Helm 4](https://helm.sh/docs/plugins/migrate/)

```bash
HELM_PLUGINS="$KANAME_PREREQUISITES/plugins" helm template kaname-local "$KANAME_CHART" \
  --namespace iory-system \
  -f "$KANAME_CHART/values.prod.yaml" \
  -f "$KANAME_PREREQUISITES/values-cnpg-bootstrap.yaml" \
  --set-string image="$KANAME_IMAGE" \
  --post-renderer kaname-postgres-ca
```

Для чистого стенда используйте эти параметры при установке отдельного Helm-релиза Kaname. Bootstrap использует учётную запись владельца новой базы для первичного включения и регистрации. FULL использует отдельный runtime LOGIN и активную модель. Для FULL передайте [values-cnpg-full.yaml](values-cnpg-full.yaml) последним профилем и добавьте фактический Account нативной регистрации в `registrationAccountWriters.assignments` с полями `assignment_id`, `account_id` и `module: iori`. Перед включением FULL подтвердите публикацию каталога, узкий допуск и роли штатным `authority-bundle verify-full --publication`. Профили CNPG проверены офлайн при рендере. Нативная проверка `CheckRegistration` проходила на отдельном PostgreSQL 16.15.

## Существующий Kaname

Действующий Kaname использует PostgreSQL 16.15 на PVC StatefulSet и содержит реального пользователя и OAuth-клиент. Новому CNPG-кластеру нужны собственные PVC и отдельный Service. Для переноса подготовьте приватный логический backup базы, параметры ролей и IAM-материалы, затем проверьте восстановление в отдельный PostgreSQL того же major. Режим импорта `microservice` применяет `pg_restore --no-acl --no-owner`, поэтому при восстановлении Kaname требуется сохранить или явно восстановить владельцев и ACL прикладных объектов. Сверьте их вместе с записями OAuth-клиента, ключницей, регистрацией и историей миграций. Проверьте вход, подпись JWT, интроспекцию, отзыв, Account и Project на восстановленной базе с прежним issuer и OAuth-клиентом. Используйте окно остановки записи для окончательного согласованного backup и переключения DSN после этих проверок. Сохраняйте старый StatefulSet и его PVC до подтверждения переключения. [Импорт базы в CloudNativePG](https://cloudnative-pg.io/docs/1.31/database_import/)

Текущий Kaname запущен из штатного рендера без записи Helm-релиза. Для принятия управления Helm проверьте совпадение Deployment, Service и ConfigMap вместе с их существующими именами и параметрами.
