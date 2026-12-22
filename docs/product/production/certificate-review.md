# Реестр сертификатов 11 релизов Kind

[Решения по потокам, приоритеты и критерии проверки](information-flows.md)

Срез `kind-iam-rollout` от 22.12.2026, 02:05 МСК. Каталог охватывает все 97 объектов `Certificate` в одиннадцати пространствах имён, включая bootstrap и ключи подписания. Все 97 имели условие `Ready=True`. Роль взята из `spec.usages`, для вебхука trust-manager с неявными usages использовано назначение. В столбце «Издатель» указан PKI mount OpenBao без префикса `pki-` либо имя локального Issuer. Метки потребителя получены по `spec.secretName`, томам и отдельным ключам проекции, `secretKeyRef`, ссылкам CNPG и Gateway. Указанные как штатные читатели и рабочие Pod импорта найдены в контрактах поставки. Монтаж одного открытого сертификата не даёт контейнеру закрытого ключа.

## Как читать решение

| Решение | Что сделать и чем проверить замену |
|---|---|
| ACL | Убрать в составе перехода ACL на федерацию и Kubernetes Auth. В Pod нет клиентских ключей, доступа к SQL и прокси. Обновление отзыва прав проверяется повторным чтением. |
| API | Заменить клиентскую пару контроллера отдельным федеративным SA с конкретной аудиторией и списком разрешённых методов Iori API. Прежний сертификат не должен открывать эти методы. |
| SQL | Убрать прямой SQL после переноса операции в API владельца. Для журнала оставить транзакцию и проверку WAL. Для чтения вернуть только необходимые поля. |
| WAL | Изолировать физическое наблюдение и начальное подтверждение WAL от прикладного контроллера. Удалять после испытания старта и смены primary без зависимости от готовности API. |
| Прокси | Заменить прямой запрос контроллера к прокси операцией Iori API. Старое поколение назначения или WAL должно отклоняться. |
| Факт | Перенести публикацию и чтение подтверждений в центральный API. Разделять полномочия записи и проверки по методу и объекту. Серверный ключ убирать только после выключения последнего слушателя. |
| IAM | Сосредоточить регистрацию, начальную загрузку и разрешения Kaname у владельца контракта. Проверить, что SA другого процесса не может использовать регистрацию. |
| Резерв | Выдавать при включении компонента и подтверждении его потребителя. |
| Старт | Сохранить отдельное начальное доверие и ограничить его область. Проверить восстановление после перезапуска и исключить доверие рабочих сервисов к bootstrap CA. |
| Вход | Сохранить серверный TLS вебхука и автоматический caBundle. Проверить отказ при подмене CA. |
| Разделить | Сохранить раздельные профили входа и IAM по действующему контракту Kaname. Объединять только при доказанном разделении методов. |
| Ключ | Сохранить подпись. Отдельно проверить тип подписываемого объекта, получателя и запрет подмены ключом соседней роли. |
| БД | Сохранить сервер, репликацию и роли самого приложения. Проверить разграничение миграций, runtime и репликации. |
| Процесс | Сохранить на время переноса внутренних методов. Проверять необходимые привилегии компонента, включая запрет выдавать себя за другой сервис. |
| Сервис | Сохранить идентичность сервера или участника двустороннего протокола. Проверять DNS, EKU, ротацию и реального потребителя. |

## 1. cert-manager · `prt-cert-manager` · 0

Сертификат вебхука управляется динамически самим cert-manager. В этом namespace нет ресурсов `Certificate`.

## 2. trust-manager · `prt-trust-manager` · 1

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `trust-manager` | server | trust-manager | trust-manager | Старт |

## 3. openbao · `prt-openbao` · 11

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `tls-iori-bootstrap-to-kaname-client` | client | kaname-internal | openbao-platform-controller | IAM |
| `tls-iori-managed-https-issuer-client` | client | controller-client | iori-managed-https-issuer-owner | API |
| `tls-iori-oauth-bootstrap-to-kaname-client` | client | kaname-internal | openbao-platform-controller | IAM |
| `tls-openbao-bootstrap-ca` | CA | iori-kind-selfsigned | openbao-platform-controller (публичная часть) | Старт |
| `tls-openbao-bootstrap-server` | server | iori-kind-openbao-ca | openbao, openbao-platform-controller (публичная часть), openbao-tls, prepare-openbao-tls (init) | Старт |
| `tls-openbao-native-audit-server` | server | backend-servers | openbao-tls | Факт |
| `tls-openbao-platform-database-client` | client | proxy-client | openbao-platform-controller | Факт |
| `tls-openbao-platform-database-server` | server | backend-servers | openbao-platform-controller | Факт |
| `tls-openbao-platform-to-iori-postgres-client` | client | iori-postgres | openbao-platform-controller | SQL |
| `tls-openbao-platform-to-kaname-postgres-client` | client | kaname-postgres | openbao-platform-controller | SQL |
| `tls-openbao-server` | server | openbao-server | openbao-tls, prepare-openbao-tls (init) | Сервис |

## 4. cnpg · `prt-cnpg` · 9

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `tls-cnpg-webhook-server` | server | cnpg-webhook | cnpg | Вход |
| `tls-iori-cnpg-audit-cut-signer` | signer | iori-signing | iori-cnpg-qualification-capture | Ключ |
| `tls-iori-cnpg-audit-reader-server` | server | backend-servers | iori-cnpg-qualification-capture | Факт |
| `tls-iori-cnpg-guard-lease-signer` | signer | iori-signing | iori-cnpg-qualification-capture | Ключ |
| `tls-iori-cnpg-qualification-capture-signer` | signer | iori-signing | iori-cnpg-qualification-capture | Ключ |
| `tls-iori-cnpg-qualification-directory-client` | client | iori-postgres | iori-cnpg-qualification-capture | SQL |
| `tls-iori-cnpg-qualification-postgres-client` | client | iori-postgres | iori-cnpg-qualification-capture | SQL |
| `tls-iori-cnpg-qualification-target-client` | client | candidate-client | iori-cnpg-qualification-capture | API |
| `tls-iori-cnpg-qualification-wal-client` | client | proxy-client | iori-cnpg-qualification-capture | Прокси |

## 5. zot · `prt-zot` · 1

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `tls-zot-server` | server | zot-server | zot | Сервис |

## 6. envoy · `prt-envoy` · 4

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `tls-envoy-gateway-peer` | peer | envoy-control | envoy-gateway | Сервис |
| `tls-envoy-peer` | peer | envoy-control | envoy | Сервис |
| `tls-envoy-rate-limit-peer` | peer | envoy-control | RLS отключён, монтирование не найдено | Резерв |
| `tls-public-gateway-server` | server | public-gateway | Gateway/public-gw | Сервис |

## 7. iori-observability · `prt-observability` · 3

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `tls-victoria-logs-server` | server | backend-servers | vlsingle | Сервис |
| `tls-victoria-metrics-server` | server | backend-servers | vmsingle | Сервис |
| `tls-victoria-operator-webhook-server` | server | victoria-webhook | operator | Вход |

## 8. iori-kyverno · `prt-kyverno` · 2

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `tls-kyverno-admission-server` | server | kyverno-admission | Kyverno admission через K8s API | Вход |
| `tls-kyverno-cleanup-server` | server | kyverno-cleanup | Kyverno cleanup через K8s API | Вход |

## 9. kaname · `prt-kaname` · 10

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `tls-kaname-bootstrap-signer` | signer | kaname-bootstrap-signer | kaname (secretKeyRef) | Ключ |
| `tls-kaname-client` | client | kaname-internal | kaname | Процесс |
| `tls-kaname-environment-withdrawal-receipt-signer` | signer | iori-signing | kaname | Ключ |
| `tls-kaname-mailbox-server` | server | kaname-server | mailbox | Сервис |
| `tls-kaname-postgres-server` | server | kaname-postgres | Cluster/kaname-postgres | БД |
| `tls-kaname-server` | server | kaname-server | kaname | Сервис |
| `tls-kaname-to-postgres-migrator-client` | client | kaname-postgres | migrate (init), publish-model (init) | БД |
| `tls-kaname-to-postgres-replication-client` | client | kaname-postgres | Cluster/kaname-postgres | БД |
| `tls-kaname-to-postgres-role-writer-client` | client | kaname-postgres | publish-model (init) | БД |
| `tls-kaname-to-postgres-runtime-client` | client | kaname-postgres | kaname | БД |

## 10. application-publisher · `prt-oci-publish` · 3

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `tls-application-publisher-client` | client | application-publisher-client | application-publisher | API |
| `tls-iori-application-publisher-signer` | signer | image-signing | рабочий Pod импорта по шаблону | Ключ |
| `tls-iori-launch-publisher-signer` | signer | image-signing | application-publisher | Ключ |

## 11. iori · `prt-iori` · 53

| Certificate | Роль | Издатель | Потребитель | Решение |
|---|---|---|---|---|
| `tls-iori-acl-controller-to-api-client` | client | candidate-client | iori-vault-projection-owner | ACL |
| `tls-iori-acl-controller-to-openbao-metadata-client` | client | projection-client | iori-vault-projection-owner | ACL |
| `tls-iori-acl-controller-to-openbao-profile-client` | client | projection-client | iori-vault-projection-owner | ACL |
| `tls-iori-acl-controller-to-postgres-client` | client | iori-postgres | iori-vault-projection-owner | ACL |
| `tls-iori-acl-controller-to-proxy-client` | client | proxy-client | iori-vault-projection-owner | ACL |
| `tls-iori-api-migration-approval-signer` | signer | iori-signing | iori-api | Ключ |
| `tls-iori-api-route-signer` | signer | iori-signing | iori-api | Ключ |
| `tls-iori-api-server` | server | backend-servers | iori-api, iori-infrastructure-controller (публичная часть) | Сервис |
| `tls-iori-api-to-kaname-client` | client | kaname-internal | iori-api | Процесс |
| `tls-iori-api-to-postgres-client` | client | iori-postgres | iori-api | БД |
| `tls-iori-api-to-proxy-client` | client | proxy-client | iori-api | Процесс |
| `tls-iori-cnpg-operator-fence-signer` | signer | iori-signing | iori-infrastructure-controller | Ключ |
| `tls-iori-controller-admission-server` | server | native-admission-server | iori-controller, iori-controller (публичная часть) | Вход |
| `tls-iori-controller-cnpg-audit-reader-client` | client | proxy-client | iori-controller | Факт |
| `tls-iori-controller-database-provider-server` | server | backend-servers | iori-controller | Факт |
| `tls-iori-controller-openbao-audit-client` | client | proxy-client | iori-controller | Факт |
| `tls-iori-controller-to-api-client` | client | controller-client | iori-controller | API |
| `tls-iori-controller-to-postgres-client` | client | iori-postgres | iori-controller | SQL |
| `tls-iori-controller-to-proxy-client` | client | proxy-client | iori-controller | Прокси |
| `tls-iori-controller-workload-signer` | signer | iori-signing | iori-controller | Ключ |
| `tls-iori-database-lease-manager-to-postgres-client` | client | iori-postgres | iori-controller | SQL |
| `tls-iori-database-lease-server` | server | backend-servers | iori-openbao-binding-lease | Факт |
| `tls-iori-database-lease-to-postgres-client` | client | iori-postgres | iori-openbao-binding-lease | SQL |
| `tls-iori-database-lease-to-proxy-client` | client | proxy-client | iori-openbao-binding-lease | Прокси |
| `tls-iori-database-reader-to-postgres-client` | client | iori-postgres | iori-controller | SQL |
| `tls-iori-database-reference-to-kaname-client` | client | kaname-internal | iori-controller | IAM |
| `tls-iori-environment-withdrawal-permit-signer` | signer | iori-signing | iori-api | Ключ |
| `tls-iori-gateway-server` | server | backend-servers | iori-gateway | Сервис |
| `tls-iori-gateway-to-kaname-client` | client | kaname-internal | iori-gateway | Разделить |
| `tls-iori-gateway-to-kaname-login-client` | client | kaname-login-edge | iori-gateway | Разделить |
| `tls-iori-infrastructure-controller-to-openbao-metadata-client` | client | projection-client | iori-infrastructure-controller | ACL |
| `tls-iori-infrastructure-controller-to-openbao-profile-client` | client | projection-client | iori-infrastructure-controller | ACL |
| `tls-iori-migrator-to-postgres-client` | client | iori-postgres | iori-migrate (init) | БД |
| `tls-iori-postgres-replication-client` | client | iori-postgres | Cluster/iori-postgres, iori-controller (публичная часть) | БД |
| `tls-iori-postgres-server` | server | iori-postgres | Cluster/iori-postgres, iori-controller (публичная часть) | БД |
| `tls-iori-proxy-delivery-signer` | signer | iori-signing | iori-proxy | Ключ |
| `tls-iori-proxy-internal-client` | client | proxy-client | iori-proxy | Факт |
| `tls-iori-proxy-qualification-to-postgres-client` | client | iori-postgres | iori-proxy | SQL |
| `tls-iori-proxy-server` | server | backend-servers | iori-controller (публичная часть), iori-proxy | Сервис |
| `tls-iori-proxy-to-api-client` | client | candidate-client | iori-proxy | Процесс |
| `tls-iori-proxy-to-database-binding-lease-client` | client | d5-lease-client | iori-proxy | Факт |
| `tls-iori-proxy-to-database-data-lease-client` | client | d5-lease-client | iori-proxy | Факт |
| `tls-iori-proxy-to-database-metadata-client` | client | proxy-client | iori-proxy | Факт |
| `tls-iori-proxy-to-database-target-client` | client | candidate-client | iori-proxy | Факт |
| `tls-iori-proxy-to-kaname-client` | client | kaname-internal | iori-proxy | Процесс |
| `tls-iori-proxy-to-kaname-registration-client` | client | kaname-internal | iori-proxy | IAM |
| `tls-iori-proxy-to-postgres-client` | client | iori-postgres | iori-proxy | SQL |
| `tls-iori-proxy-vault-projection-signer` | signer | iori-signing | iori-proxy | Ключ |
| `tls-iori-qualification-directory-to-postgres-client` | client | iori-postgres | iori-controller | SQL |
| `tls-iori-qualification-to-postgres-client` | client | iori-postgres | iori-controller | SQL |
| `tls-iori-registration-to-kaname-client` | client | kaname-internal | iori-api, iori-controller | IAM |
| `tls-iori-wal-genesis-to-postgres-client` | client | iori-postgres | iori-controller | WAL |
| `tls-iori-wal-observer-to-postgres-client` | client | iori-postgres | iori-controller | WAL |
