# Сертификаты Iori на чистом Kind

Проверен пакет `0a8926d07a5fb7175a1044caec9fabf9e7f2238b` после установки всех 43 релизов. В таблицах указаны имена объектов Certificate. Роль подтверждена по подписанному сертификату X.509 из CertificateRequest. Закрытых ключей и значений секретов в отчёте нет.

## Что изменилось в prt-iori

Количество сертификатов сократилось с **74 до 33**. Это на 41 сертификат меньше, или на 55,4 %. Остались 25 клиентских, 4 серверных сертификата и 4 ключа для подписи. 30 используются действующими контейнерами или CNPG, ещё три нужны только при инициализации.

У сервера в конце имени стоит `-server`, у клиента — `-client`. В паре `tls-iori-api-to-proxy-client` и `tls-iori-proxy-to-api-client` по имени видно, кто устанавливает соединение. Для двойного назначения используется `-peer`, для подписи — `-signer`.

Каждая из двух реплик API предъявила `tls-iori-api-server` на четырёх портах. На девяти портах proxy проверен `tls-iori-proxy-server`. Всего проверено 17 соединений TLS 1.3. Миграция, репликация, наблюдение за WAL и доступ к OpenBao с разными политиками сохраняют отдельные полномочия.

## Получатели в prt-iori

Привязки проверены по ссылкам на Secret в томах Pod и настройках CNPG. Названия части Secret сохранены для совместимости с потребителями. В последнем столбце каждая ссылка имеет вид ServiceAccount/контейнер либо CNPG/поле.

| Certificate | Роль | Secret | Потребители |
|---|---|---|---|
| `tls-iori-acl-controller-to-api-client` | Клиент | `tls-iori-acl-controller-to-api-client` | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-acl-controller-to-openbao-metadata-client` | Клиент | `tls-iori-projection-reconcile-metadata` | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-acl-controller-to-openbao-profile-client` | Клиент | `tls-iori-projection-reconcile-profile` | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-acl-controller-to-postgres-client` | Клиент | `tls-iori-postgres-vault-projection-reconcile` | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-acl-controller-to-proxy-client` | Клиент | `tls-iori-acl-controller-to-proxy-client` | `iori-vault-projection-reconcile/iori-vault-projection-owner` |
| `tls-iori-api-route-signer` | Подпись | `tls-api-route-proof` | `iori-api/iori-api` |
| `tls-iori-api-server` | Сервер | `tls-iori-api-server` | `iori-api/iori-api` |
| `tls-iori-api-to-application-publisher-client` | Клиент | `tls-application-publisher-client` | `iori-api/iori-api` |
| `tls-iori-api-to-kaname-client` | Клиент | `tls-iori-api-to-kaname-client` | `iori-api/iori-api` |
| `tls-iori-api-to-postgres-client` | Клиент | `tls-iori-postgres-api` | `iori-api/iori-api` |
| `tls-iori-api-to-proxy-client` | Клиент | `tls-iori-api-to-proxy-client` | `iori-api/iori-api` |
| `tls-iori-bootstrap-to-kaname-client` | Клиент | `tls-kaname-internal` | `iori-oauth-initializer/enroll` (только при инициализации) |
| `tls-iori-controller-admission-server` | Сервер | `tls-native-admission` | `iori-controller/iori-controller` |
| `tls-iori-controller-to-api-client` | Клиент | `tls-controller` | `iori-controller/iori-controller` |
| `tls-iori-controller-to-postgres-client` | Клиент | `tls-iori-controller-to-postgres-client` | `iori-controller/iori-controller` |
| `tls-iori-controller-to-proxy-client` | Клиент | `tls-iori-controller-to-proxy-client` | `iori-controller/iori-controller` |
| `tls-iori-controller-workload-signer` | Подпись | `tls-workload-owner` | `iori-controller/iori-controller` |
| `tls-iori-migrator-to-postgres-client` | Клиент | `tls-iori-postgres-migrate` | `iori-api/iori-migrate` |
| `tls-iori-oauth-bootstrap-to-kaname-client` | Клиент | `tls-iori-oauth-mint` | `iori-oauth-initializer/enroll` (только при инициализации) |
| `tls-iori-postgres-replication-client` | Клиент | `tls-iori-postgres-replication` | `CNPG/replicationTLSSecret`, `iori-proxy/genesis`, `iori-proxy/iori-proxy` |
| `tls-iori-postgres-server` | Сервер | `tls-iori-postgres-server` | `CNPG/serverTLSSecret`, `iori-proxy/genesis`, `iori-proxy/iori-proxy` |
| `tls-iori-proxy-delivery-signer` | Подпись | `tls-delivery-proof` | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-internal-client` | Клиент | `tls-iori-proxy-internal-client` | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-server` | Сервер | `tls-iori-proxy-server` | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-api-client` | Клиент | `tls-iori-proxy-to-api-client` | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-kaname-client` | Клиент | `tls-iori-proxy-to-kaname-client` | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-openbao-metadata-client` | Клиент | `tls-iori-projection-proof-metadata` | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-openbao-profile-client` | Клиент | `tls-iori-projection-proof-profile` | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-to-postgres-client` | Клиент | `tls-iori-proxy-to-postgres-client` | `iori-proxy/iori-proxy` |
| `tls-iori-proxy-vault-projection-signer` | Подпись | `tls-vault-projection-proof-signing` | `iori-proxy/iori-proxy` |
| `tls-iori-registration-to-kaname-client` | Клиент | `tls-kaname-registration-reader` | `iori-api/iori-api` |
| `tls-iori-wal-genesis-to-postgres-client` | Клиент | `tls-iori-postgres-wal-genesis-consumer` | `iori-proxy/genesis` (только при инициализации) |
| `tls-iori-wal-observer-to-postgres-client` | Клиент | `tls-iori-postgres-wal-observer` | `iori-proxy/genesis`, `iori-proxy/iori-proxy` |

## Остальные службы стенда

Во всех девяти пространствах имён готовы 60 сертификатов и 60 Issuer. У 58 рабочих сертификатов разные публичные ключи. Их цепочки через 25 промежуточных центров сходятся к одному корню OpenBao. Два начальных сертификата позволяют поднять сам OpenBao до включения его PKI.

| Namespace | Certificate | Роль |
|---|---|---|
| `prt-cnpg` | `tls-cnpg-webhook-server` | Сервер |
| `prt-envoy` | `tls-envoy-gateway-peer` | Клиент и сервер |
| `prt-envoy` | `tls-envoy-peer` | Клиент и сервер |
| `prt-envoy` | `tls-envoy-rate-limit-peer` | Клиент и сервер |
| `prt-envoy` | `tls-public-gateway-server` | Сервер |
| `prt-kaname` | `tls-envoy-to-kaname-client` | Клиент |
| `prt-kaname` | `tls-kaname-bootstrap-seeder-client` | Клиент |
| `prt-kaname` | `tls-kaname-bootstrap-signer` | Подпись |
| `prt-kaname` | `tls-kaname-client` | Клиент |
| `prt-kaname` | `tls-kaname-mailbox-server` | Сервер |
| `prt-kaname` | `tls-kaname-postgres-server` | Сервер |
| `prt-kaname` | `tls-kaname-server` | Сервер |
| `prt-kaname` | `tls-kaname-to-postgres-migrator-client` | Клиент |
| `prt-kaname` | `tls-kaname-to-postgres-replication-client` | Клиент |
| `prt-kaname` | `tls-kaname-to-postgres-role-writer-client` | Клиент |
| `prt-kaname` | `tls-kaname-to-postgres-runtime-client` | Клиент |
| `prt-kyverno` | `tls-kyverno-admission-server` | Сервер |
| `prt-kyverno` | `tls-kyverno-cleanup-server` | Сервер |
| `prt-observability` | `tls-victoria-operator-webhook-server` | Сервер |
| `prt-oci-publish` | `tls-application-publisher-server` | Сервер |
| `prt-oci-publish` | `tls-iori-application-publisher-signer` | Подпись |
| `prt-openbao` | `tls-kube-apiserver-to-iori-controller-client` | Клиент |
| `prt-openbao` | `tls-openbao-bootstrap-ca` | Удостоверяющий центр |
| `prt-openbao` | `tls-openbao-bootstrap-server` | Сервер |
| `prt-openbao` | `tls-openbao-server` | Сервер |
| `prt-zot` | `tls-iori-launch-publisher-signer` | Подпись |
| `prt-zot` | `tls-zot-server` | Сервер |

## Сверка пакета

Значение SHA-256 файла `SHA256SUMS` равно `b7cb43ac8182e3c058c4e01a42b19092b67088a2b8f3991223ee2ecd9f261e37`. Этот отчёт подтверждает проверку сертификатов на тестовом стенде. Для выпуска production v1 нужен отдельный протокол приёмки и доверенные подписи.
