# Первое федеративное удостоверение Kaname в Kind

В поставке v60 родительский чарт `iori-kaname` версии 0.2.0 создаёт Job
`iori-kind-identity` внутри релиза `prt-kaname/kaname`. Это обычный Job,
завершения которого Helm дожидается с `--wait-for-jobs`. Для установки
используйте [каноническую последовательность](../../../../../docs/deployment/openbao-kind.md#последовательность-установки).

При установке Helm читает `Service/default/kubernetes` и одноимённый
EndpointSlice. Требуется один готовый адрес IPv4 с портом HTTPS 6443.
Чарт сохраняет адрес в неизменяемом ConfigMap. Правило egress разрешает
Job только этот адрес `/32` и TCP 6443. Job `iori-kind-identity`
использует проецируемый токен ServiceAccount и CA кластера. Он проверяет
issuer `https://kubernetes.default.svc.cluster.local`, опубликованный адрес
`https://<адрес узла>:6443/openid/v1/jwks` и совпадение `kid` с SHA-256 SPKI.
После изменения адреса узла одноузловой стенд устанавливают заново.
Профиль связывает
`system:serviceaccount:prt-iori:iori-controller` с аккаунтом
`acc1a18042d81fb438d6`, модулем `iori-controller-installation`,
учётной записью Kaname `kacho-iori-controller` и аудиторией
`https://iori-api-private.prt-iori.svc.cluster.local:9443`.

Job запечатывает `prt-kaname/iori-kind-identity` как неизменяемый ConfigMap с
`initial-federation.json`, `initial-federation.sha256` и `signer.kid`.
Срок установочного доверия составляет 46 часов с момента запечатывания.
Повтор Job подтверждает существующий intent для того же issuer, ключа и
параметров установки. ConfigMap содержит только публичное удостоверение.

Родительский чарт загружает три публичных IAM-манифеста из
`files/authority/` и проецирует их из одного `ConfigMap/kaname-authority-delivery`.
Манифест `iori-controller.iam.yaml` закрепляет служебную учётную запись
`svaf64f2e840c05dbaf8`. При начальной публикации Kaname сверяет
`initial-federation.sha256` из `ConfigMap/iori-kind-identity` и
`bootstrap-public.sha256` из `ConfigMap/bao-certificates-public`.
[Входы и квитанция публикации Kaname](../../kaname/README.md)

### Отдельный профиль федерации

Чарт в этом каталоге предназначен для отдельного профиля Kind с собственной
сборкой Kaname. В нём `iori-kind-identity` выполняется как Helm hook
`post-install`, а `kaname-publication.yaml` добавляет публичные входы
публикации в конфигурацию Kaname. [Шаблон отдельного профиля](templates/install.yaml)

## Хранение ключей подписи и TOTP

Kaname подключается к OpenBao через Unix-сокет
`/var/run/kaname/bao-private/agent.sock`. Agent проверяет TLS OpenBao по `ca.crt` из
`prt-kaname/trust-openbao-server` и использует отдельную роль
`kaname-signing` с аудиторией `iori://kind/kaname-signing`. Политика разрешает
создание с `CAS=0` и чтение отдельных записей в `signing` и `totp` внутри
`platform-secrets/prt-kaname`. Для TOTP она также разрешает чтение метаданных
и уничтожение версии через KV v2. При выводе поколения TOTP из обращения
OpenBao сохраняет метаданные, поэтому повторная запись с `CAS=0` не проходит.

При чистой установке политику создаёт инициализатор OpenBao. При повторном
снятии печати он сохраняет действующую политику. Для переноса существующих факторов TOTP требуется отдельная миграция.
