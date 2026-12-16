# JWT-профиль OpenBao для Iori

## Публикация профиля для контроллера OpenBao

После публикации ConfigMap `prt-kaname/bao-certificates-trust` релизом `bao-certificates`
установите профиль с тем же `installationId`, что и у Iori.

```bash
prereq="$PWD/deploy/kind-mvp/prerequisites"
helm install --create-namespace --wait openbao-jwt-authority "$prereq/helm/openbao-jwt-bootstrap" \
  -n prt-openbao --set baoCertificates=true \
  --set-string "installationId=$IORI_INSTALLATION_ID"
```

Чарт публикует неизменяемый ConfigMap `prt-openbao/openbao-iori-jwt-bootstrap`.
`kaname-ca.crt` берётся из публичного `kaname-server.ca.crt`.
`jwt-config.json` закрепляет issuer `https://kaname.prt-kaname.svc.cluster.local:9096`,
JWKS и ES256. Контроллер использует `jwt-workload-role.json` для роли `kaname`
в `iori-workload`. `jwt-role.json` и `jwt-human-token-policies.json` описывают
отложенную роль `iori-kind`, которую активируют после получения подтверждённого
ID клиента Vault OAuth. Оба профиля задают срок жизни токена до 5 секунд.

Аннотация `iori.pro-robotech.io/kaname-ca-configmap-uid` закрепляет UID источника CA.
Ревизии хешируют точные байты строки префикса `iori-openbao-jwt-profile-input-v1`,
имени mount, `jwt-config.json`, файла соответствующей роли и файла отложенной роли
или пустого поля для `iori-workload`. Поля разделяет байт NUL. Digest профиля
хеширует поля `iori-openbao-profile-v1`, `https://openbao.prt-openbao.svc.cluster.local:8200`,
пустой namespace, имя mount, `kaname` и строку ревизии с префиксом `sha256:`.
Оба результата записываются как `sha256:` и 64 строчных шестнадцатеричных символа.

Параметр `kindMaterials` удалён. Чарт читает публичный CA из ConfigMap, поэтому в Kind для получения CA ему не нужны права на чтение Secret.

## Установка с внешним публичным CA

```bash
prereq="$PWD/deploy/kind-mvp/prerequisites"
helm install openbao-materials "$prereq/helm/provider-materials" \
  -n prt-openbao --create-namespace --wait --set profile=openbao
helm install openbao-jwt-authority "$prereq/helm/openbao-jwt-bootstrap" \
  -n prt-openbao --wait --set-file kanameCaPem="$KANAME_CA"
```

Передайте один публичный CA в OpenBao и установку Kaname. Проверьте цепочку и оба имени служб с `openssl verify -x509_strict`. При отдельном HTTPS origin передайте `--set-string "kanameIssuer=$KANAME_OAUTH_ISSUER"`. Используйте то же значение в `kaname.authn.tokenSigning.issuer`. [Расширения сертификатов OpenSSL](https://docs.openssl.org/3.4/man5/x509v3_config/)

OpenBao может стартовать до Kaname. `skip_jwks_validation` относится к первичной записи конфигурации. При входе OpenBao проверяет подпись по закреплённым JWKS, issuer и аудиторию `https://openbao.prt-openbao.svc.cluster.local:8200`. Роль выдаёт токен на срок до 5 секунд без политики `default`. [Конфигурация JWT в OpenBao 2.7.3](https://github.com/openbao/openbao/blob/v2.7.3/internal/builtin/credential/jwt/path_config.go#L302-L405)

Неизменяемый ConfigMap `openbao-iori-jwt-bootstrap` содержит публичные `kaname-ca.crt`, `jwt-config.json` и `jwt-role.json`. Проверка локальной конфигурации OpenBao читает по ним точный mount, config и role. Отдельная проверка готовности Kaname читает discovery и ES256 JWKS после запуска issuer. [Профиль проекции](../../../../iori/README.md#нативная-проекция-vault)

Для нативных пользовательских политик задайте `humanTokenPolicies.installationId`
и `humanTokenPolicies.clientId` из подтверждённой регистрации OAuth-клиента
Kaname для Vault. Этот профиль применяется с закрытым стартовым каталогом
проекции без заданных Identity-субъектов. Роль допускает подписанные
`client_id` закреплённого клиента и `kaname_principal_type=user`. Единственная
политика токена выводится как `iori-human-v1-<sha256(installationId)>-{{.sub}}`.
Роль устанавливает `token_no_default_policy=true`.

Для регистрации клиента при первом запуске задайте `humanTokenPolicies.installationId`
и `humanTokenPolicies.deferred: true`. OpenBao настраивает `iori-kind` и оставляет
`auth/iori-kind/role/kaname` для активации после OAuth enrollment. Чарт D5
должен включить `projectionCertificateAuth.humanIdentityLookup` и
`projectionCertificateAuth.humanRoleActivation` для закрытого каталога той же установки.
Init `openbao-readback` получает только `client-id` из неизменяемого результата
регистрации Vault OAuth по пути `/etc/iori-vault-oauth/client-id`. Он создаёт
отсутствующую роль, читает её и записывает проверенную пару `installationId` и
`clientId` в `profile.json`. При повторном запуске он сверяет установленную роль.
[Профиль проекции](../../../../iori/README.md#нативная-проекция-vault)

OpenBao проверяет наличие закреплённой аудитории. Проверку единственной
аудитории, прямого пользовательского токена и точного клиента выполняет
защищённый маршрут Iori до передачи JWT в OpenBao. [Проверка логина OpenBao 2.7.3](https://github.com/openbao/openbao/blob/v2.7.3/internal/builtin/credential/jwt/path_login.go#L126-L175)

Политики Identity проверяются по конкретному alias и удостоверенному
accessor его mount. Для этой проверки профильному читателю нужен отдельный
допуск к логической операции `identity/lookup/entity` с обязательными
`alias_name` и `alias_mount_accessor`. Самоинициализация D5 устанавливает
этот ACL по accessor, который вернул `iori-kind`.

JWT bootstrap создаёт mount `iori-workload` с ролью `kaname` для аудитории `https://openbao.prt-openbao.svc.cluster.local:8200/workload`. Роль принимает только `kaname_principal_type=service_account` и выбирает политику `iori-workload-v1-<kaname_sa_key_id>` по подписанному ID ключа. Определение роли хранится в `jwt-workload-role.json`. Доступ к значению появится после публикации соответствующей ACL контроллером. Политики и привязки для приложений при установке отсутствуют. [Шаблоны политик JWT в OpenBao](https://openbao.org/docs/api/auth/jwt/#acl-policy-templating-examples)
