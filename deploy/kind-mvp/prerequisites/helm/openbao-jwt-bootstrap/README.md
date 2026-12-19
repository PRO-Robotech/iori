# JWT-профиль OpenBao для Iori

## Kind v60

Устанавливайте родительские чарты по [последовательности установки Kind](../../../../../docs/deployment/openbao-kind.md#последовательность-установки). Релиз `prt-openbao/openbao` создаёт `ConfigMap/openbao-iori-jwt-bootstrap`. Инициализатор OpenBao применяет и публикует профиль до запуска Kaname. `installationId` этого комплекта — `iori-mvp`. Шаблон релиза (`deploy/platform/openbao/templates/login-profile.yaml`), код настройки JWT (`internal/kindidentity/bao_login.go`).

Источник доверия к JWKS — публичный `kaname-server.ca.crt` из запечатанной `prt-trust-manager/openbao-trust-source`. Bundle `trust-kaname-server` распределяет его под ключом `ca.crt` в `prt-openbao`, `prt-kaname` и `prt-iori`. Контроллер авторизации монтирует проекцию из `prt-openbao`. Iori восстанавливает точный `jwt-config.json` из опубликованного CA и сверяет UID каталога и SHA-256 CA и конфигурации. В неизменяемой квитанции `openbao-iori-jwt-bootstrap` остаются отпечатки и определения ролей. Публикация JWT-квитанции (`internal/kindidentity/bao_login_public.go`), [проверка при установке Iori](../../../../iori/templates/_vault-projection-readback.tpl).

Issuer закреплён на `https://kaname.prt-kaname.svc.cluster.local:9096`, а JWKS — на `https://kaname-internal.prt-kaname.svc.cluster.local:9097/.well-known/kaname/jwks.json`. Разрешён алгоритм ES256. `skip_jwks_validation` используется при первичной записи. Вход JWT проверяет подпись по JWKS, точный issuer и аудиторию. OpenBao выдаёт токен на срок до 5 секунд без политики `default`.

- `iori-workload/kaname` принимает `kaname_principal_type=service_account` с аудиторией `https://openbao.prt-openbao.svc.cluster.local:8200/workload`. Политика `iori-workload-v1-<kaname_sa_key_id>` выбирается по подписанному ID ключа. Доступ к значениям появляется после публикации соответствующей ACL.
- `iori-kind/kaname` активирует `openbao-authorization-controller` после подтверждения регистрации OAuth-клиента `vault` в Kaname. Для аудитории `https://openbao.prt-openbao.svc.cluster.local:8200` роль закрепляет `client_id` зарегистрированного клиента и `kaname_principal_type=user`. Политика выводится по `installationId` и `sub`. Контроллер проверяет действующий профиль и публикует результат проверки проекции. Код активации (`internal/kindidentity/bao_authorization.go`).

SHA-256 ревизии хеширует поля `iori-openbao-jwt-profile-input-v1`, имя mount, `jwt-config.json`, определение его роли и отложенную конфигурацию пользовательской роли. Последнее поле для `iori-workload` пустое. SHA-256 профиля хеширует `iori-openbao-profile-v1`, origin OpenBao, пустой namespace, имя mount, `kaname` и ревизию с префиксом `sha256:`. В обоих случаях разделитель полей — байт NUL. Результат записывается с префиксом `sha256:` и 64 строчными шестнадцатеричными символами.

## Отдельный чарт с сертификатами из `bao-certificates`

Этот режим самостоятельного чарта использует `baoCertificates=true` и требует релиз `openbao-jwt-authority` в `prt-openbao`. Источник — неизменяемый `prt-kaname/bao-certificates-trust` отдельного релиза `bao-certificates` с полем `kaname-server.ca.crt`. Чарт проверяет владельца и записывает UID источника в аннотацию `iori.pro-robotech.io/kaname-ca-configmap-uid`. Передайте тот же `installationId`, что и у Iori. Профиль содержит публичный CA, `jwt-config.json`, определения обеих ролей и отложенный профиль пользователя. Параметр `kindMaterials` удалён. [Валидация отдельного чарта](templates/prepare.yaml), [его сертификаты](../bao-certificates/README.md#отдельный-чарт-bao-certificates).

## Отдельная установка с внешним публичным CA

```bash
prereq="$PWD/deploy/kind-mvp/prerequisites"
helm install openbao-materials "$prereq/helm/provider-materials" \
  -n prt-openbao --create-namespace --wait --set profile=openbao
helm install openbao-jwt-authority "$prereq/helm/openbao-jwt-bootstrap" \
  -n prt-openbao --wait --set-file kanameCaPem="$KANAME_CA"
```

Передайте один публичный CA в OpenBao и установку Kaname. Проверьте цепочку и оба имени служб с `openssl verify -x509_strict`. При отдельном HTTPS origin передайте `--set-string "kanameIssuer=$KANAME_OAUTH_ISSUER"`. Используйте то же значение в `kaname.authn.tokenSigning.issuer`. [Расширения сертификатов OpenSSL](https://docs.openssl.org/3.4/man5/x509v3_config/).

В этом режиме неизменяемый `openbao-iori-jwt-bootstrap` содержит публичные `kaname-ca.crt`, `jwt-config.json` и `jwt-role.json`. Проверка OpenBao сверяет точный mount, конфигурацию и роль. Проверка готовности Kaname читает discovery и ES256 JWKS после запуска issuer. [Профиль проекции](../../../../iori/README.md#нативная-проекция-vault).

Для пользовательских политик задайте `humanTokenPolicies.installationId` и `humanTokenPolicies.clientId` из подтверждённой регистрации OAuth-клиента Kaname для Vault. Профиль применяется с закрытым стартовым каталогом проекции без Identity-субъектов. Роль принимает подписанные `client_id` закреплённого клиента и `kaname_principal_type=user`. Единственная политика имеет вид `iori-human-v1-<sha256(installationId)>-{{.sub}}`. Роль выставляет `token_no_default_policy=true`.

Для регистрации клиента при первом запуске задайте `humanTokenPolicies.installationId` и `humanTokenPolicies.deferred=true`. OpenBao конфигурирует `iori-kind` и оставляет пользовательскую роль для активации после OAuth enrollment. Чарт D5 включает `projectionCertificateAuth.humanIdentityLookup` и `projectionCertificateAuth.humanRoleActivation` для закрытого каталога той же установки. Init `openbao-readback` читает подтверждённый `client-id` в `/etc/iori-vault-oauth/client-id`, создаёт отсутствующую роль и записывает проверенную пару `installationId` и `clientId` в `profile.json`. При повторном запуске он сверяет установленную роль. [Профиль проекции](../../../../iori/README.md#нативная-проекция-vault).

Защищённый маршрут Iori проверяет единственную аудиторию, прямой пользовательский токен и точного клиента перед передачей JWT в OpenBao. Чтение Identity требует разрешения на `identity/lookup/entity` с точными `alias_name` и `alias_mount_accessor`. Самоинициализация D5 устанавливает этот ACL по accessor от `iori-kind`. [Конфигурация JWT OpenBao 2.7.3](https://github.com/openbao/openbao/blob/v2.7.3/internal/builtin/credential/jwt/path_config.go#L302-L405), [проверка логина](https://github.com/openbao/openbao/blob/v2.7.3/internal/builtin/credential/jwt/path_login.go#L126-L175).
