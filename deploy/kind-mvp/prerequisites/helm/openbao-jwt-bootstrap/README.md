# JWT-профиль OpenBao для Iori

До первого запуска OpenBao 2.7.3 на новом PVC установите материалы провайдера и этот чарт. OpenBao создаёт JWT mount по `openbao-kind.yaml` и применяет `auth/iori-kind/config` и `auth/iori-kind/role/kaname` своим `initialize`. [Самоинициализация OpenBao](https://openbao.org/docs/configuration/self-init/)

```bash
prereq="$PWD/deploy/kind-mvp/prerequisites"
helm install openbao-materials "$prereq/helm/provider-materials" \
  -n prt-openbao --create-namespace --wait --set profile=openbao
helm install openbao-jwt-authority "$prereq/helm/openbao-jwt-bootstrap" \
  -n prt-openbao --wait --set-file kanameCaPem="$KANAME_CA"
helm install openbao "$OPENBAO_CHART" -n prt-openbao --wait \
  -f "$prereq/openbao.yaml" -f "$prereq/openbao-kind.yaml"
```

Передайте один публичный CA в OpenBao и установку Kaname. Проверьте цепочку и оба имени служб с `openssl verify -x509_strict`. При отдельном HTTPS origin передайте `--set-string "kanameIssuer=$KANAME_OAUTH_ISSUER"`. Используйте то же значение в `kaname.authn.tokenSigning.issuer`. [Расширения сертификатов OpenSSL](https://docs.openssl.org/3.4/man5/x509v3_config/)

OpenBao может стартовать до Kaname. `skip_jwks_validation` относится к первичной записи конфигурации. При входе OpenBao проверяет подпись по закреплённым JWKS, issuer и аудиторию `https://openbao.prt-openbao.svc.cluster.local:8200`. Роль выдаёт токен на срок до 5 секунд без политики `default`. [Конфигурация JWT в OpenBao 2.7.3](https://github.com/openbao/openbao/blob/v2.7.3/internal/builtin/credential/jwt/path_config.go#L302-L405)

Неизменяемый ConfigMap `openbao-iori-jwt-bootstrap` содержит публичные `kaname-ca.crt`, `jwt-config.json` и `jwt-role.json`. Проверка локальной конфигурации OpenBao читает по ним точный mount, config и role. Отдельная проверка готовности Kaname читает discovery и ES256 JWKS после запуска issuer. [Профиль проекции](../openbao-d5-bootstrap/README.md)

Тот же `initialize` создаёт отдельный JWT mount `iori-workload` с ролью `kaname` для аудитории `https://openbao.prt-openbao.svc.cluster.local:8200/workload`. Роль принимает только `kaname_principal_type=service_account` и выбирает политику `iori-workload-v1-<kaname_sa_key_id>` по подписанному ID ключа. Определение роли хранится в `jwt-workload-role.json`. Доступ к значению появится после публикации соответствующей ACL контроллером. Политики и привязки для приложений при установке отсутствуют. [Шаблоны политик JWT в OpenBao](https://openbao.org/docs/api/auth/jwt/#acl-policy-templating-examples)
