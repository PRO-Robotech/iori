# Регистрация OAuth-клиента портала Iori

Установите релиз после готовности Kaname и завершения начальной публикации каталога. Его Job регистрирует один confidential client с точным HTTPS callback портала. Он передаёт OAuth ID и секрет непосредственно в заранее созданный `Secret/iori-portal-oauth`. Job получает только `get` и `update` по имени этого Secret. Генерируемый Kaname пароль отсутствует в values, конфигурации и логах установки.

Закрепите в values Iori origin портала, issuer Kaname и аудиторию. Передайте ту же аудиторию в `KANAME_INTERACTIVE_CLIENT_AUDIENCE` при установке Kaname. Профиль использует штатный REST порт Kaname 9098 и внутренний gRPC порт 9091. Подготовьте два краткоживущих клиентских листа внутреннего CA Kaname с отдельными ключами. Mint принимает `spiffe://kaname.local/ns/prt-kaname/sa/kacho-bootstrap-seeder`. Регистрация использует `spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway`. Добавьте `prt-iori/kacho-api-gateway=edge@internal` в `authn.moduleIdentities` и его URI в `authn.trustedForwarderSANs`. Идентичность Envoy для браузерного входа сохраняет отдельный CA и пару `prt-kaname/kacho-api-gateway`. Для адреса API Kubernetes укажите Service IP из SAN API-сервера. Если CNI проверяет трафик после DNAT, добавьте точный адрес и порт API-сервера на узле.

```bash
helm install iori-portal-enrollment "$prereq/helm/kaname-portal-enrollment" \
  -n prt-iori --create-namespace --wait=watcher --wait-for-jobs -f "$ENROLLMENT_VALUES" \
  --set-file "materialFiles.kaname-ca\.pem=$ENROLLMENT_PKI/kaname-ca.pem" \
  --set-file "materialFiles.mint\.crt=$ENROLLMENT_PKI/mint.crt" \
  --set-file "materialFiles.mint\.key=$ENROLLMENT_PKI/mint.key" \
  --set-file "materialFiles.edge\.crt=$ENROLLMENT_PKI/edge.crt" \
  --set-file "materialFiles.edge\.key=$ENROLLMENT_PKI/edge.key"
```

При установке Iori укажите `portal.materialFiles.oauth-client-secret.secretName=iori-portal-oauth` и `key=oauth-client-secret`. При пустом `portal.kaname.clientId` чарт считывает только именованный Secret в namespace Iori, проверяет метки установки, issuer, audience и callback. Он проецирует секрет только в портал, а OAuth ID в API как `/var/run/iori/api/kaname-portal-client-id`. В `config.json` API укажите этот путь в `runtime.publicPortalClientIdFile`. Та же аудитория задаётся в `runtime.publicKaname.audience` и в доверенном профиле CLI. Ротацию проводите новым `helm install` с новым именем релиза и Secret.

Если исход регистрации неизвестен, Job оставляет идентификатор попытки в Secret. Перед восстановлением остановите старую попытку и сверьте отсутствие выпущенного Secret, точное имя клиента, UID Secret и метку попытки в Kaname. Штатный Get не возвращает одноразовый пароль. При подтверждённой потерянной выдаче оператор отзывает именно эту невостребованную регистрацию и создаёт новую установку с новым именем Secret. При неоднозначном владении сохраните текущую запись для разбора. Смена действующего клиента требует новой регистрации, переключения портала, API и CLI, затем отзыва прежнего клиента.
