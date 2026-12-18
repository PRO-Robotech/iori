# Первое федеративное удостоверение Kaname в Kind

Подготовьте одноузловой Kind, CloudNativePG, OpenBao и cert-manager.
До установки Kaname дождитесь завершения релизов `bao-agent-keys`,
`bao-certificates`, `bao-cnpg-profile` и `kaname-mailbox` в `prt-kaname`.
Укажите в `IORI_BUNDLE` путь к проверенной поставке Iori,
в `IORI_ADAPTER_IMAGE` — digest входящего в неё образа Iori Adapter,
а в `KANAME_IMAGE` — digest образа Kaname ревизии
`f564026b1a9776b19a08a781a6ddbbd8fe239764`.

```bash
prerequisites="$IORI_BUNDLE/deploy/kind-mvp/prerequisites"

helm install iori-kind-identity "$prerequisites/helm/kind-identity" \
  --namespace prt-kaname --create-namespace --wait --timeout 4m \
  --set-string "image=$IORI_ADAPTER_IMAGE"

helm install kaname "$prerequisites/helm/kaname-installation-0.1.13.tgz" \
  --namespace prt-kaname --create-namespace --wait --timeout 12m \
  -f "$prerequisites/kind-kaname.yaml" \
  -f "$prerequisites/helm/kind-identity/kaname-publication.yaml" \
  --set-string "kaname.image=$KANAME_IMAGE" \
  --set-string "publication.adapterImage=$IORI_ADAPTER_IMAGE" \
  --set-file "publication.manifests.iori\.iam\.yaml=$IORI_BUNDLE/contracts/kaname-catalog.iam.yaml" \
  --set-file "publication.manifests.iori-installation\.iam\.yaml=$IORI_BUNDLE/contracts/kaname-installation.iam.yaml"
```

При установке из исходного дерева той же ревизии возьмите два файла IAM
из `deploy/kaname/iori.iam.yaml` и `deploy/kaname/iori-installation.iam.yaml`.
Откройте оператору Helm чтение публичных ConfigMap, сертификатов cert-manager
и объектов Kubernetes API, необходимых для установки. Листовые сертификаты и
ключи поступают в Pod из Secret cert-manager. Установочный SHA-256 открытого
bootstrap PEM поступает из `prt-kaname/bao-certificates-public`, а CA
публикует `prt-kaname/bao-certificates-trust`.

При установке Helm читает `Service/default/kubernetes` и одноимённый
EndpointSlice. Требуется один готовый адрес IPv4 с портом HTTPS 6443.
Чарт сохраняет адрес в неизменяемом ConfigMap. Правило egress разрешает
Job только этот адрес `/32` и TCP 6443. Post-install Job `iori-kind-identity`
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

Значения `kaname-publication.yaml` добавляют публичный IAM-манифест
служебной учётной записи `svaf64f2e840c05dbaf8` и проецируют все три
манифеста поставки из одного ConfigMap. Kaname проверяет публичный
отпечаток и подготовку модели в init-контейнерах, применяет посев при
старте и после этого начинает обслуживать запросы. Helm ждёт готовности
Deployment. [Входы и квитанция публикации Kaname](../../kaname/README.md)

## Хранение ключей подписи и TOTP

Kaname подключается к OpenBao через Unix-сокет
`/var/run/kaname/bao-private/agent.sock`. Agent использует отдельную роль
`kaname-signing` с аудиторией `iori://kind/kaname-signing`. Политика разрешает
создание с `CAS=0` и чтение отдельных записей в `signing` и `totp` внутри
`platform-secrets/prt-kaname`. Для TOTP она также разрешает чтение метаданных
и уничтожение версии через KV v2. При выводе поколения TOTP из обращения
OpenBao сохраняет метаданные, поэтому повторная запись с `CAS=0` не проходит.

При чистой установке политику создаёт инициализатор OpenBao. При повторном
снятии печати он сохраняет действующую политику. Обновление со старой
схемы TOTP этим профилем не поддерживается.
