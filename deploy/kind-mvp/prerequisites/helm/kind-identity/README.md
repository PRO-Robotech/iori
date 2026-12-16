# Первое федеративное удостоверение Kaname в Kind

Установите чарт после запуска одноузлового Kind и до релиза Kaname.

```bash
helm install iori-kind-identity ./kind-identity --namespace prt-kaname \
  --create-namespace --wait --timeout 4m \
  --set-string "image=$IORI_ADAPTER_IMAGE"
```

`IORI_ADAPTER_IMAGE` должен содержать digest образа Iori с командой `kind-identity`.
Post-install Job завершится до успешного возврата Helm. Дальше используйте профиль
Kaname с нативным источником первого федеративного удостоверения.

Чарт по умолчанию использует модуль `iori-controller-installation`, системный Account
`acc1a18042d81fb438d6`, служебную учётную запись `kacho-iori-controller` и private
аудиторию Iori. При изменении `federation.module`, `accountId` или
`serviceAccountName` сохраните соответствие манифесту посева Kaname.
`federation.audience` должна совпасть с приватной аудиторией Iori и входить в
список разрешённых аудиторий машинных токенов Kaname. Внешний субъект
`system:serviceaccount:prt-iori:iori-controller` закреплён профилем Kind.

Job использует доверенный CA Kubernetes и HTTPS Service `default/kubernetes`.
Он сверяет адрес JWKS из OIDC discovery с единственным Ready backend этого
Service, читает публичный RSA-ключ с того же API и проверяет SHA-256 SPKI по
`kid`. Установочный intent действует 46 часов с момента публикации. Kaname
разрешает не более 48 часов начального доверия.

После успешной проверки Job одной записью делает `prt-kaname/iori-kind-identity`
неизменяемым. ConfigMap содержит `initial-federation.json`,
`initial-federation.sha256` и `signer.kid`. Kaname использует точные байты JSON
и отпечаток при начальной публикации. Повтор запуска подтверждает существующий
intent только для того же issuer, ключа и параметров установки. Пароли,
приватные ключи и токены в ConfigMap не записываются.
