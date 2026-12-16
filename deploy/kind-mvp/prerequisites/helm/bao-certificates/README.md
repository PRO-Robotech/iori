# Сертификаты OpenBao для Kind

После запуска cert-manager 1.21.3 и настройки PKI и ролей Kubernetes Auth в
OpenBao 2.7.3 убедитесь, что релиз `openbao-materials` опубликовал в
`prt-openbao` неизменяемые ConfigMap `openbao-ca` и `openbao-pki`. Установите
чарт в шести namespace в порядке запуска инфраструктуры. Для `IORI_ADAPTER_IMAGE` используйте ссылку на
образ Iori Adapter с `@sha256:<digest>`.

```bash
helm install bao-certificates ./helm/bao-certificates -n prt-openbao --create-namespace --wait --timeout 10m --set-string "adapterImage=$IORI_ADAPTER_IMAGE"
helm install bao-certificates ./helm/bao-certificates -n prt-kaname --create-namespace --wait --timeout 10m --set-string "adapterImage=$IORI_ADAPTER_IMAGE"
helm install bao-certificates ./helm/bao-certificates -n prt-iori --create-namespace --wait --timeout 10m --set-string "adapterImage=$IORI_ADAPTER_IMAGE"
helm install bao-certificates ./helm/bao-certificates -n prt-zot --create-namespace --wait --timeout 10m --set-string "adapterImage=$IORI_ADAPTER_IMAGE"
helm install bao-certificates ./helm/bao-certificates -n prt-oci-publish --create-namespace --wait --timeout 10m --set-string "adapterImage=$IORI_ADAPTER_IMAGE"
helm install bao-certificates ./helm/bao-certificates -n prt-envoy --create-namespace --wait --timeout 10m --set-string "adapterImage=$IORI_ADAPTER_IMAGE"
```

Установка ждёт завершения Job `bao-certificates-verify`. Kubernetes запускает его,
когда необходимые `tls.crt` доступны для проекции. Job проверяет локальные
сертификаты в `/var/run/iori/bao-certificates/<роль>.crt` по публичным файлам
`root.crt` и `<роль>.issuer.crt` в том же каталоге.

Приложения получают публичные материалы из локального ConfigMap
`bao-certificates-trust`. Для настройки `clientIssuers` указывайте только
`<роль клиента>.ca.crt` разрешённых клиентских ролей. Общий `root.crt` используется
как якорь цепочки.

В `prt-oci-publish` доверенный компонент платформы использует
`tls-application-publisher` для подписи готовых образов. У сертификата
отдельный постоянный ключ ECDSA P-256. Сертификат
`tls-application-publisher-server` обслуживает HTTPS по адресу
`application-publisher.prt-oci-publish.svc.cluster.local` и использует
собственный ключ с ротацией. Job проверяет оба сертификата и публикует
открытый ключ подписи в неизменяемом ConfigMap `application-publisher-public`
под единственным ключом `publisher-public.pem`. В локальном
`bao-certificates-trust` также доступны `zot-server.ca.crt` и
`application-publisher-client.ca.crt`. Выделенный mTLS-клиент в `prt-iori`
использует `tls-application-publisher-client` c URI
`spiffe://iori-kind.local/owners/application-publication-client` и проверяет
сервер по `application-publisher-server.ca.crt`.
