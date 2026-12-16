# Сертификаты OpenBao для Kind

[Инструкция стенда](../../../../../docs/deployment/openbao-kind.md) задаёт порядок
установки девяти экземпляров чарта и закрепляет образ адаптера по SHA-256.
Первый экземпляр в `prt-openbao` использует начальную роль подписи.
После выпуска сертификата проверка ждёт перехода сервера с начального TLS
на рабочий сертификат. Затем стартует контроллер политик OpenBao.

Остальные экземпляры обслуживают `prt-cnpg`, `prt-kaname`, `prt-iori`,
`prt-zot`, `prt-oci-publish`, `prt-envoy`, `prt-observability` и `prt-kyverno`.
Каждый использует свой Issuer и роль подписи с ограниченными именами.
Значения `kindAdmission=true` и `kindZotTrust=true` применимы к экземплярам
в `prt-openbao` и `prt-zot` соответственно. Доверие к рабочему TLS сервера
и открытые цепочки PKI публикуются в `openbao-ca` и `openbao-pki`
пространства `prt-openbao` при первой инициализации.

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
