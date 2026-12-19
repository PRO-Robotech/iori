# Публикация образов приложений Iori в Kind

В [порядке установки Kind](../../../../../docs/deployment/openbao-kind.md#последовательность-установки) родительский чарт `iori-oci-publish` устанавливается после Kaname. Релиз `application-publisher` включает внутренний HTTPS-сервис и сертификаты в `prt-oci-publish`. Для работы требуются Zot, сборочный TLS-реестр и опубликованные в `prt-kaname` открытые данные федерации. Iori API обращается к издателю с клиентским сертификатом после проверки полномочий в Kaname.

Оба образа должны быть доступны узлам Kind по точным ссылкам `@sha256`.
Образ адаптера должен содержать команду `application-publisher`. Образ
публикации содержит Skopeo и Cosign v3.1.6. Укажите в `source.registry`
доверенный `IPv4:port`. Сертификат bootstrap-реестра должен содержать этот
IPv4 в SAN. В `source.caPEM` передаётся открытая цепочка CA для реестра.

Job `iori-kind-identity` входит в релиз `kaname`. Helm сверяет неизменяемую ConfigMap `iori-kind-identity-config`, доверенные CA из Bundle trust-manager, адреса
Service Kubernetes и Zot и готовые адреса в `default/kubernetes` EndpointSlice.
Чарт сверяет единственный готовый IPv4-адрес API с ранее опубликованным
адресом федерации. Для подключения к API NetworkPolicy разрешает только
этот `/32` и TCP 6443. Клиент проверяет имя `kubernetes.default.svc` и CA
кластера. При смене адреса одноузловой стенд устанавливают заново. Контроллер
доступен Iori API из `prt-iori` по адресу
`application-publisher.prt-oci-publish.svc.cluster.local:443`. Его ключ
HTTPS выдаёт cert-manager. Контроллер использует короткоживущее удостоверение
Kubernetes для чтения и создания Job и ServiceAccount в `prt-oci-publish`.

Сервис создаёт Job по поступившему запросу. Pod Job получает отдельный
сертификат подписи `tls-iori-application-publisher-signer` из Secret
`tls-application-publisher`, а также короткоживущий
токен своей учётной записи для Zot. Правила сети разрешают Job читать
bootstrap-реестр, публиковать в Zot и обращаться к кластерному DNS.
`helm install --wait` подтверждает готовность управляющего сервиса и
завершается до поступления заявок на публикацию.
