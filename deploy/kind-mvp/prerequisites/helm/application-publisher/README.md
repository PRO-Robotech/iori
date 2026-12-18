# Публикация образов приложений Iori в Kind

Релиз `application-publisher` устанавливает внутренний HTTPS-сервис в
`prt-oci-publish`. Ему нужны готовый релиз `bao-certificates` в том же
namespace, установленный Zot в `prt-zot` и доступный по TLS bootstrap-реестр.
Iori API обращается к сервису с клиентским сертификатом из своего релиза
`bao-certificates` после решения Kaname по запросу на публикацию.

```bash
helm install --create-namespace --wait --timeout 5m application-publisher ./application-publisher \
  --namespace prt-oci-publish \
  --set-string "adapterImage=$IORI_ADAPTER_IMAGE" \
  --set-string "toolingImage=$IORI_PUBLISHER_TOOLING_IMAGE" \
  --set-string "source.registry=$IORI_BOOTSTRAP_REGISTRY" \
  --set-file "source.caPEM=$IORI_BOOTSTRAP_REGISTRY_CA"
```

Оба образа должны быть доступны узлам Kind по точным ссылкам `@sha256`.
Образ адаптера должен содержать команду `application-publisher`. Образ
публикации содержит Skopeo и Cosign v3.1.6. Укажите в `source.registry`
доверенный `IPv4:port`. Сертификат bootstrap-реестра должен содержать этот
IPv4 в SAN. В `source.caPEM` передаётся открытая цепочка CA для реестра.

Установите `iori-kind-identity` в `prt-kaname` до этого релиза. Helm сверяет
неизменяемые `bao-certificates-trust` и `iori-kind-identity-config`, адреса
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
сертификат подписи `tls-application-publisher`, а также короткоживущий
токен своей учётной записи для Zot. Правила сети разрешают Job читать
bootstrap-реестр, публиковать в Zot и обращаться к кластерному DNS.
`helm install --wait` подтверждает готовность управляющего сервиса и
завершается до поступления заявок на публикацию.
