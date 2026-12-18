# Сертификаты OpenBao для Kind

[Инструкция стенда](../../../../../docs/deployment/openbao-kind.md) задаёт порядок
установки девяти экземпляров чарта и закрепляет образ адаптера по SHA-256.
Первый экземпляр в `prt-openbao` использует начальную роль подписи.
После выпуска сертификата проверка ждёт перехода сервера с начального TLS
на рабочий сертификат. Затем стартует контроллер политик OpenBao.

Остальные экземпляры обслуживают `prt-cnpg`, `prt-kaname`, `prt-iori`,
`prt-zot`, `prt-oci-publish`, `prt-envoy`, `prt-observability` и `prt-kyverno`.
Каждый использует свой Issuer и роль подписи с ограниченными именами.
В inventory поле `certificateName` задаёт имя объекта Certificate с префиксом
`tls-` и окончанием по назначению. Суффиксы `-server`, `-client` и `-peer`
соответствуют серверному TLS, клиентскому mTLS и двустороннему TLS плоскости
управления. Суффикс `-signer` используют ключи подписи. В `prt-iori` имя Secret совпадает с именем Certificate.
Это правило действует и в `iori-base`, и в `full`. У API, proxy, контроллеров
и PostgreSQL смена имени Secret не меняет роль подписи или права. В остальных
пространствах имя задаёт `secretName` или роль inventory. Для VictoriaMetrics Operator этот чарт
создаёт `Certificate/tls-victoria-operator-webhook-server` и `Issuer/bao-victoria-webhook`.
Штатный оператор читает `Secret/iori-victoria-operator-validation`. В его values
включён сервер валидации, а `extraObjects` строит правила по CRD самого архива.
Тест сравнивает все 27 правил и конфигурацию оператора со штатным выпуском 0.69.0.
CA подставляет cert-manager по имени Certificate.
В `prt-iori` cert-manager выпускает серверный сертификат webhook в Secret
`tls-iori-controller-admission-server`. Аннотация
`cert-manager.io/inject-ca-from: prt-iori/tls-iori-controller-admission-server`
указывает на одноимённый Certificate. Cainjector берёт CA из `ca.crt` этого Secret.
Значение `kindZotTrust=true` применимо к экземпляру в `prt-zot`.
Доверие к рабочему TLS сервера OpenBao
и открытые цепочки PKI публикуются в `openbao-ca` и `openbao-pki`
пространства `prt-openbao` при первой инициализации.

Установка ждёт завершения Job `bao-certificates-verify`. Kubernetes запускает его,
когда необходимые `tls.crt` доступны для проекции. Job проверяет локальные
сертификаты в `/var/run/iori/bao-certificates/<роль>.crt` по публичным файлам
`root.crt` и `<роль>.issuer.crt` в том же каталоге.

В `prt-iori` для базового профиля Kind используется
`--set-string certificateProfile=iori-base` при первой установке. Профиль выдаёт
36 сертификатов для конфигурации с прикладным API Gateway, локальным
планированием и проверкой проекции через `iori-proxy`. Job сверяет
SHA-256 списка ролей Helm со своим списком и
проверяет корень, CA и сертификат каждой роли перед публикацией двух наборов
пинов Iori. Профиль `full` используется по умолчанию и добавляет сертификаты
D5, удалённых владельцев контроллера и выделенного PostgreSQL-клиента проверки
проекции. В нативном релизе `prt-iori/iori` слушатель проверки проекции
работает в `iori-proxy` при обоих профилях сертификатов.

Приложения получают публичные материалы из локального ConfigMap
`bao-certificates-trust`. Для настройки `clientIssuers` используйте `<authority>.ca.crt` из
поля `authority` нужной клиентской роли. Получатель также проверяет URI клиента.
Общий `root.crt` подтверждает происхождение цепочки. Клиентский пул каждого
слушателя ограничен разрешёнными промежуточными CA.

Профили `iori-base` и `full` выпускают три сертификата шлюза в `prt-iori`.

| Certificate и Secret | CA | SAN |
|---|---|---|
| `tls-iori-gateway-server` | `backend-servers` | `iori-gateway.prt-iori.svc.cluster.local` |
| `tls-iori-gateway-to-kaname-client` | `kaname-internal` | `spiffe://kaname.local/ns/prt-iori/sa/kacho-iori-gateway` |
| `tls-iori-gateway-to-kaname-login-client` | `kaname-login-edge` | `spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway` |

Слушатель входа Kaname распознаёт существующий URI `kacho-api-gateway`.
CA `kaname-login-edge` публикуется через `peerTrust` в `prt-kaname`.

Для выпуска OAuth-клиентов используется единственный
`prt-iori/tls-iori-oauth-bootstrap-to-kaname-client` с URI
`spiffe://kaname.local/ns/prt-kaname/sa/kacho-bootstrap-seeder`.
Сертификат `tls-iori-bootstrap-to-kaname-client` нужен для второго
соединения с отдельным URI и правами.

В `prt-oci-publish` доверенный компонент платформы использует
`Secret/tls-application-publisher` для подписи готовых образов. Его выпускает
`Certificate/tls-iori-application-publisher-signer`. У сертификата
отдельный постоянный ключ ECDSA P-256. Сертификат
`tls-application-publisher-server` обслуживает HTTPS по адресу
`application-publisher.prt-oci-publish.svc.cluster.local` и использует
собственный ключ с ротацией. Job проверяет оба сертификата и публикует
открытый ключ подписи в неизменяемом ConfigMap `application-publisher-public`
под единственным ключом `publisher-public.pem`. В локальном
`bao-certificates-trust` также доступны `zot-server.ca.crt` и
`application-publisher-client.ca.crt`. Выделенный mTLS-клиент в `prt-iori`
использует `Certificate/tls-iori-api-to-application-publisher-client` с URI
`spiffe://iori-kind.local/owners/application-publication-client` и проверяет
сервер по `application-publisher-server.ca.crt`.
