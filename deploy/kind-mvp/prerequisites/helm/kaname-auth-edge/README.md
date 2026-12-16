# Браузерный вход Kaname через Envoy

Чарт размещает формы регистрации, подтверждения почты и входа на том же HTTPS origin, что и OAuth Kaname. Общий `prt-envoy/public-gw` обслуживает HTTPS. Секция `kaname-auth` принимает точечный HTTPRoute из `prt-kaname` с браузерным входом и OAuth issuer. Учётную запись, сессию, проверку почты и OAuth-токены создаёт Kaname. Используйте ревизию Kaname из установочного профиля и Envoy Gateway v1.10.1 с включённым `Backend`. [Пины установки](../../README.md) · [Контракт Kaname](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/docs/content/api/auth-lane.mdx#L147-L171) · [Backend Envoy](https://gateway.envoyproxy.io/v1.10/tasks/traffic/backend/) · [Статические ответы Envoy](https://gateway.envoyproxy.io/v1.10/tasks/traffic/direct-response/)

## Профиль доверия

Чарт создаёт эти три ресурса в `prt-kaname` из явно переданных файлов:

- Секция `kaname-auth` общего Gateway использует TLS-сертификат с SAN публичного `hostname`. [Профиль общего Gateway](../public-gateway/README.md)
- `kanameServerCAConfigMap` содержит ключ `ca.crt` с корнем обоих серверных endpoint Kaname. Envoy сверяет имена `kaname-internal.prt-kaname.svc.cluster.local` и `kaname.prt-kaname.svc.cluster.local`.
- `loginClientTLSSecret` содержит клиентский ключ и лист `clientAuth` с URI `spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway` для штатного trust domain Kaname. Выпустите его от отдельного корня только для полосы входа. Закрепите этот корень в публичных материалах Kaname и в перечне issuer модульной личности.

Эта принадлежность края также распознаётся на привилегированном gRPC-слушателе. Его пул клиентских CA, остальные внутренние пулы и пулы выдачи должны исключать корень листа входа. В имеющемся standalone-пакете `tls.client.caCertificate` монтируется как `/etc/kaname/tls/client/ca.crt`. Его можно использовать для **отдельного публичного корня полосы входа**, а CA исходящего gRPC-вызова REST-фронта задать явной ссылкой на исходный внутренний корень:

```yaml
kaname:
  authn:
    login:
      cookieDomain: none
    clientIssuers:
      - internal=/etc/kaname/tls/server/ca.crt
      - login-edge=/etc/kaname/tls/client/ca.crt
    moduleIdentities:
      - prt-kaname/kacho-api-gateway=edge@login-edge
      - prt-iori/kacho-api-gateway=edge@internal
      - prt-kaname/kacho-kaname=edge@internal
    trustedForwarderSANs:
      - spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway
      - spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname
    tokenSigning:
      issuer: https://kaname.prt-kaname.svc.cluster.local:9096
  env:
    KANAME_LOGINLANE_SERVER_MTLS_CLIENTCAFILES: /etc/kaname/tls/client/ca.crt
    KANAME_REST_UPSTREAM_MTLS_CAFILES: /etc/kaname/tls/server/ca.crt
  inviteMail:
    caBundleFile: /etc/kaname/tls/server/ca.crt
```

Сохраните существующие необходимые записи `moduleIdentities`, корни и значения окружения. Init-контейнер Iori регистрирует OAuth-клиентов с отдельным листом `prt-iori/kacho-api-gateway`. Kaname проверяет этот лист по внутреннему корню и принимает переданного субъекта только при точном совпадении SAN в `trustedForwarderSANs`. Для браузерного листа действует отдельный корень `login-edge` и допуск к `:9100`. В данном профиле `tls.client.certificate` и `tls.client.privateKey` задают штатный исходящий лист самой службы. Файлу `tls.client.caCertificate` соответствует публичный корень входа. Проверьте на закреплённой ревизии, что лист Envoy проходит к `:9100` и отвергается на `:9091`, `:9099` и `:9096` при его явном предъявлении. В обычном соединении к `:9096` Envoy проверяет только серверную сторону. [Проверка issuer](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/internal/moduleidentity/moduleidentity.go#L350-L387) · [TLS-профили Kaname](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/deploy/values.prod.yaml#L656-L691)

## Установка на Kind

Для одного Kind используйте текущий issuer `https://kaname.prt-kaname.svc.cluster.local:9096`. Внутри кластера это имя штатного Service Kaname для портала и OpenBao. На машине браузера только это имя через локальную DNS-настройку ведёт в туннель Envoy. Входной Service — `public-gw-envoy` в `prt-envoy`. Сохраните один HTTPS origin при подготовке OpenBao, установке Kaname и выпуске настроек портала. Для текущего штатного профиля Envoy Gateway специальный переключатель DirectResponse не требуется. [Подготовка OpenBao](../openbao-jwt-bootstrap/README.md) · [Профиль Kaname](../../kaname/README.md) · [Статические ответы Envoy v1.10](https://gateway.envoyproxy.io/v1.10/tasks/traffic/direct-response/)

1. Подготовьте сертификат входа с SAN `kaname.prt-kaname.svc.cluster.local`, отдельную CA входа и подписанный ею лист Envoy. Установите Envoy Gateway и прочие предпосылки. При установке `openbao-jwt-authority` передайте `kanameIssuer=https://kaname.prt-kaname.svc.cluster.local:9096`. OpenBao использует отдельные внутренние адреса discovery и JWKS; документ discovery формируется Kaname по заданному issuer.
2. Установите Mailpit и Kaname штатными Helm-релизами. Добавьте YAML выше к значениям Kaname, передайте отдельный корень командой `--set-file "tls.client.caCertificate=$PKI/login-edge-ca.crt"` и сохраните существующие входы TLS, паролей и каталога. Проверьте публикацию Kaname и доступность discovery и JWKS по внутренним адресам.
3. Установите эти маршруты и их материалы одним Helm-релизом. Передайте в `PKI` каталог с закрытыми ключами и публичными сертификатами установки.

```sh
helm install kaname-auth-edge ./deploy/kind-mvp/prerequisites/helm/kaname-auth-edge \
  --namespace prt-kaname --wait \
  --set enabled=true,port=9096 \
  --set-string hostname=kaname.prt-kaname.svc.cluster.local \
  --set-string kanameServerCAConfigMap=kaname-server-ca \
  --set-string loginClientTLSSecret=kaname-login-edge-client \
  --set-file "materials.kanameServerCA=$PKI/kaname-ca.crt" \
  --set-file "materials.loginClientTLS.certificate=$PKI/login-edge.crt" \
  --set-file "materials.loginClientTLS.privateKey=$PKI/login-edge.key"
```

`edge.crt` и `edge.key` задают публичный TLS Envoy. `kaname-ca.crt` — исходный корень серверов Kaname. `login-edge.crt` и `login-edge.key` задают клиентский mTLS только к полосе входа. Публичный `login-edge-ca.crt` передаётся Kaname отдельно. Корневые приватные ключи остаются у владельца PKI. Helm хранит переданные приватные значения в материалах релиза; ограничьте доступ к ним и к Secret. При уже установленной и отдельно управляемой PKI допускаются ссылки на готовые ресурсы без `materials`.

Для локального браузера сохраните исходный hostname и порт, направив это единственное имя через изолированную тестовую DNS-настройку на 127.0.0.1. Проверка HTTPS использует CA публичного листа Envoy. Локальный туннель к существующему Service служит только транспортом для проверки.

```sh
kubectl -n prt-envoy port-forward --address=127.0.0.1 service/public-gw-envoy 9096:9096
```

```sh
curl --fail --cacert "$PKI/edge-ca.crt" \
  --resolve kaname.prt-kaname.svc.cluster.local:9096:127.0.0.1 \
  https://kaname.prt-kaname.svc.cluster.local:9096/.well-known/oauth-authorization-server
```

Для портала зарегистрируйте штатный confidential-клиент с точным HTTPS callback `/cli/v1/oauth/callback` и согласованной установочной аудиторией `KANAME_INTERACTIVE_CLIENT_AUDIENCE`. Портал в кластере обращается к штатному Service Kaname для обмена кода. [Формирование discovery](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/internal/handler/ceremonyhttp/discovery.go#L53-L94) · [OAuth Kaname](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/docs/content/api/oauth-ceremony.mdx#L14-L54) · [Настройка аудитории интерактивного клиента](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/cmd/kaname/wiring.go#L987-L1005)

### Профиль с отдельным DNS-именем issuer

При отдельном HTTPS origin задайте его в `kanameIssuer` при подготовке OpenBao, в `kaname.authn.tokenSigning.issuer` и в профилях портала/Iori. Укажите этот hostname и порт в чарте и выпустите TLS-лист с соответствующим SAN. Порталу и браузеру нужен маршрут к этому имени. В Kind можно выбрать DNS закреплённого Envoy Service `public-gw-envoy.prt-envoy.svc.cluster.local` и локально направить только его в туннель. Подключения OpenBao к внутреннему discovery и JWKS продолжают использовать штатные Service Kaname. [Профиль OpenBao](../openbao-jwt-bootstrap/README.md)

Допускайте создание маршрутов и изменение материалов в `prt-kaname` только доверенным операторам. Общий Gateway допускает к секции `kaname-auth` маршруты только из `prt-kaname`. Source для полосы входа заменяется физическим адресом TCP-пира Envoy. Применяйте это на прямом входе, сохраняющем адрес клиента. Любой внешний TCP relay или port-forward станет видимым источником для всех запросов через это соединение. Не переносите настройки доверия входящему XFF из другого Gateway. [Подстановка адреса Envoy](https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/advanced/substitution_formatter#config-access-log-format-strings) · [Модификатор заголовков](https://gateway.envoyproxy.io/v1.10/tasks/traffic/http-request-headers/)

## Граница входа и проверка

`/registration` и `/verification` работают с формами Kaname и кодом из тестового Mailpit. `/login?returnTo=…` продолжает только к `/iam/v1/authorize` того же origin. Для зарегистрированного фактора форма допускает обычный вход с TOTP. Браузерному `/iam/v1/auth/me` нужен отдельный адаптер к приватному `InternalHumanSessionService.Resolve` и отзыву сессий Kaname. Для проверки личности после завершённого OAuth используйте штатный публичный REST Kaname с валидным Bearer нужной аудитории. [Контракт разрешения сессии](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/proto/kaname/cloud/iam/v1/human_session_service.proto#L13-L53)

После установки проверьте принятые Gateway, HTTPRoute и Backend. С доверенным CA проверьте OAuth Discovery на том же origin, регистрацию с уникальным адресом `@kaname-helm.test`, доставку кода, подтверждение и OAuth-возврат за одним идентификатором клиента. Внесите в проверку отказ приватного URI, неверного HTTP-метода, внешнего `returnTo`, повторной авторизации после выхода и поддельного входящего XFF. Для `iori auth login` используйте публичный API Iori с установленным OAuth-профилем CLI. [Приёмка общего входа](../../README.md#приёмка-после-последнего-helm-install)

## Настройка приложения-аутентификатора

С `membership.enabled` или `projectGrants.enabled` новый пользователь может подключить TOTP на странице Kaname сразу после подтверждения адреса либо после свежего входа по паролю через `/login`. Для входа в Iori с `--acr 2` сначала завершите настройку на этой странице, если в браузере уже открыта сессия Kaname уровня 1.

1. Нажмите «Подключить приложение». Добавьте Kaname в своём приложении-аутентификаторе через ручной ввод ключа и выберите тип «По времени».
2. Введите текущий шестизначный код из приложения. Kaname подтвердит фактор и поднимет уровень браузерной сессии до 2.
3. Сохраните десять резервных одноразовых кодов в менеджере паролей или другом защищённом месте. Нажмите «Коды сохранены, продолжить». После этого страница очищает коды и продолжает исходный OAuth-вход, если он был запрошен.

При следующем входе введите пароль и текущий код приложения. Если OAuth запрашивает уровень 2 и пользователь уже ввёл пароль, страница попросит текущий код для штатного повышения уровня. Канаме показывает ключ настройки и набор резервных кодов один раз. Страница не записывает их в адрес или хранилище браузера и очищает их при выходе со страницы. [Контракт форм Kaname](https://github.com/PRO-Robotech/kaname/blob/f564026b1a9776b19a08a781a6ddbbd8fe239764/docs/content/api/auth-lane.mdx#заведение-подтверждение-снятие-перечеканка)

Для проверки рендера и поведения форм запустите `python3 -B tests/render.py` и `node --test tests/browser.cjs` из каталога чарта. В развёрнутой установке проверьте подключение TOTP новым пользователем и OAuth-вход того же пользователя на уровне 2.

## Чтение своего Account и Project

При установке с `--set catalogReadsEnabled=true` тот же HTTPS origin принимает `GET /iam/v1/me` и `GET /iam/v1/projects`. Envoy проверяет TLS публичного REST Kaname на `kaname:9098`, сохраняет исходный Bearer и удаляет Cookie и заголовки переданной идентичности. Ответы получают `Cache-Control: no-store`. Kaname проверяет токен и авторизует оба чтения. [WhoAmI](https://github.com/PRO-Robotech/kaname/blob/30c03a2dbbf7a20f4aaa56f4d0b0b974c726b439/proto/kaname/cloud/iam/v1/authorize_service.proto#L179-L201) · [ListProjects](https://github.com/PRO-Robotech/kaname/blob/30c03a2dbbf7a20f4aaa56f4d0b0b974c726b439/proto/kaname/cloud/iam/v1/project_service.proto#L30-L46)

Используйте пользовательский access token зарегистрированного OAuth-клиента с аудиторией публичного REST Kaname. В профиле Kind эта аудитория совпадает с issuer `https://kaname.prt-kaname.svc.cluster.local:9096`. Запросите `/iam/v1/me`, возьмите `accounts[].accountId` нужного аккаунта и передайте его как `accountId` в `/iam/v1/projects`. Используйте `nextPageToken`, если Kaname вернул следующую страницу. Передайте выбранный ID в `iori app create --project`. Аудитории Iori и OpenBao используются их собственными endpoints.


## Приглашение в Account и повышение уровня

Профиль членства включается отдельно. Передайте в релиз Auth Edge параметры из примера с точным публичным issuer вашей установки. Kaname принимает для этих операций исходный пользовательский JWT с той же аудиторией. Его нативный API проверяет ACR 2 у пользователя при создании членства и отношение `editor` на целевом Account. В values портала каталога укажите `portal.allowedAcrs: ["2"]`, чтобы `iori auth login --acr 2` мог начать эту церемонию.

```yaml
membership:
  enabled: true
  audience: https://kaname.prt-kaname.svc.cluster.local:9096
  requiredAcr: "2"
```

Браузер читает `GET /iam/v1/auth/second-factor` в своей сессии. Для `POST /iam/v1/auth/second-factor/enroll` и `POST /iam/v1/auth/second-factor/confirm` получите CSRF формы `second-factor`. Для `POST /iam/v1/auth/step-up` получите CSRF формы `step-up`. Отправляйте каждый POST с точным `Origin` того же HTTPS-адреса и `kaname_form`. Kaname проверяет CSRF и `kaname_session`, требует подтверждённый адрес и управляет сроками, обновлением сессии и обработкой второго фактора. Auth Edge передаёт эти запросы существующему mTLS backend полосы входа. [Полоса входа Kaname](https://github.com/PRO-Robotech/kaname/blob/30c03a2dbbf7a20f4aaa56f4d0b0b974c726b439/docs/content/api/auth-lane.mdx)

`POST /iam/v1/memberships` и `GET /iam/v1/me/memberships` обращаются к публичному REST Kaname. Auth Edge сохраняет исходный Bearer, убирает Cookie и заголовки переданной идентичности и выставляет `Cache-Control: no-store` на новых маршрутах. Для защищённой записи токен уровня 1 должен получить HTTP 401 с `insufficient_user_authentication` и `acr_values="2"`. Повторите запрос после штатного повышения уровня и нового OAuth-входа того же субъекта. Возьмите ID из созданной операции и опрашивайте `GET /operations/{id}` с тем же пользовательским Bearer до завершения. Маршрут принимает ID операций IAM формата `iop` с 17 символами Crockford Base32. Kaname проверяет право на чтение операции. [Нативный контракт членства](https://github.com/PRO-Robotech/kaname/blob/30c03a2dbbf7a20f4aaa56f4d0b0b974c726b439/proto/kaname/cloud/iam/v1/membership_service.proto)

## Выдача доступа в первый Project

При самостоятельной регистрации Kaname создаёт личный Account, Project `default` и выдачу владельца. Профиль `projectGrants` включает чтение своего Account и Project, штатную церемонию повышения уровня и узкие маршруты создания, чтения по известному ID и отзыва выдачи. [Создание личных ресурсов при регистрации](https://github.com/PRO-Robotech/kaname/blob/5f65479bad8190bcb8323d01e03879434aa99f6f/internal/apps/kaname/api/user/mirror_tx.go#L240-L302)

```yaml
projectGrants:
  enabled: true
  audience: https://kaname.prt-kaname.svc.cluster.local:9096
  requiredAcr: "2"
```

После входа возьмите ID личного Account из `GET /iam/v1/me`, затем ID `default` из `GET /iam/v1/projects?accountId=<ID>`. Для выдачи читателю Iori передайте нативному `POST /iam/v1/accessBindings` точную [выдачу на Project](../../../../kaname/README.md#точная-выдача-читателю-на-project). Для отзыва вызовите `POST /iam/v1/accessBindings/{id}:revoke` с ID из результата выдачи. Отправляйте эти запросы с исходным пользовательским Bearer нужной аудитории, точным `Origin` этого HTTPS-адреса и `Content-Type: application/json`. Envoy ограничивает тело 8 КиБ, убирает Cookie и входящие заголовки идентичности, а ответ помечает `Cache-Control: no-store`. Штатный Kaname на `:9098` проверяет токен, требует у пользователя ACR 2 и применяет обычную авторизацию роли, субъекта и области. [Нативное создание и отзыв выдачи](https://github.com/PRO-Robotech/kaname/blob/5f65479bad8190bcb8323d01e03879434aa99f6f/proto/kaname/cloud/iam/v1/access_binding_service.proto)

Читайте состояние выданного ID операции через `GET /operations/{id}` с тем же Bearer. Этот маршрут проверяет формат ID, а доступ к операции определяет Kaname. Для приёмки проверьте отказ ACR 1, токена чужой аудитории, пользователя без права на чужой Project, неверных `Origin` и `Content-Type` и тела больше 8 КиБ. После успешной выдачи и после её отзыва проверьте чтение регистрации от имени точного reader SA.

`GET /iam/v1/accessBindings/{id}` с исходным Bearer и точным `Origin` читает одну известную выдачу. Сверьте Project, роль, субъектов, цели и статус, возвращённые Kaname. Для регистрации App и Env включите `childRegistrationEnabled` на этом же Gateway. Штатный клиент передаёт пользовательское удостоверение в точный `POST /iam/v1/childRegistrations:register`, а Канаме проверяет право владельца Project и возвращает версию регистрации.

При включённом `childRegistrationEnabled` штатный клиент также может создать сервисный аккаунт через `POST /iam/v1/serviceAccounts`, прочитать его через `GET /iam/v1/serviceAccounts/{id}`, запросить выпуск federated-ключа через `POST /iam/v1/serviceAccounts/{id}/keys` и дождаться результата через `GET /operations/{id}`. Маршруты принимают точные методы и канонические ID `sva` и `iop`. Envoy передаёт исходный Bearer по проверенному TLS на `kaname:9098`. Канаме проверяет право пользователя на каждую операцию.
