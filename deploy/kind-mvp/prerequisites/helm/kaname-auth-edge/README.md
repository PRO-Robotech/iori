# Браузерный вход Kaname через Envoy

В поставке v60 родительский релиз `prt-kaname/kaname` с чартом `iori-kaname` версии 0.2.0 включает профиль `authEdge`. Установите его в составе [канонической последовательности](../../../../../docs/deployment/openbao-kind.md#последовательность-установки). Формы регистрации, подтверждения почты и входа используют тот же HTTPS origin, что и OAuth Kaname. Учётную запись, сессию, проверку почты и OAuth-токены создаёт Kaname. [Контракт Kaname](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/docs/content/api/auth-lane.mdx#L147-L171)

## Профиль доверия

Секция `kaname-auth` шлюза `prt-envoy/public-gw` завершает внешний TLS на `https://kaname.prt-kaname.svc.cluster.local:9096` с парой из `Secret/tls-public-gateway` в `prt-envoy`. `HTTPRoute/kaname-auth-edge` в `prt-kaname` отдаёт страницы и скрипт через статические ответы Envoy. Запросы входа, OAuth и разрешённых методов IAM идут по HTTPS в `Service/iori-gateway` в `prt-iori` на порт 443. Релиз Iori создаёт этот Service, `ReferenceGrant/kaname-to-iori-gateway` и `BackendTLSPolicy/iori-gateway`. Envoy проверяет сертификат внутреннего шлюза по `ConfigMap/trust-backend-servers`. Маршрут родительского чарта (`deploy/platform/kaname/templates/auth-edge.yaml`) · [Политика TLS](../../../../iori/templates/portal-edge.yaml)

`iori-gateway` обращается к сервису входа Kaname `kaname-internal.prt-kaname.svc.cluster.local:9100` по mTLS. Он предъявляет пару `tls-iori-gateway-to-kaname-login-client` с URI `spiffe://kaname.local/ns/prt-kaname/sa/kacho-api-gateway`. Для OAuth на 9096 и публичного REST на 9098 шлюз подключается к `kaname.prt-kaname.svc.cluster.local` по серверному TLS. Серверную цепочку Kaname он проверяет по `ca.crt` из `prt-iori/trust-kaname-server`. Полоса входа Kaname проверяет клиентскую цепочку по `prt-kaname/trust-kaname-login-edge`, а внутренние слушатели используют `prt-kaname/trust-kaname-internal`. [Проекции шлюза](../../../../iori/templates/_bao-oauth.tpl) · Настройки TLS Kaname (`deploy/platform/kaname/values.yaml`)

Готовый профиль включает регистрацию и подтверждение почты, OAuth discovery и обмен кода, TOTP и повышение до ACR 2, каталог пользователя и проектов, членство, проектные выдачи и нативную регистрацию App, Env и ServiceAccount. В релизе Iori init-контейнер `gateway-oauth` регистрирует трёх клиентов для входа через Iori. Для начальной загрузки консоль читает внутренний JWKS Kaname по `kaname-internal.prt-kaname.svc.cluster.local:9097`. [Админский Pod Iori](../../../../iori/README.md#админский-pod) · [Регистрация клиентов](../../../../../docs/deployment/openbao-bootstrap-calls.md#как-iori-gateway-регистрирует-три-oauth-клиента-kaname)

## Отдельный профиль Auth Edge

Отдельный чарт в этом каталоге подключает Envoy к Kaname через собственные ресурсы `Backend`. Такой профиль требует Envoy Gateway с включённым `Backend`, готовый `prt-envoy/public-gw` и отдельный профиль сертификатов Kaname из чарта `bao-certificates`. Чарт публикует проверенный CA сервера Kaname под ключом `ca.crt` в `ConfigMap/kaname-auth-edge-ca`. Для полосы входа он использует пару `tls-kaname-login-edge`, которую выпускает `Certificate/tls-envoy-to-kaname-client`. [Контракт доверия отдельного чарта](templates/_trust.tpl) · [Backend Envoy](https://gateway.envoyproxy.io/v1.10/tasks/traffic/backend/)

Фрагмент настроек отдельного профиля Kaname.

```yaml
kaname:
  authn:
    clientIssuers:
      - internal=/etc/kaname/tls/client/ca.crt
      - login-edge=/etc/kaname/tls/login-edge/ca.crt
    moduleIdentities:
      - prt-kaname/kacho-api-gateway=edge@login-edge
      - prt-kaname/kacho-kaname=edge@internal
      - prt-iori/kacho-api-gateway=edge@internal
    trustedForwarderSANs:
      - spiffe://kaname.local/ns/prt-iori/sa/kacho-api-gateway
      - spiffe://kaname.local/ns/prt-kaname/sa/kacho-kaname
  env:
    KANAME_LOGINLANE_SERVER_MTLS_CLIENTCAFILES: /etc/kaname/tls/login-edge/ca.crt
    KANAME_REST_UPSTREAM_MTLS_CAFILES: /etc/kaname/tls/server/ca.crt
```

Сохраните `https://kaname.prt-kaname.svc.cluster.local:9096` как issuer для приведённого примера. Команда из корня исходного дерева включает маршруты для пользовательской консоли.

```sh
helm install kaname-auth-edge ./deploy/kind-mvp/prerequisites/helm/kaname-auth-edge \
  --namespace prt-kaname --create-namespace --wait \
  --set enabled=true,catalogReadsEnabled=true,childRegistrationEnabled=true,membership.enabled=true,projectGrants.enabled=true \
  --set-string membership.audience=https://kaname.prt-kaname.svc.cluster.local:9096,membership.requiredAcr=2 \
  --set-string projectGrants.audience=https://kaname.prt-kaname.svc.cluster.local:9096,projectGrants.requiredAcr=2
```

### Профиль с отдельным DNS-именем issuer

Для собственной установки задайте согласованный origin в `kanameIssuer` при подготовке OpenBao, в `kaname.authn.tokenSigning.issuer` и в профилях портала и Iori. Укажите согласованные hostname и порт в отдельном чарте, выпустите TLS-лист с соответствующим SAN и обеспечьте маршрут к этому имени из браузера и Pod портала. Внутренний discovery и JWKS OpenBao читаются через штатные Services Kaname. [Профиль OpenBao](../openbao-jwt-bootstrap/README.md)

## Граница входа и проверка

Для локального браузера сохраните исходный hostname и порт, направив это единственное имя через изолированную тестовую DNS-настройку на 127.0.0.1. Переменная `PUBLIC_GATEWAY_CA` указывает на локальный файл CA публичного листа Envoy из `trust-public-gateway`. Локальный туннель к существующему Service служит только транспортом для проверки.

```sh
kubectl -n prt-envoy port-forward --address=127.0.0.1 service/public-gw-envoy 9096:9096
```

```sh
curl --fail --cacert "$PUBLIC_GATEWAY_CA" \
  --resolve kaname.prt-kaname.svc.cluster.local:9096:127.0.0.1 \
  https://kaname.prt-kaname.svc.cluster.local:9096/.well-known/oauth-authorization-server
```

Для собственного портала зарегистрируйте штатный confidential-клиент с точным HTTPS callback `/cli/v1/oauth/callback` и согласованной установочной аудиторией `KANAME_INTERACTIVE_CLIENT_AUDIENCE`. Портал в кластере обращается к штатному Service Kaname для обмена кода. [Формирование discovery](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/internal/handler/ceremonyhttp/discovery.go#L53-L94) · [OAuth Kaname](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/docs/content/api/oauth-ceremony.mdx#L14-L54) · [Настройка аудитории интерактивного клиента](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/cmd/kaname/wiring.go#L987-L1005)

Допускайте создание маршрутов и изменение материалов в `prt-kaname` только доверенным операторам. Общий Gateway принимает маршруты секции `kaname-auth` из `prt-kaname`. Для полосы входа профиль v60 передаёт в `X-Iori-Gateway-Client-IP` физический адрес TCP-пира Envoy. TCP relay или port-forward становится видимым источником для всех запросов этого соединения. [Подстановка адреса Envoy](https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/advanced/substitution_formatter#config-access-log-format-strings) · [Модификатор заголовков](https://gateway.envoyproxy.io/v1.10/tasks/traffic/http-request-headers/)

`/registration` и `/verification` работают с формами Kaname и кодом из тестового Mailpit. `/login?returnTo=…` продолжает только к `/iam/v1/authorize` того же origin. Для зарегистрированного фактора форма допускает обычный вход с TOTP. Браузерному `/iam/v1/auth/me` нужен отдельный адаптер к приватному `InternalHumanSessionService.Resolve` и отзыву сессий Kaname. Для проверки личности после завершённого OAuth используйте штатный публичный REST Kaname с валидным Bearer нужной аудитории. [Контракт разрешения сессии](https://github.com/PRO-Robotech/kaname/blob/ee086fc06352939e1e9a13771b0b98f1c66ccd51/proto/kaname/cloud/iam/v1/human_session_service.proto#L13-L53)

После установки Iori проверьте принятые Gateway и HTTPRoute и состояние ссылки на Service шлюза. Для отдельного чарта проверьте также ресурсы `Backend`. С доверенным CA проверьте OAuth Discovery на том же origin, регистрацию с уникальным адресом `@kaname-helm.test`, доставку кода, подтверждение и OAuth-возврат за одним идентификатором клиента. Внесите в проверку отказ приватного URI, неверного HTTP-метода, внешнего `returnTo`, повторной авторизации после выхода и поддельного входящего XFF. Для `iori auth login` используйте публичный API Iori с установленным OAuth-профилем CLI. [Приёмка общего входа](../../../../../docs/deployment/openbao-kind.md#приёмка-из-pod-admin)

## Настройка приложения-аутентификатора

С `membership.enabled` или `projectGrants.enabled` новый пользователь может подключить TOTP на странице Kaname сразу после подтверждения адреса либо после свежего входа по паролю через `/login`. Для входа в Iori с `--acr 2` сначала завершите настройку на этой странице, если в браузере уже открыта сессия Kaname уровня 1.

1. Нажмите «Подключить приложение». Добавьте Kaname в своём приложении-аутентификаторе через ручной ввод ключа и выберите тип «По времени».
2. Введите текущий шестизначный код из приложения. Kaname подтвердит фактор и поднимет уровень браузерной сессии до 2.
3. Сохраните десять резервных одноразовых кодов в менеджере паролей или другом защищённом месте. Нажмите «Коды сохранены, продолжить». После этого страница очищает коды и продолжает исходный OAuth-вход, если он был запрошен.

При следующем входе введите пароль и текущий код приложения. Если OAuth запрашивает уровень 2 и пользователь уже ввёл пароль, страница попросит текущий код для штатного повышения уровня. Канаме показывает ключ настройки и набор резервных кодов один раз. Страница не записывает их в адрес или хранилище браузера и очищает их при выходе со страницы. [Контракт форм Kaname](https://github.com/PRO-Robotech/kaname/blob/f564026b1a9776b19a08a781a6ddbbd8fe239764/docs/content/api/auth-lane.mdx#заведение-подтверждение-снятие-перечеканка)

Проверка `tests/render.py` рендерит команду отдельного профиля с синтетическими материалами и проверяет формы. В развёрнутой установке проверьте подключение TOTP новым пользователем и OAuth-вход того же пользователя на уровне 2.

## Чтение своего Account и Project

Родительский профиль `authEdge.catalogReadsEnabled` открывает на том же HTTPS origin `GET /iam/v1/me` и `GET /iam/v1/projects`. Envoy сохраняет исходный Bearer и удаляет Cookie и заголовки переданной идентичности. `iori-gateway` проверяет TLS публичного REST Kaname на `kaname:9098`. Ответы получают `Cache-Control: no-store`. Kaname проверяет токен и авторизует оба чтения. [WhoAmI](https://github.com/PRO-Robotech/kaname/blob/30c03a2dbbf7a20f4aaa56f4d0b0b974c726b439/proto/kaname/cloud/iam/v1/authorize_service.proto#L179-L201) · [ListProjects](https://github.com/PRO-Robotech/kaname/blob/30c03a2dbbf7a20f4aaa56f4d0b0b974c726b439/proto/kaname/cloud/iam/v1/project_service.proto#L30-L46)

Используйте пользовательский access token зарегистрированного OAuth-клиента с аудиторией публичного REST Kaname. В профиле Kind эта аудитория совпадает с issuer `https://kaname.prt-kaname.svc.cluster.local:9096`. Запросите `/iam/v1/me`, возьмите `accounts[].accountId` нужного аккаунта и передайте его как `accountId` в `/iam/v1/projects`. Используйте `nextPageToken`, если Kaname вернул следующую страницу. Передайте выбранный ID в `iori app create --project`. Аудитории Iori и OpenBao используются их собственными endpoints.


## Приглашение в Account и повышение уровня

Профиль v60 включает членство в `authEdge.membership`. Для отдельного чарта задайте `membership` с точным публичным issuer вашей установки. Kaname принимает для этих операций исходный пользовательский JWT с той же аудиторией. Его нативный API проверяет ACR 2 у пользователя при создании членства и отношение `editor` на целевом Account. В values портала каталога укажите `portal.allowedAcrs: ["2"]`, чтобы `iori auth login --acr 2` мог начать эту церемонию.

```yaml
membership:
  enabled: true
  audience: https://kaname.prt-kaname.svc.cluster.local:9096
  requiredAcr: "2"
```

Браузер читает `GET /iam/v1/auth/second-factor` в своей сессии. Для `POST /iam/v1/auth/second-factor/enroll` и `POST /iam/v1/auth/second-factor/confirm` получите CSRF формы `second-factor`. Для `POST /iam/v1/auth/step-up` получите CSRF формы `step-up`. Отправляйте каждый POST с точным `Origin` того же HTTPS-адреса и `kaname_form`. Kaname проверяет CSRF и `kaname_session`, требует подтверждённый адрес и управляет сроками, обновлением сессии и обработкой второго фактора. В поставке v60 Auth Edge направляет эти запросы в `iori-gateway`, который подключается к полосе входа по mTLS. [Полоса входа Kaname](https://github.com/PRO-Robotech/kaname/blob/30c03a2dbbf7a20f4aaa56f4d0b0b974c726b439/docs/content/api/auth-lane.mdx)

`POST /iam/v1/memberships` обращается к публичному REST Kaname. Auth Edge сохраняет исходный Bearer, убирает Cookie и заголовки переданной идентичности и выставляет `Cache-Control: no-store`. Список аккаунтов доступен через `GET /iam/v1/me` при включённом `authEdge.catalogReadsEnabled`. Для защищённой записи токен уровня 1 должен получить HTTP 401 с `insufficient_user_authentication` и `acr_values="2"`. Повторите запрос после штатного повышения уровня и нового OAuth-входа того же субъекта. Возьмите ID из созданной операции и опрашивайте `GET /operations/{id}` с тем же пользовательским Bearer до завершения. Маршрут принимает ID операций IAM формата `iop` с 17 символами Crockford Base32. Kaname проверяет право на чтение операции. [Нативный контракт членства](https://github.com/PRO-Robotech/kaname/blob/30c03a2dbbf7a20f4aaa56f4d0b0b974c726b439/proto/kaname/cloud/iam/v1/membership_service.proto)

## Выдача доступа в первый Project

При самостоятельной регистрации Kaname создаёт личный Account, Project `default` и выдачу владельца. Профиль `projectGrants` включает чтение своего Account и Project, штатную церемонию повышения уровня и узкие маршруты создания, чтения по известному ID и отзыва выдачи. [Создание личных ресурсов при регистрации](https://github.com/PRO-Robotech/kaname/blob/5f65479bad8190bcb8323d01e03879434aa99f6f/internal/apps/kaname/api/user/mirror_tx.go#L240-L302)

```yaml
projectGrants:
  enabled: true
  audience: https://kaname.prt-kaname.svc.cluster.local:9096
  requiredAcr: "2"
```

После входа возьмите ID личного Account из `GET /iam/v1/me`, затем ID `default` из `GET /iam/v1/projects?accountId=<ID>`. Для выдачи читателю Iori передайте нативному `POST /iam/v1/accessBindings` точную выдачу на Project по правилам из `deploy/kaname/README.md` в репозитории. Для отзыва вызовите `POST /iam/v1/accessBindings/{id}:revoke` с ID из результата выдачи. Отправляйте эти запросы с исходным пользовательским Bearer нужной аудитории, точным `Origin` этого HTTPS-адреса и `Content-Type: application/json`. Envoy ограничивает тело 8 КиБ, убирает Cookie и входящие заголовки идентичности, а ответ помечает `Cache-Control: no-store`. Штатный Kaname на `:9098` проверяет токен, требует у пользователя ACR 2 и применяет обычную авторизацию роли, субъекта и области. [Нативное создание и отзыв выдачи](https://github.com/PRO-Robotech/kaname/blob/5f65479bad8190bcb8323d01e03879434aa99f6f/proto/kaname/cloud/iam/v1/access_binding_service.proto)

Читайте состояние выданного ID операции через `GET /operations/{id}` с тем же Bearer. Этот маршрут проверяет формат ID, а доступ к операции определяет Kaname. Для приёмки проверьте отказ ACR 1, токена чужой аудитории, пользователя без права на чужой Project, неверных `Origin` и `Content-Type` и тела больше 8 КиБ. После успешной выдачи и после её отзыва проверьте чтение регистрации от имени точного reader SA.

`GET /iam/v1/accessBindings/{id}` с исходным Bearer и точным `Origin` читает одну известную выдачу. Сверьте Project, роль, субъектов, цели и статус, возвращённые Kaname. Маршруты регистрации App и Env включены в родительском профиле `authEdge.childRegistrationEnabled`. В отдельном чарте используется `childRegistrationEnabled`. Штатный клиент передаёт пользовательское удостоверение в точный `POST /iam/v1/childRegistrations:register`, а Канаме проверяет право владельца Project и возвращает версию регистрации.

При включённом `childRegistrationEnabled` штатный клиент также может создать сервисный аккаунт через `POST /iam/v1/serviceAccounts`, прочитать его через `GET /iam/v1/serviceAccounts/{id}`, запросить выпуск federated-ключа через `POST /iam/v1/serviceAccounts/{id}/keys`, дождаться результата через `GET /operations/{id}` и проверить действующие метаданные ключей через `GET /iam/v1/serviceAccounts/{id}/keys`. Маршруты принимают точные методы и канонические ID `sva` и `iop`. В поставке v60 запрос с исходным Bearer передаёт в `kaname:9098` шлюз `iori-gateway` по проверенному TLS. Канаме проверяет право пользователя на каждую операцию.
