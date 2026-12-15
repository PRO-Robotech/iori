# JWT-профиль OpenBao для Iori

Подготовьте публичный CA серверных сертификатов Kaname. Для первого запуска OpenBao на новом PVC установите материалы провайдера, затем фазу `prepare`, затем штатный OpenBao. `prepare` создаёт клиентский сертификат и параметры нативной самоинициализации. Право настройки в ACL действует один час с момента подготовки. Ключ остаётся в Secret `openbao-iori-jwt-bootstrap-client`. OpenBao получает только публичный сертификат и ACL. Сервер применяет `initialize` при первом запуске. Для PVC, который был инициализирован без этой конфигурации, сначала требуется отдельное изменение через действующего авторизованного владельца OpenBao. [Самоинициализация OpenBao](https://openbao.org/docs/configuration/self-init/)

```bash
prereq="$PWD/deploy/kind-mvp/prerequisites"
helm install openbao-materials "$prereq/helm/provider-materials" \
  -n prt-openbao --create-namespace --wait --set profile=openbao
helm install openbao-jwt-authority "$prereq/helm/openbao-jwt-bootstrap" \
  -n prt-openbao --wait --set phase=prepare --set-file kanameCaPem="$KANAME_CA"
helm install openbao "$OPENBAO_CHART" -n prt-openbao --wait \
  -f "$prereq/openbao.yaml" -f "$prereq/openbao-kind.yaml"
```

После установки Kaname запустите фазу `configure`. Job сверяет discovery и ES256 JWKS по HTTPS с точным CA, ждёт здоровый OpenBao, применяет профиль и перечитывает его. Если ранее записанный issuer, CA, JWT role или алгоритм расходятся с подготовленным профилем, Job завершает установку ошибкой. Повтор при совпадающем профиле выполняет только проверку.

```bash
helm install openbao-jwt-config "$prereq/helm/openbao-jwt-bootstrap" \
  -n prt-openbao --set phase=configure --wait=watcher --wait-for-jobs --timeout=5m
```

Job получает отдельные удостоверения OpenBao на чтение и запись сроком до 60 секунд. ACL чтения разрешает только сведения о JWT mount, профиле и роли. ACL записи разрешает только заранее закреплённые поля и значения в `auth/iori-kind/config` и `auth/iori-kind/role/kaname`. Job отзывает каждое удостоверение после его использования. Роль `kaname` отвечает за аудиторию `https://openbao.prt-openbao.svc.cluster.local:8200` и выдаёт удостоверение на 5 секунд. Политики KV, Identity и их регистрация относятся к отдельной настройке Iori. Журнал успешного Job содержит только публичные сведения о профиле. Храните полный результат рендера фазы `prepare` в защищённом каталоге. [Вход по TLS-сертификату](https://openbao.org/docs/auth/cert/)
