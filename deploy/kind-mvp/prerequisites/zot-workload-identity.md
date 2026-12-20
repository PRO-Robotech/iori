# Zot с удостоверениями ServiceAccount в Kind

В [порядке установки Kind](../../../docs/deployment/openbao-kind.md#последовательность-установки) один релиз `zot` в `prt-zot` включает штатный чарт Zot 0.1.124, сертификаты, правила доступа и профиль служебного образа. [Публикацию в Zot](../../../docs/deployment/openbao-kind.md#публикация-образов-в-zot) выполняет контроллер релиза `application-publisher`. Узел использует DNS-имя `zot.prt-zot.svc.cluster.local`, Service IP `10.96.0.50` и HTTPS на порту 5000. TLS-сертификат поступает из `tls-zot-server`. Доверенный публичный CA предоставляет Bundle `trust-zot-server`.

Политику текущей установки задаёт родительский чарт `zot`. Файл `zot-workload-identity.yaml` относится к прежней установке с отдельным издателем служебного образа. Его значения несовместимы с учётной записью текущего издателя.

Для проверки Kubernetes JWT Zot читает открытые документы discovery и JWKS издателя `https://kubernetes.default.svc.cluster.local`. Их чтение разрешает стандартная роль `system:service-account-issuer-discovery`. Для HTTPS Kubernetes API используется `kube-root-ca.crt`. Чтение каталога Zot и манифестов без удостоверения запрещено.

| Клиент | Точная audience JWT | Права Zot |
| --- | --- | --- |
| Приёмка Zot | `https://zot.prt-zot.svc.cluster.local:5000/acceptance` | Только чтение `iori/system/iori-launch-init`. Релиз `zot` создаёт ServiceAccount `prt-zot/zot-acceptance` без автоматического монтирования токена. Для проверки манифеста Pod получает привязанный к нему JWT на 600 секунд. |
| Kubelet/runtime | `https://zot.prt-zot.svc.cluster.local:5000/runtime` | Чтение своего `iori/apps/<accountId>--<applicationId>` и платформенного `iori/system/iori-launch-init`. |
| Издатель приложения | `https://zot.prt-zot.svc.cluster.local:5000/publisher` | `read`, `create`, `update` своего репозитория. ServiceAccount `<accountId>--<applicationId>` принадлежит доверенному Pod в `prt-oci-publish`. |
| Издатель служебного образа | `https://zot.prt-zot.svc.cluster.local:5000/platform-publisher` | `read`, `create`, `update` только `iori/system/iori-launch-init`. ServiceAccount `prt-oci-publish/application-publisher`. |
| Kyverno admission | `https://zot.prt-zot.svc.cluster.local:5000/verifier` | Чтение приложений под `iori/apps/` и `iori/system/iori-launch-init`. ServiceAccount `prt-kyverno/kyverno-admission-controller`. |
| Читатели Iori | `https://zot.prt-zot.svc.cluster.local:5000/registry-read` | Чтение приложений под `iori/apps/` и `iori/system/iori-launch-init`. ServiceAccount `prt-iori/iori-proxy`, `prt-iori/iori-registry-owner` при отдельном запуске и `prt-iori/iori-vault-projection-reconcile`. |

Kyverno, kubelet и издатели проходят штатный OCI challenge. Они передают краткоживущий JWT на HTTPS endpoint `/zot/auth/token` как пароль протокола и используют возвращённый JWT как Bearer. Iori читает OCI напрямую через `Authorization: Bearer`. У потребителей Iori kubelet проецирует JWT на 600 секунд с audience `/registry-read` из таблицы. Iori перечитывает файл при каждом запросе к Zot. [OIDC в Zot v2.1.24](https://zotregistry.dev/v2.1.24/articles/authn-authz/#oidc-bearer-workload-identity) · [Обмен токена](https://zotregistry.dev/v2.1.24/articles/authn-authz/#registry-token-service-login) · [ACL по имени](https://zotregistry.dev/v2.1.24/articles/authn-authz/#per-user-repository-namespaces)

Релиз `iori-kyverno` в `prt-kyverno` включает RBAC и правила доступа к Zot. Контроллер admission использует короткоживущий JWT с назначением `/verifier`. В `credHelpers` указан точный адрес Zot. Подписи служебного образа и пользовательских образов проверяются разными открытыми ключами.

[Проверки после установки](../../../docs/deployment/openbao-kind.md#приёмка-чартов) подтверждают отказ анонимному клиенту и чтение манифеста служебного образа с ожидаемым digest по JWT. Перед регистрацией пользователя приёмка сверяет digest из `release.json` с параметрами издателя и его неизменяемой квитанцией. При доставке значений она сверяет адрес, `imageID` и аргументы единственного init-контейнера `iori-launch-init`. Он устанавливает лаунчер и готовит значения за один запуск.
