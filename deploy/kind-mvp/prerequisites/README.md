# Зависимости Iori для Kind

[Закреплённая установка с OpenBao](../../../docs/deployment/openbao-kind.md) содержит порядок всех релизов, версию пакета и результаты приёмки. Для чистого кластера используйте эту последовательность целиком. Пины версий, условия запуска и результаты относятся к одной ревизии.

Родительские чарты версии `0.2.0` устанавливаются из каталога `deploy/platform/helm` распакованного пакета. [Опись релизов и исходных зависимостей](../../platform/installations.json) закрепляет порядок, имена, пространства имён, таймауты и SHA-256 архивов. Команды установки приведены [в одном месте](../../../docs/deployment/openbao-kind.md#последовательность-установки).

| Релиз | Namespace | Родительский чарт | Закреплённая зависимость и версия приложения |
| --- | --- | --- | --- |
| `cert-manager` | `prt-cert-manager` | `iori-cert-manager` | cert-manager 1.21.3 |
| `trust-manager` | `prt-trust-manager` | `iori-trust-manager` | trust-manager v0.26.0 |
| `openbao` | `prt-openbao` | `iori-openbao` | openbao 0.30.8, OpenBao 2.7.3 |
| `cnpg` | `prt-cnpg` | `iori-cnpg` | cloudnative-pg 0.30.0, CloudNativePG 1.31.0 |
| `zot` | `prt-zot` | `iori-zot` | zot 0.1.124, Zot v2.1.24 |
| `envoy` | `prt-envoy` | `iori-envoy` | gateway-helm и envoy-crds v1.10.1, gateway-api-crds 1.6.1 |
| `iori-observability` | `prt-observability` | `iori-observability` | victoria-metrics-operator 0.69.0, VictoriaMetrics Operator v0.76.0 |
| `iori-kyverno` | `prt-kyverno` | `iori-kyverno` | kyverno 3.10.0, Kyverno v1.20.0 |
| `kaname` | `prt-kaname` | `iori-kaname` | kaname 0.1.0 из kaname-installation 0.1.26 с шестью патчами подключения и патчем нативной публикации, ревизия `f564026b1a9776b19a08a781a6ddbbd8fe239764` |
| `application-publisher` | `prt-oci-publish` | `iori-oci-publish` | Издатель образов из того же пакета Iori |
| `iori` | `prt-iori` | `iori` | Компоненты Iori из того же пакета |

Для OpenBao и Zot сохранены исходные архивы вендоров. [Тесты родительских чартов](../../platform/helm-service-acceptance.md) проверяют TLS OpenBao без подключения серверных томов, отказ анонимному клиенту Zot и манифест служебного образа по выделенной роли чтения.

Zot chart по умолчанию указывает v2.1.21. В профиле закреплён образ v2.1.24 для Linux amd64 по digest из официального пакета. Envoy Gateway использует Gateway API Standard v1.6.1 и собственные CRD релиза v1.10.1. OCI manifest чарта Envoy Gateway имеет digest `sha256:5f9c690878489c3560d841a73a9d1228ed6616bbb4e40844aee9a853e0fdee9a`. Скрипт сверяет SHA-256 полученного архивного слоя. [Образы Zot для Linux amd64](https://github.com/project-zot/zot/pkgs/container/zot-linux-amd64/versions)

[CloudNativePG Helm](https://github.com/cloudnative-pg/charts) · [OpenBao Helm](https://openbao.org/docs/platform/k8s/helm/run/) · [Zot Helm](https://github.com/project-zot/helm-charts) · [Envoy Gateway Helm](https://gateway.envoyproxy.io/v1.10/install/install-helm/) · [VictoriaMetrics Operator Helm](https://docs.victoriametrics.com/helm/victoria-metrics-operator/) · [Kyverno Helm](https://github.com/kyverno/kyverno/tree/main/charts/kyverno)

## Чистый Kind

В распакованном пакете [профиль узла](kind-openbao.yaml) подключает открытые параметры доверия, настройки kubelet из `node/credentials.json` и двоичные файлы той же сборки. Для закрытого OCI служебное удостоверение Pod получает ограниченный доступ к нужному репозиторию Zot. [Доступ к Zot](zot-workload-identity.md)

Helm создаёт исходные объекты. Дальнейшие изменения ресурсов Kubernetes выполняют только контроллеры при сверке состояния. Установочные скрипты и запись состояния из init-контейнеров, хуков и разовых Job исключены. После последнего `helm install --create-namespace --wait` разрешена только приёмка. Если релиз не запустился, исправьте пакет и повторите последовательность на новом Kind.

* Единственный каталог публичных CA платформы находится в `prt-trust-manager/openbao-trust-source`. Trust-manager распространяет выбранные сертификаты в целевые ConfigMap. [OpenBao и cert-manager](../../../docs/product/production/openbao-platform.md) обеспечивают выпуск сертификатов, создание и повторное использование секретов. В Helm передаются только публичные данные. Материалы восстановления OpenBao создаются при инициализации и существуют вне релиза.
* Родительский чарт Kaname закрепляет доверенных посредников и подключение SMTP. Mailpit предназначен для тестовых адресов. Публичный вход Kaname и три маршрута Iori указывают на общий прикладной шлюз `prt-iori/iori-gateway` за Envoy. [Профиль Kaname](kaname/README.md#поставка-в-kind) · [Тестовый почтовый ящик](kaname/README.md#тестовый-почтовый-ящик) · [Публичный вход](kaname/README.md#браузерный-вход-через-envoy)
* В [профиле Iori](iori-openbao.yaml) один Cluster CNPG. Контроллер сверяет WAL и определяет доступ к БД через NetworkPolicy. Init-контейнер Pod API читает допуск и выполняет SQL-миграцию. [Порядок и полномочия](../../../docs/deployment/openbao-bootstrap-calls.md).
* Издатель в `prt-oci-publish` сверяет дайджест лаунчера, подписывает образ и проверяет его в Zot. Прикладной импорт использует отдельные полномочия. Состояние готовности издателя входит в ожидание Helm.

### Приёмка после последнего Helm install

Проверьте, что платформу обслуживают `prt-envoy/public-gw` и `prt-iori/internal-gw`. У обоих ожидается `Programmed=True`. Публичные HTTPRoute должны ссылаться на `prt-envoy/public-gw`, а административный TLSRoute — на `prt-iori/internal-gw`. У каждого маршрута проверьте `Accepted=True` и `ResolvedRefs=True` у ожидаемого родителя.

```bash
kubectl get gateways,httproutes,tlsroutes -A
kubectl -n prt-envoy get service public-gw-envoy internal-gw
```

Штатная [приёмка из Pod admin](../../../docs/deployment/openbao-kind.md#приёмка-из-pod-admin) использует опубликованные адреса и CA. Отдельная настройка DNS и хранилища доверия на рабочей станции для этой проверки не требуется.

Проверьте, что `internal-gw` имеет тип `ClusterIP`. С уже запущенного неадминистративного Pod проверьте отказ TCP к внутреннему шлюзу и напрямую к `iori-api-maintenance:10443`. Через `iori-admin-0` проверьте доступ с личным mTLS и JWT Kaname и отказ при отсутствии каждого из удостоверений. С публичного адреса путь обслуживания `/v1/vault-intents:close` должен вернуть `404`.

Проверьте один кластер PostgreSQL `iori-postgres` с двумя Ready экземплярами и опубликованный `WALAdmission`. В `prt-iori` сверяйте обе реплики `iori-gateway`, `iori-api`, `iori-controller`, `iori-acl-controller`, `iori-proxy` и `iori-admin-0`. Затем выполните самостоятельную регистрацию через Kaname, выдачу ограниченного доступа к своему Project, вход через CLI и маршрут до Ready по [матрице приёмки](../../../docs/product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны). Прямые обращения к зависимостям используйте только для проверок.

До прогона пользовательского деплоя найдите в `ValidatingWebhookConfiguration` запись Kyverno, у которой путь `clientConfig.service.path` оканчивается на `/iori-base-signed-images`. Сверьте `failurePolicy: Fail` и условие `iori-account-namespace`. Подтвердите допуск подписанного digest и отказ для неподписанного образа. [Матрица допуска Kyverno](../../kyverno-admission/README.md#матрица-приёмки)

Проведите [пользовательский сценарий через Pod admin](../../../docs/deployment/cli.md#работа-через-iori-admin-0). Сверьте ACR, аккаунт и код подтверждения для каждого портала. После назначения Environment передайте первую декларацию и проверьте состояние нужной ревизии.

## Сборочный реестр на отдельном Kind

Для сборочного реестра закреплены Kind 0.32.0 и Kubernetes 1.36.1. Основной стенд использует Kind 0.33.0, Kubernetes 1.37.0 и родительский чарт `iori-cert-manager`.

Реестр запускается на отдельном чистом Kind из [профиля сборочного реестра](kind-build-registry.yaml). Профиль рассчитан на Docker Engine на Linux с сетью `kind` и IPv4-шлюзом `172.18.0.1`. Перед созданием кластера проверьте шлюз и доступность TCP-порта `30555` на нём. Адрес реестра принадлежит мосту Docker. Проброс направляет порт шлюза на NodePort Zot по текущему адресу контейнера Kind.

Задайте отдельный `KUBECONFIG` для сборочного кластера. В каталоге этой инструкции выполните команды.

```sh
export IORI_BOOTSTRAP_REGISTRY_IP=172.18.0.1
export IORI_BOOTSTRAP_REGISTRY="${IORI_BOOTSTRAP_REGISTRY_IP}:30555"
kind create cluster --config kind-build-registry.yaml --name iori-dev --wait 180s
helm install --create-namespace --wait --timeout 5m cert-manager helm/cert-manager-v1.21.3.tgz -f cert-manager.yaml -n prt-cert-manager
helm install --create-namespace --wait --timeout 5m iori-release-authority helm/release-authority -n prt-iori-release --set-string registryAddress="$IORI_BOOTSTRAP_REGISTRY_IP"
helm install --create-namespace --wait --timeout 5m zot helm/zot-0.1.124.tgz -n prt-iori-release -f release-zot.yaml
```

[release-authority](helm/release-authority/Chart.yaml) передаёт шлюз из `registryAddress` в IP SAN серверного сертификата `tls-iori-release-zot-server`. Zot получает серверную пару из `zot-tls`. Клиентский сертификат `tls-iori-build-to-zot-client` содержит CN `iori-build` и подписывается отдельным CA `tls-iori-release-build-client-ca`. Закрытый ключ получает только сборщик. [Профиль Zot](release-zot.yaml) предоставляет сборщику запись в `iori/**`, а потребителям даёт читать образы по digest без клиентского сертификата.

До создания основного Kind разместите открытый сертификат `iori-staging-ca` в `certs.d/172.18.0.1_30555_/ca.crt` рядом с каталогом распакованного пакета. Укажите этот файл в `IORI_BOOTSTRAP_REGISTRY_CA`. Рядом с сертификатом разместите `hosts.toml`.

```toml
server = "https://172.18.0.1:30555"
capabilities = ["pull", "resolve"]
ca = "ca.crt"
```

Проверьте, что `https://${IORI_BOOTSTRAP_REGISTRY}/v2/` отвечает по TLS с этим CA и что все образы для загрузки с этого адреса доступны по закреплённым digest. Служебный образ `iori-launch-init` берётся из `oci/iori-launch-init` в проверенном архиве. Издатель Zot читает этот каталог через том только для чтения. Доступ к сборочному реестру ему не требуется. Издатель прикладных образов получает тот же IP и порт в `IORI_BOOTSTRAP_REGISTRY`. После перезапуска Docker и запуска сборочного узла повторите проверку по прежнему адресу. Для проверки всего стенда подтвердите свежую загрузку с узла и новый импорт через Pod `admin`.

Проверьте запас экземпляров inotify для пользователя узла и доступных дескрипторов до создания Kind. На хосте с несколькими кластерами при занятых 512 из 512 экземпляров kube-proxy завершился с `too many open files`. Для повторной проверки на этом хосте лимит временно увеличили до 1024 при 492 занятых. Требуемый запас зависит от нагрузки хоста. Чарты не изменяют настройки ядра.

## Текущий Kind с действующими провайдерами

`eg` и `iori-victoria-operator` уже имеют Helm-релизы. Перед переносом сверяйте владельцев исходных OpenBao, Zot и CNPG. Для текущего стенда пользуйтесь существующими TLS endpoints и данными до согласованного переключения. Штатное добавление недостающего Kyverno выполняется отдельно из того же закреплённого архива.

**OpenBao.** Новый upstream StatefulSet по умолчанию создаёт `data-openbao-0`. Вариант переноса [openbao-existing-pvc.yaml](migration/openbao-existing-pvc.yaml) рендерит отдельный StatefulSet `openbao-pvc` с существующим `PVC/openbao-data`, прежней точкой `/bao/data`, UID/GID 10001 и прежним `Secret/openbao-tls`. Метки нового Pod соответствуют существующему `Service/openbao`, а имя порта остаётся `https`. До переключения подтвердите восстановление зашифрованной копии PebbleDB и журнала с сохранёнными разрешениями. При штатном переключении остановите старый writer и дождитесь удаления его Pod, только затем разрешите новому монтировать PVC. Проверьте распечатывание существующего хранилища, TLS, чтение контрольного секрета без вывода его значения и запись аудита. Для возврата сначала остановите новый writer и дождитесь удаления его Pod, затем поднимите прежний Deployment и штатно распечатайте хранилище.

**Zot.** Новый upstream StatefulSet по умолчанию создаёт `zot-data-zot-0`. Вариант переноса [zot-existing-pvc.yaml](migration/zot-existing-pvc.yaml) подключает существующий `PVC/zot-data` в `/var/lib/registry` к профилю [Zot с удостоверениями Kubernetes](zot-workload-identity.md). До переключения подтвердите числовой `targetPort: 5000` и живые endpoints старого Pod в сохранённом `Service/zot`. При переключении направьте selector этого Service на новый StatefulSet. Создайте восстанавливаемую копию OCI-хранилища, остановите старый writer и дождитесь удаления его Pod. После запуска нового проверьте, что TLS, проверка ACL и чтение по известному digest сохранились. При возврате остановите новый writer до запуска прежнего. Single-node `ReadWriteOnce` допускает два Pod на одном узле, поэтому эксклюзивность обеспечивайте последовательностью переключения.

Для проверки отрисовки вариантов переноса используйте закреплённые архивы и по два файла values.

```bash
helm template openbao-pvc "$cache/openbao-0.30.8.tgz" -n iory-system \
  -f "$prereq/openbao.yaml" -f "$prereq/migration/openbao-existing-pvc.yaml"
helm template zot-pvc "$cache/zot-0.1.124.tgz" -n prt-zot \
  -f "$prereq/zot-workload-identity.yaml" -f "$prereq/migration/zot-existing-pvc.yaml"
```

**CloudNativePG.** В исходном выпуске и в официальном chart совпадают схемы всех 11 CRD. Имена Deployment и Service совпадают. Chart добавляет `app.kubernetes.io/instance: cnpg` в неизменяемый Deployment selector, меняет selector Service и ServiceAccount. Два новых webhook имеют суффикс namespace, политику `Fail` и селектор только `iory-system`. Одних Helm ownership-аннотаций для перехода недостаточно. Сохраните текущий оператор и рабочие PostgreSQL. Для отдельного согласованного окна сначала проверьте `crds.create=false` и сохранение UID CRD и кластеров. Отрепетируйте последовательную смену единственного активного reconciler, явную смену Service selector и передачу webhook TLS и endpoint с остановленными административными записями CNPG. Готовность требует действующего Fail admission и валидного TLS до открытия записей, неизменных PVC и проверенного подключения к существующим PostgreSQL. [CloudNativePG 1.31 installation](https://cloudnative-pg.io/docs/1.31/installation_upgrade/)
