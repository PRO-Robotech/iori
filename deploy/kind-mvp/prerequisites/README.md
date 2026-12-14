# Зависимости Iori для Kind MVP

Для нового `kind-iori-mvp` сначала установите шесть отдельных официальных Helm-релизов. Затем устанавливайте Iori. Чарты и SHA-256 их архивов перечислены в [artifacts.tsv](artifacts.tsv). Образы закреплены в values по digest.

| Релиз | Namespace | Upstream chart | Версия приложения |
| --- | --- | --- | --- |
| `cnpg` | `cnpg-system` | `cloudnative-pg` 0.30.0 | CloudNativePG 1.31.0 |
| `openbao` | `iory-system` | `openbao` 0.30.8 | OpenBao 2.7.3 |
| `zot` | `iory-system` | `zot` 0.1.124 | Zot v2.1.20 |
| `envoy` | `prt-envoy` | `gateway-helm` v1.10.1 | Envoy Gateway v1.10.1 |
| `iori-victoria-operator` | `iori-observability` | `victoria-metrics-operator` 0.69.0 | VictoriaMetrics Operator v0.76.0 |
| `iori-kyverno` | `kyverno` | `kyverno` 3.10.0 | Kyverno v1.20.0 |

Zot chart по умолчанию указывает v2.1.21. В профиле закреплён проверенный образ v2.1.20 для Linux amd64. Envoy Gateway использует Gateway API Standard v1.6.1 и собственные CRD релиза v1.10.1. OCI manifest чарта Envoy Gateway имеет digest `sha256:5f9c690878489c3560d841a73a9d1228ed6616bbb4e40844aee9a853e0fdee9a`. Скрипт сверяет SHA-256 полученного архивного слоя.

[CloudNativePG Helm](https://github.com/cloudnative-pg/charts) · [OpenBao Helm](https://openbao.org/docs/platform/k8s/helm/run/) · [Zot Helm](https://github.com/project-zot/helm-charts) · [Envoy Gateway Helm](https://gateway.envoyproxy.io/v1.10/install/install-helm/) · [VictoriaMetrics Operator Helm](https://docs.victoriametrics.com/helm/victoria-metrics-operator/) · [Kyverno Helm](https://github.com/kyverno/kyverno/tree/main/charts/kyverno)

## Envoy через Helm

Для чистого Kind используйте четыре релиза с закреплёнными CRD и штатным чартом контроллера. Укажите `gatewayClassName: envoy` в values прикладных маршрутов. После установки проверьте, что Deployment в `prt-envoy` готов, у `GatewayClass/envoy` есть `Accepted=True`, а опубликованный Gateway принимает маршруты.

```bash
helm install gateway-api-crds "$prereq/helm/gateway-api-crds-1.6.1.tgz" -n prt-envoy --create-namespace --wait
helm install envoy-crds "$prereq/helm/envoy-crds-1.10.1.tgz" -n prt-envoy --create-namespace --wait
helm install envoy "$cache/gateway-helm-v1.10.1.tgz" -n prt-envoy --create-namespace --wait -f "$prereq/envoy-gateway.yaml"
helm install envoy-class "$prereq/helm/envoy-class" -n prt-envoy --create-namespace --wait
```

## Новый Kind

Нужны kubeconfig для контекста `kind-iori-mvp`, Helm 4.2.4, kubectl, jq и системный Python с PyYAML и LibYAML для post-renderer. Подготовьте StorageClass `standard`, namespace `iory-system` и внешний доверенный CA. Три объекта уже должны существовать в `iory-system`.

| Secret | Тип | Ключи |
| --- | --- | --- |
| `openbao-tls` | `kubernetes.io/tls` | `tls.crt`, `tls.key` |
| `zot-tls` | `kubernetes.io/tls` | `tls.crt`, `tls.key` |
| `zot-htpasswd` | `Opaque` | `htpasswd` |

Сертификаты должны включать соответственно `openbao.iory-system.svc.cluster.local` и `zot.iory-system.svc.cluster.local`. Zot ожидает раздельные учётные записи `iori-reader` и `iori-publisher`. Reader читает только репозитории `iori/**`. Publisher может читать, создавать и обновлять в том же префиксе. Подготовьте к моменту запуска приложений доверие к CA, registry access и pull secrets по профилю Iori.

```bash
prereq="$PWD/deploy/kind-mvp/prerequisites"
cache=/absolute/private/upstream-cache
bundle=/absolute/verified-installed-iori-bundle
kubeconfig=/absolute/iori-mvp.kubeconfig

"$prereq/install.sh" fetch "$cache"
"$prereq/install.sh" check "$kubeconfig"
"$prereq/install.sh" install "$cache" "$bundle" "$kubeconfig"
```

`check` только читает состояние ресурсов и релизов. `install` сначала проверяет закреплённые входы, владельцев объектов, наличие ключей в Secrets и StorageClass. Он запускает отдельный `helm upgrade --install` для каждой строки таблицы. `render` принимает те же архивы и установленный проверенный комплект Iori, включает post-renderer и выводит манифесты. Перенаправляйте вывод `render` в приватный файл, поскольку upstream Victoria chart создаёт сертификат и ключ своего webhook при рендере.

OpenBao устанавливается с TLS и постоянным PebbleDB. Его выпуск использует `--wait=hookOnly`, поскольку OpenBao становится Ready после штатной инициализации и распечатывания оператором. До Iori подтвердите HTTPS `/v1/sys/health` с доверенным CA, статус `initialized=true`, `sealed=false` и Ready pod. Для Zot подтвердите HTTPS `/v2/`: запрос без учётных данных получает 401, запрос с учётной записью читателя получает доступ к разрешённому репозиторию.

В базовую установку `iory-system` входят две системные базы с именами `<сервис>-postgres`. Iori использует `iori-postgres-rw`, Kaname использует `kaname-postgres-rw`. Суффиксы сервисов и имена Pod создаёт CloudNativePG. Чарт [демонстрационной базы приложения](../../database-example/README.md) устанавливается отдельно по запросу в выделенный namespace.

За запись допуска Iori отвечает `WALAdmission/iori-mvp`. Она хранит поколение и параметры допуска. Репликация самих данных остаётся задачей PostgreSQL и CNPG. [Контракт WALAdmission](../../postgresql/wal-admission-mvp.md)

При подготовке observability применяются ресурсы `VLSingle` и `VMSingle` из профиля Iori. До настройки Канаме сохраните пустые `routeBindings` и `workloadBindings` и `queryProxy.enabled=false`. Оператор Victoria наблюдает только за `iori-observability`. При наличии backend-объектов с этими именами используйте их существующего владельца.

Kyverno устанавливается с post-renderer из проверенного комплекта Iori и `webhooksCleanup.enabled=false`. До включения блокирующей политики проверьте готовность контроллеров и webhook, effective RBAC admission ServiceAccount, подписи образов, приватные Zot/Rekor и доверенный TUF. Порядок установки и контролируемого вывода описан в [регламенте Kyverno](../../kyverno-admission/README.md).

## Текущий Kind с действующими провайдерами

`eg` и `iori-victoria-operator` уже имеют Helm-релизы. Проверка владельцев останавливает общий запуск при обнаружении исходных OpenBao, Zot и CNPG, установленных отдельными манифестами. Для текущего стенда пользуйтесь существующими TLS endpoints и данными до согласованного переключения. Штатное добавление недостающего Kyverno выполняется отдельно из того же закреплённого архива.

**OpenBao.** Новый upstream StatefulSet по умолчанию создаёт `data-openbao-0`. Вариант переноса [openbao-existing-pvc.yaml](migration/openbao-existing-pvc.yaml) рендерит отдельный StatefulSet `openbao-pvc` с существующим `PVC/openbao-data`, прежней точкой `/bao/data`, UID/GID 10001 и прежним `Secret/openbao-tls`. Метки нового Pod соответствуют существующему `Service/openbao`, а имя порта остаётся `https`. До переключения подтвердите восстановление зашифрованной копии PebbleDB и журнала с сохранёнными разрешениями. При штатном переключении остановите старый writer и дождитесь удаления его Pod, только затем разрешите новому монтировать PVC. Проверьте распечатывание существующего хранилища, TLS, чтение контрольного секрета без вывода его значения и запись аудита. Для возврата сначала остановите новый writer и дождитесь удаления его Pod, затем поднимите прежний Deployment и штатно распечатайте хранилище.

**Zot.** Новый upstream StatefulSet по умолчанию создаёт `zot-data-zot-0`. Вариант переноса [zot-existing-pvc.yaml](migration/zot-existing-pvc.yaml) использует существующий `PVC/zot-data` в `/var/lib/registry`, прежние TLS и htpasswd Secrets и прежний selector существующего `Service/zot`. Chart объявляет порт контейнера с именем `zot`, а действующий Service использует имя `https`. До переключения подтвердите числовой `targetPort: 5000` и живые endpoints старого Pod. Создайте восстанавливаемую копию OCI-хранилища, остановите старый writer и дождитесь удаления его Pod. После запуска нового проверьте, что TLS, проверка ACL и чтение по известному digest сохранились. При возврате остановите новый writer до запуска прежнего. Single-node `ReadWriteOnce` допускает два Pod на одном узле, поэтому эксклюзивность обеспечивайте последовательностью переключения.

Для проверки отрисовки вариантов переноса используйте закреплённые архивы и по два файла values.

```bash
helm template openbao-pvc "$cache/openbao-0.30.8.tgz" -n iory-system \
  -f "$prereq/openbao.yaml" -f "$prereq/migration/openbao-existing-pvc.yaml"
helm template zot-pvc "$cache/zot-0.1.124.tgz" -n iory-system \
  -f "$prereq/zot.yaml" -f "$prereq/migration/zot-existing-pvc.yaml"
```

**CloudNativePG.** В исходном выпуске и в официальном chart совпадают схемы всех 11 CRD. Имена Deployment и Service совпадают. Chart добавляет `app.kubernetes.io/instance: cnpg` в неизменяемый Deployment selector, меняет selector Service и ServiceAccount. Два новых webhook имеют суффикс namespace, политику `Fail` и селектор только `iory-system`. Одних Helm ownership-аннотаций для перехода недостаточно. Сохраните текущий оператор и рабочие PostgreSQL. Для отдельного согласованного окна сначала проверьте `crds.create=false` и сохранение UID CRD и кластеров. Отрепетируйте последовательную смену единственного активного reconciler, явную смену Service selector и передачу webhook TLS и endpoint с остановленными административными записями CNPG. Готовность требует действующего Fail admission и валидного TLS до открытия записей, неизменных PVC и проверенного подключения к существующим PostgreSQL. [CloudNativePG 1.31 installation](https://cloudnative-pg.io/docs/1.31/installation_upgrade/)
