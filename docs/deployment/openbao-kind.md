# Установка базовых служб Iori с OpenBao в чистый Kind

## Границы проверенной установки

На ревизии `8391f4a537c587833f8672d2ee582105ac26f094` 16 декабря 2026 года проверены 13 релизов до запуска баз и приложений. Ниже приведён фактический порядок из пакета этой ревизии. Другие установки на этом кластере не требовались. После последней команды проводилась только приёмка. Установка всего продукта и выпуск production v1 остаются открытыми.

* Kind 0.32.0, одна машина с образом `kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5`, диапазон Service `10.96.0.0/16`, Helm 4.2.4. Используется пустой выделенный кластер с работающими DNS, сетью и стандартным StorageClass.
* Команды выполняются из `deploy/kind-mvp/prerequisites` проверенного пакета. SHA-256 его файла `SHA256SUMS` равен `9e64815e0c6eb2a31e9474a582799746d788f0a99a1d1c7451f7685cd7e1f260`. Он характеризует этот прогон. Подпись полной поставки ещё не проверена.
* [Список архивов](../../deploy/kind-mvp/prerequisites/artifacts.tsv) фиксирует версии, источники и SHA-256 штатных чартов. Использованы cert-manager 1.21.3, CNPG 0.30.0 с оператором 1.31.0 и OpenBao 0.30.8 с сервером 2.7.3. Собственные чарты и values входят в тот же пакет.
* `IORI_ADAPTER_IMAGE` содержит доступный узлу адрес образа из этого пакета с суффиксом `@sha256:85edf79529e942f3ddc8ade7d23d62cdcc76da75f7c6218c3b9698bc44906096`. В прогоне образ был опубликован до создания Kind в выделенном тестовом реестре. Его публичный CA передан среде выполнения узла при создании кластера. При переносе нужен реестр с тем же содержимым, доступный среде выполнения с проверкой TLS. Внутрикластерный Zot на этом этапе ещё отсутствует.
* Helm должен иметь право установки CRD, RBAC и политик допуска, а также чтения публичных объектов предыдущих релизов. Контекст выбирается для отдельного чистого Kind. Секретные значения, токены и пароли в параметры Helm не передаются.

## Последовательность

Каждая команда должна успешно завершиться перед следующей. При дефекте установки исправление проверяют на новом пустом кластере.

```bash
helm install --create-namespace --wait --timeout 5m cert-manager helm/cert-manager-v1.21.3.tgz -f cert-manager.yaml -n prt-cert-manager
helm install --create-namespace --wait --timeout 5m iori-kind-certificates helm/kind-certificates -n prt-cnpg --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m cnpg helm/cloudnative-pg-0.30.0.tgz -f cloudnative-pg.yaml -n prt-cnpg
helm install --create-namespace --wait --timeout 5m iori-kind-certificates helm/kind-certificates -n prt-openbao --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m openbao-materials helm/provider-materials --set profile=openbao -n prt-openbao
helm install --create-namespace --wait --timeout 5m openbao helm/openbao-0.30.8.tgz -f openbao.yaml -f openbao-kind.yaml --set-string ioriAdapterImage="$IORI_ADAPTER_IMAGE" -n prt-openbao
helm install --create-namespace --wait --timeout 5m openbao-platform-controller helm/bao-platform-controller -n prt-openbao --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-openbao --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-envoy --set-string adapterImage="$IORI_ADAPTER_IMAGE"
```

Первые два выпуска сертификатов готовят TLS для первого вебхука CNPG и слушателя OpenBao. Этот стартовый TLS получен через cert-manager ещё до доступности OpenBao. Рабочий сертификат `tls-openbao-server` выпущен, переключение слушателя на него остаётся отдельной задачей. Контейнерный `postStart` сервера резервирует объект Shamir, инициализирует хранилище, публикует только открытые CA и устанавливает фиксированные Kubernetes auth, KV и PKI. Служебный контроллер затем сверяет конфигурацию KV и заданных ролей с доступом только на чтение.

В каждом целевом namespace `bao-certificates` ждёт проверки цепочки и точных имён выпущенных сертификатов. В `prt-kaname` проверяющий публикует только SHA-256 открытого ключа начальной подписи. У `bao-agent-keys` два последовательных Pod. Первый через OpenBao Agent создаёт отсутствующие ключи с `cas=0`, перечитывает их и фиксирует успешное состояние. Второй заново входит через Agent и требует существующую первую версию каждого ключа. Ни один из двух Pod не выводит значения. В этом прогоне инициализация выделена в отдельный релиз для каждой службы. Привязку к первому фактическому старту приложения ещё нужно проверить вместе с самим приложением.

## Приёмка 16 декабря

| Наблюдение | Полученный результат |
|---|---|
| Helm | 13 из 13 `deployed`. Для каждого проверены сохранённые манифесты, хуки и параметры. В манифестах и хуках отсутствуют объекты `Secret` |
| cert-manager | 21 из 21 `Certificate` и 21 из 21 `Issuer` имеют `Ready=True`. Из них 4 стартовые пары и 17 рабочих профилей, подписанных шестью промежуточными CA одного корня OpenBao |
| Инициализация KV | В трёх namespace получено неизменяемое состояние `ready` формата 1. Оба Pod завершились для каждого набора из 5 ключей Iori, 2 ключей Kaname и 1 ключа Envoy |
| Замена Pod OpenBao | Новый UID Pod, прежний UID PVC, без изменения UID и resourceVersion у `openbao-shamir` и `openbao-pki`. Сервер снял печать и стал Ready, Deployment контроллера доступен |

Проверки не требуют просмотра содержимого Secret. Приёмка различает отсутствие ресурсов Secret в Helm и работу самого Kubernetes. У cert-manager есть служебный Secret вебхука и выходные TLS Secret. При первом запуске контейнер OpenBao создаёт `prt-openbao/openbao-shamir` с пятью долями. Хранение порога 3 из 5 в одном объекте предназначено для Kind. Доступ к этому объекту даёт весь порог. Восстановление production требует независимой защиты.

Для полного стенда остаются штатные Zot, Envoy, Victoria и Kyverno, базы через CNPG, вход и публикация модели Kaname, Iori с WALAdmission, проверка пользовательского инжектора через Kaname и сценарий регистрации и деплоя из admin Pod. Перед выпуском весь путь повторяется на одной ревизии. [Разделение ответственности и условия допуска](../product/production/openbao-platform.md) · [Развёртывание платформы](platform.md)
