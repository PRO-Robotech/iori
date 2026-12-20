# Iori и OpenBao на чистом Kind

## Профиль v78 и граница проверки

Для новой установки используйте только инструкцию из проверенного комплекта. Сборщик подставляет в неё ревизию кандидата и digest его образов. Исходный файл содержит образцы значений предыдущего выпуска. Профиль v78 с контроллерами ещё требует чистой приёмки. Не смешивайте результаты разных установок.

## История ревизии `044eca45`

Пакет v70 собран из `044eca450142dfdcb33ee467eb39ee658f66bc2e`. SHA-256 файла `SHA256SUMS` равен `64f9f12e731486c0a8d6afb45fcab1a9ecf72b261a4c3569729dc3d03e892f2d`. Ведомость содержит 585 файлов. В инструкции 11 команд Helm, по одному релизу на пространство имён. Единственный источник публичных CA платформы находится в `prt-trust-manager`. Для прямой доставки в Pod приложения используется один init-контейнер `iori-launch-init`. Его образ берётся из каталога OCI этого пакета. После последней установки разрешена только приёмка.

В [CLI Iori](cli.md#работа-через-iori-admin-0) можно создать командный аккаунт, пригласить коллегу, проверить текущее членство и открыть ему один проект для просмотра. При ожидании ответа Kaname консоль выводит команду восстановления. В терминале Linux можно редактировать команды стрелками. Пароли, коды подтверждения и содержимое файлов скрыты. Контроллер повторно проверяет смену ревизии в ходе чтения слота. Проверку этой сборки на чистом Kind проводят отдельно. Заказ пользовательской PostgreSQL и получение метрик через установленный стенд ещё не подтверждены. Допуска production v1 у пакета нет.

19 декабря 2026 года на предыдущем [чистом Kind с пакетом `a57716f0`](#чистый-kind-с-пакетом-a57716f0) прошли 11 установок и шесть сценариев `--scenario all`. [CI опубликовал семь образов того пакета](https://github.com/PRO-Robotech/iori/actions/runs/50481025218), включая лаунчер.

## Семь образов Iori в Docker Hub для `044eca45`

Отправка ветки `codex/iori-dockerhub-044eca45` запускает [CI Iori](../../.github/workflows/ci.yml) для исходного коммита `044eca450142dfdcb33ee467eb39ee658f66bc2e`. Первое задание выполняет тесты и сравнивает два архива побайтно. Оно передаёт следующему заданию только SHA-256. В этом прогоне полный архив с 17 образами остаётся на временном исполнителе. Для запросов на слияние и ветки `main` публикация в Docker Hub отключена.

Второе задание заново собирает тот же коммит на чистом исполнителе. Перед входом в Docker Hub SHA-256 архива должен совпасть с результатом первого задания и с закреплённым значением `61837a1519d2138fe0257d1105553f61e74d77d5babd0790d28c472eba6a6fc3`. Только шаг отправки получает `DOCKERHUB_USERNAME` и `DOCKERHUB_TOKEN` из GitHub Actions. После отправки CI удаляет временные данные входа, скачивает все семь образов по дайджестам анонимно и сверяет манифесты, конфигурации и слои. При ответе `unauthorized` проверьте права издателя на соответствующий репозиторий или доступность чтения без авторизации, в зависимости от шага сбоя.

После успешного задания `Publish seven verified Iori images including the launcher` используйте приведённые ниже полные ссылки для всех установок. Они заменяют шесть соответствующих ссылок вида `iori/…` из таблицы пакета. До создания узла проверьте доступность Docker Hub для анонимного чтения из сети Kind. При повторном запуске CI пропускает уже опубликованные образы с совпадающим дайджестом. Если тег с полным SHA занят другим манифестом, задание останавливается.

```sh
IORI_ADAPTER_IMAGE=docker.io/prorobotech/iori-adapter@sha256:da44f79cc2c053399f240b96d1739ed6670d37a7facaabe4bab3505076326e67
IORI_ADMIN_IMAGE=docker.io/prorobotech/iori-admin@sha256:45658229e05b903c7780133303a23db961cbe31c66ac4a12ae880321004e1858
IORI_CONTROLLER_IMAGE=docker.io/prorobotech/iori-controller@sha256:9a5049f469dc13cc36394c280e8ad35d2119700388ecdc370d36d57d4c6f0f45
IORI_API_IMAGE=docker.io/prorobotech/iori-api@sha256:4c4c40eb65ba29f2032f83e57b89352afa3a4683873f8d117b2770c22158fda4
IORI_PROJECTION_IMAGE=docker.io/prorobotech/iori-vault-projection-owner@sha256:00f007a72f2c5f05259bb1eea5e0c706f0eee72798fe0c0ec699c13ceea157f2
IORI_WAL_IMAGE=docker.io/prorobotech/iori-wal-owner@sha256:c6a84da64e02de53f787496d46951fad072c004ae82a489b2b6ea89f8b9c6170
```

Седьмой образ — [iori-launch-init](https://hub.docker.com/r/prorobotech/iori-launch-init). CI публикует его по тому же дайджесту, который передаётся Helm как `IORI_CARRIER_DIGEST`. Тег для всех семи образов равен полному SHA исходного коммита. Для проверки используйте `docker.io/prorobotech/iori-launch-init@sha256:54bd86d9b4ba2cc9e690545a0ebafb76e4a7509e2afeb07ff06aa83b2caeb5bf`. На стенде штатный издатель переносит образ из пакета в Zot и проверяет подпись перед выдачей квитанции. У запускаемого приложения адрес `zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init@sha256:54bd86d9b4ba2cc9e690545a0ebafb76e4a7509e2afeb07ff06aa83b2caeb5bf`.

В Pod приложения единственный `iori-launch-init` устанавливает обёртку и запрашивает допущенные значения. Реплики приложения используют один федеративный ServiceAccount Kaname. Проверка обеих проекций привязывает запрос к живому Pod. Токены остаются в init, само приложение читает только подготовленный комплект из ограниченного тома в памяти. [Доставка и проверка времени запуска](launcher-admission.md#измерить-время-запуска-pod)

В `IORI_BOOTSTRAP_REGISTRY` остаётся адрес сборочного TLS-реестра. Для установки из него нужны 29 манифестов. Это Envoy Gateway, Kaname, инструменты издателя, семь образов PostgreSQL и Kyverno и 19 образов узла и сервисов. Для приёмки нужны ещё два манифеста, `iori/imports/alpine` и `iori/imports/notes`. Kind берёт `iori-launch-init` из каталога OCI проверенного пакета.

Для повторной сборки `044eca45` в ветке поставки доступен [архив Kaname](../../.github/inputs/kaname-f564026b-source.tar). [Инструкция сборки](platform.md#1-собрать-и-проверить-контракт-локально) описывает проверку дерева и загрузку модуля из архива. Для установки готового пакета Go и этот архив не требуются.

## Входы установки

<!-- package:inputs -->
* Сначала проверьте подпись архива и его контрольную сумму по доверенной ведомости выпуска. Распакуйте проверенный архив в пустой каталог командой `tar --no-same-owner --same-permissions -xzf "$IORI_ARCHIVE"`. Сверьте файлы по вложенной описи контрольных сумм. Для файлов и каталогов, которые Kind подключает к узлу, нужны исходные права из архива даже при строгом `umask`.
* [Kind 0.33.0](https://github.com/kubernetes-sigs/kind/releases/tag/v0.33.0), Helm 4.2.4, один узел `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5`. Используйте [профиль создания Kind](../../deploy/kind-mvp/prerequisites/kind-openbao.yaml) из **собранного пакета**. Он включает каталог `node` с настройкой kubelet для этого digest служебного образа и исполняемые файлы из `bin`. Системные DNS, CNI и StorageClass предоставляет Kind. Service CIDR равен `10.96.0.0/16`, адрес `10.96.0.50` выделен Zot.
* Для Pod сервера OpenBao поставляется отдельный `RuntimeClass/iori-openbao`. Конфигурация Kind передаёт containerd [профиль runc](../../deploy/kind-mvp/prerequisites/node/openbao-runtime.json) через существующее подключение каталога `node` только для чтения. Мягкий и жёсткий лимиты `RLIMIT_CORE` равны нулю до запуска процесса. Профиль сохраняет остальные поля `cri-base.json` узла и исключает обработчик подключения файлов идентификации узла. Для других Pod настройки runc остаются прежними. При сообщении `no runtime for "iori-openbao" is configured` проверьте точную версию конфигурации Kind и заново разверните стенд из одного пакета.
* Воспроизводимая сборка пакета проверяет SHA-256 исходного архива OpenBao 0.30.8. Вложенная зависимость v78 содержит [изменения шаблона StatefulSet](../../scripts/release_namespace_charts.py) для проверки неизменности HCL, указания RuntimeClass, прямого запуска сервера с файлом ConfigMap и штатной задержки остановки перед SIGTERM. Установка не требует обработки манифестов. Контрольная сумма вложенной зависимости отличается от upstream. Сборка архивов v76 и v77 сохраняет исходные байты зависимости.
* Подсеть Pod — `10.244.0.0/16`. Чарт `kaname` закрепляет в `iori-kind-identity-config` единственный готовый IPv4-адрес Kubernetes из EndpointSlice сервиса `default/kubernetes`. Действующий `openbao-platform-controller` сравнивает его со своим адресом API и сверяет `issuer` с `https://kubernetes.default.svc.cluster.local`, а `jwks_uri` со штатным `https://<адрес узла>:6443/openid/v1/jwks`. Iori и издатель приложений проверяют тот же адрес. Исходящий доступ ограничен этим узлом и портом. При смене адреса узла профиль нужно установить заново. Адрес Service — `10.96.0.1:443`.
* Входящий запрос к [вебхуку контроллера](#вебхук-контроллера) проходит по обычному TLS. На обеих конфигурациях задана аннотация `cert-manager.io/inject-ca-from: prt-iori/tls-iori-controller-admission-server`. CA во все шесть записей подставляет cert-manager. Для хука не требуются файлы на узле, ключ клиента и дополнительные параметры kube-apiserver.
* Внутри Kind `kubeadm` ждёт до четырёх минут ответа API при начальной регистрации. Этот интервал охватывает загрузку статического Pod API-сервера и создание первой привязки RBAC. После настройки узла Kind отдельно ждёт его готовности до 180 секунд.
* Kubelet загружает одновременно до трёх образов разных Pod. Он сохраняет режим `AlwaysVerify` для проверки прав. При холодном старте проверьте доступность адресов из описи до создания Kind. Отсутствие прогресса Deployment в течение 600 секунд может завершить установку раньше таймаута Helm.
* С версии комплекта v71 узел также загружает `docker.io/timberio/vector:0.63.0-debian@sha256:66a72f7c2ba5e0a8a188cf8d5ea50eb7f9802b24150190fed33e577eb60bba54` напрямую из Docker Hub. Образ входит в конфигурацию DaemonSet релиза `iori-observability`. Проверьте доступ к этому репозиторию вместе с образами Iori.
* [Опись чартов](../../deploy/kind-mvp/prerequisites/artifacts.tsv) фиксирует источники, версии и SHA-256. Зафиксированы cert-manager 1.21.3, trust-manager 0.26.0, CNPG 0.30.0 с оператором 1.31.0, OpenBao 0.30.8 с сервером 2.7.3, Zot 0.1.124 с образом 2.1.24, Envoy Gateway 1.10.1, Victoria Metrics Operator 0.69.0 и Kyverno 3.10.0. У Zot поле appVersion в архиве отличается от запускаемого образа. Образ закреплён в values.
* [Опись одиннадцати установок](../../deploy/platform/installations.json) закрепляет каждую внешнюю зависимость по SHA-256. Родительские чарты уже содержат values, нужные CRD и исходные архивы поставщиков. Сохранены штатные шаблоны и тесты OpenBao и Zot. Для закрытого стенда предусмотрены [проверки доступа в родительских чартах](../../deploy/platform/helm-service-acceptance.md).
* Штатный чарт Envoy Gateway 1.10.1 запускает [контроллер с файловым входом HMAC](../../deploy/kind-mvp/prerequisites/envoy/patches/oidc-hmac-from-openbao-agent.patch). [Сборщик образа](../../scripts/build-kind-envoy-oci.py) использует Go 1.27.5, [исходники](https://github.com/envoyproxy/gateway/tree/e2c83b25ec870dfaec99f116ef971ddc08c8b075) из [архива Go](https://proxy.golang.org/github.com/envoyproxy/gateway/@v/v1.10.1.zip) с SHA-256 `08a35f38d247f2d0b16f36590cbb5ca5a650a2c951bbedac44a421472cc73c7a` и патч с SHA-256 `d21a613d4323197386c709ba1d12bf0b531584ac3952b7864b0e65818a0732dd`. Две независимые сборки дали побайтно одинаковые каталоги OCI. Шлюз и политика проверки образа получают одну ссылку из values зависимости. Внешний прокси остаётся штатным. Для отключённого сервиса ограничения запросов в конфигурации также задан digest из исходников Envoy Gateway 1.10.1.
* Kaname закреплён на `f564026b1a9776b19a08a781a6ddbbd8fe239764`. Исходный архив `kaname-installation-0.1.24.tgz` имеет SHA-256 `89db32b2297c0b4ba13aa8d62a80ca0398e4b2cdb4f799b7e1a8b160d7474e54`. Из архива побайтно переносится чарт `kaname` 0.1.0 с шестью согласованными патчами. Происхождение фиксирует файл `files/kaname/PROVENANCE` в пакете. Родительский чарт объявляет базу, Agent, почту и входные данные модели. Контроллер платформы сверяет федерацию и результат публикации. На исходный Git-объект [сборщик](../../scripts/build-kind-kaname-oci.py) накладывает [патч хранения ключей подписи, TOTP, почтовых кодов и ключей приложений](../../deploy/kind-mvp/prerequisites/kaname-runtime/patches/openbao-private-material.patch) с SHA-256 `50024ebab7b39bc8727b1cbdbc2d03601565ab6927086f7847b7fcfdf8556e85`. Патч дополняет проверку привязок при регистрации дочернего ресурса. При прямой выдаче роли `iori.operator` другому пользователю на окружение Kaname проверяет активное членство получателя в аккаунте проекта в транзакции выдачи. При повторном входе выдавший доступ пользователь с подтверждённым вторым фактором может прочитать исходную версию регистрации PostgreSQL. Запрос проходит через общий прикладной шлюз. Kaname проверяет все семь идентификаторов, владельца операции и действующую выдачу. Digest патча входит в метки образа. В Pod Kaname работают `openbao-private-agent`, Goose в `migrate`, штатный `publish-model` и сервер `kaname`. Мигратор читает три файла `*.iam.yaml` из ConfigMap и публикует модель в БД. В этом Pod нет образа Iori. У процесса Kaname есть отдельный Unix-сокет OpenBao Agent. В PostgreSQL для закрытой части ключа подписи хранится ссылка. Для TOTP в PostgreSQL остаются только ссылка, контрольная сумма и состояние фактора. Секрет создаётся через Agent с CAS 0 при подключении второго фактора.
* При первом запуске Kaname контроллер платформы создаёт в OpenBao один 256-битный ключ HMAC для почтовых кодов с условием CAS 0. При повторном запуске он проверяет существующую версию. Закрытый Agent Kaname читает эту версию через локальный сокет. При регистрации, смене адреса и восстановлении доступа в очереди PostgreSQL остаются ссылка на событие, версия ключа, срок и данные получателя. Отправитель вычисляет тот же код по ссылке. База тестового почтового ящика и временные файлы размещены в памяти Pod. Миграция `20261217120000` удаляет старые события с кодами и очищает историю ошибок отправки. Миграция `20261217130000` отделяет закрытый материал приложения от публичной записи операции. Миграция `20261217140000` закрепляет подтверждения полномочий за сеансом исполнителя в PostgreSQL. Этот профиль предназначен для чистой базы Kind. Миграция `20261217150000` даёт процессу Kaname право вызвать функцию чтения подтверждённой версии регистрации базы Iori.
* Для повторной сборки Kaname зафиксируйте локальную копию `kaname-f564026b-source.tar` с SHA-256 `2f3f299c09f3d490ab3a4d0bd97db3e8f18b30a50bce993cc3e20d8de9abe2a9`. После распаковки проверьте `git fsck --strict --full`, исходный commit и дерево `f6baf357ee3dae4374c8ae697e26a124e0d37cb7`. Доступность этого commit в публичных ветках не подтверждена. Для установки достаточно заранее собранного образа. При сборке из исходников передайте `--native-publication` в `scripts/build-kind-kaname-oci.py`. Опция включает закреплённые патчи `native-wrapping-key-files.patch` и `native-model-publication.patch`.
* Проверьте запас экземпляров inotify для пользователя узла и доступных дескрипторов до создания Kind. На хосте с несколькими кластерами при занятых 512 из 512 экземпляров kube-proxy завершился с `too many open files`. Для повторной проверки на этом хосте лимит временно увеличили до 1024 при 492 занятых. Требуемый запас зависит от нагрузки хоста. Чарты не изменяют настройки ядра.
* Kind монтирует только каталог служебного образа из проверенного пакета `oci/iori-launch-init` в `/opt/iori/oci/iori-launch-init` для чтения. В релизе `application-publisher` доступ к нему получает основной контейнер издателя по пути `/inputs/carrier`. Сохраните распакованный каталог на весь срок жизни узла. Переменная `IORI_CARRIER_DIGEST` содержит только digest манифеста. Релиз Iori берёт адрес реестра пользовательских образов из конфигурации установленного издателя приложений. Служебный образ не требуется публиковать в сборочном реестре. Издатель проверяет OCI-манифест, конфигурацию и слой, переносит образ во внутренний Zot с сохранением digest, повторно читает манифест и проверяет подпись перед записью квитанции. Если содержимое каталога не совпало с ожидаемым, установка завершается ошибкой без обращения к резервному источнику.
* Остальные образы, необходимые до запуска внутрикластерного Zot, должны быть доступны через отдельный TLS-реестр. [Сборочный реестр на отдельном Kind](../../deploy/kind-mvp/prerequisites/README.md#сборочный-реестр-на-отдельном-kind) использует [профиль с привязкой к мосту Docker](../../deploy/kind-mvp/prerequisites/kind-build-registry.yaml). В этой сети его постоянный адрес — `172.18.0.1:30555`. Перед установкой сверьте адрес моста, IP SAN сертификата и доступность digest образов, загружаемых из этого реестра. В `IORI_BOOTSTRAP_REGISTRY` укажите адрес реестра в формате `IPv4:порт`. В `IORI_BOOTSTRAP_REGISTRY_IP` укажите его IP, в `IORI_BOOTSTRAP_REGISTRY_CA` путь к открытому сертификату его CA. Каталог `certs.d` рядом с распакованным пакетом содержит настройки публичного доверия узла к этому реестру. Для строк с репозиторием добавьте префикс реестра и косую черту. В строке `IORI_CARRIER_DIGEST` скопируйте только значение `sha256:…`. Ключи, пароли и пользовательские токены в параметры Helm не передаются.

| Переменная | Образ или digest linux/amd64 |
|---|---|
| `IORI_ENVOY_GATEWAY_IMAGE` | `iori/iori-envoy-gateway@sha256:002f05b7b626289908cdeeac46229dd9070d0247bb5274031af0200da238b632` |
| `IORI_ADAPTER_IMAGE` | `iori/iori-adapter@sha256:da44f79cc2c053399f240b96d1739ed6670d37a7facaabe4bab3505076326e67` |
| `IORI_ADMIN_IMAGE` | `iori/iori-admin@sha256:45658229e05b903c7780133303a23db961cbe31c66ac4a12ae880321004e1858` |
| `IORI_NOTES_DIGEST` | `sha256:6fe97b2f361c039b1927b880f459ca78c2a592365a547ba66441ad24107c7299` |
| `IORI_CONTROLLER_IMAGE` | `iori/iori-controller@sha256:9a5049f469dc13cc36394c280e8ad35d2119700388ecdc370d36d57d4c6f0f45` |
| `IORI_API_IMAGE` | `iori/iori-api@sha256:4c4c40eb65ba29f2032f83e57b89352afa3a4683873f8d117b2770c22158fda4` |
| `IORI_PROJECTION_IMAGE` | `iori/iori-vault-projection-owner@sha256:00f007a72f2c5f05259bb1eea5e0c706f0eee72798fe0c0ec699c13ceea157f2` |
| `IORI_CARRIER_DIGEST` | `sha256:54bd86d9b4ba2cc9e690545a0ebafb76e4a7509e2afeb07ff06aa83b2caeb5bf` |
| `IORI_WAL_IMAGE` | `iori/iori-wal-owner@sha256:c6a84da64e02de53f787496d46951fad072c004ae82a489b2b6ea89f8b9c6170` |
| `IORI_PUBLISHER_TOOLING_IMAGE` | `iori/iori-launch-init-publisher-tools@sha256:9175dca89d06299c41885ba7d1c20d6e7038acb91258e98ad6153a341cb38545` |
| `KANAME_IMAGE` | `iori/kaname@sha256:02831a23e63c418166b7e61fc0578a29e43682f87bbc83871cea64d34b70d979` |

Перед созданием Kind издатель помещает образ примера из `oci/iori-notes` в `iori/imports/notes` того же сборочного TLS-реестра. Сверьте дайджест манифеста с полем `components.iori-notes.digest` в `release.json`. В переменную `IORI_NOTES_DIGEST` внесите только дайджест из таблицы. Чарт Iori возьмёт адрес из установленного `application-publisher` и передаст готовую ссылку в консоль. После входа пользователь может выполнить `image import --app app/APP_ID --example notes`. Пример проходит ту же проверку прав, публикацию и подписание в Zot, что и собственный образ пользователя. Для подключения PostgreSQL нужны заказ базы, допуск на миграцию, конфигурация и секрет приложения.

Для проверки пользовательского импорта в тестовом реестре подготовлен одноархитектурный образ `iori/imports/alpine@sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395`. К ссылке добавляется тот же адрес реестра. Для запуска системных служб этот тестовый образ не требуется.

### Образы PostgreSQL и Kyverno для linux/amd64

До создания Kind издатель размещает эти семь манифестов со всеми слоями и конфигурациями в том же сборочном Zot. Каждая ссылка во втором столбце ведёт к исходному OCI-индексу внутри пакета. Для каждого индекса выберите единственный дескриптор `linux/amd64` и сверьте его digest с третьим столбцом. Скопируйте его без преобразования формата под `$IORI_BOOTSTRAP_REGISTRY/` по указанному пути. Тег в ссылке PostgreSQL сохраняет номер версии для CNPG. При публикации используется тот же клиент mTLS `iori-build`, что и для образов Iori. После публикации подтвердите по TLS чтение манифеста, конфигурации и всех слоёв по их SHA-256, без клиентского ключа. При отсутствии хотя бы одного объекта остановите публикацию до запуска Kind.

| Исходный репозиторий и тег | SHA-256 индекса | Путь в сборочном реестре и digest манифеста |
|---|---|---|
| `ghcr.io/cloudnative-pg/postgresql:16.16-202612140810-standard-trixie` | [`sha256:fc1d69e76b6af748870952705311c14d5b33df7f0d8306fa045bd67c91e32241`](../../deploy/kind-mvp/prerequisites/upstream/cnpg-kaname-postgresql.json) | `iori/upstream/ghcr.io/cloudnative-pg/postgresql:16.16-202612140810-standard-trixie@sha256:8f9afdc182f397d757f1c5383be112915ae9a2186f7387acf5bb3fe6d5f7ad3f` |
| `ghcr.io/cloudnative-pg/postgresql:18.6-system-trixie` | [`sha256:48a0038fdd9672d12853d5300666b2592f97f9d34a993ea42e3ecb5a9a5e43e3`](../../deploy/kind-mvp/prerequisites/upstream/cnpg-iori-postgresql.json) | `iori/upstream/ghcr.io/cloudnative-pg/postgresql:18.6-system-trixie@sha256:aa3bb1c66039f4736786c004eb87bfe8c8f500718093ff2b9680fe50e5ae6bfe` |
| `reg.kyverno.io/kyverno/kyverno:v1.20.0` | [`sha256:9de49c5416ea536f00a205527197ac048abdf32c5a75d633cd9afff8928f359d`](../../deploy/kind-mvp/prerequisites/upstream/kyverno-admission.json) | `iori/upstream/reg.kyverno.io/kyverno/kyverno:v1.20.0@sha256:60c02e59bc914bee8eea21534720fff45fc8c81a3ceff09bdc84c3ab53fa4e90` |
| `reg.kyverno.io/kyverno/kyvernopre:v1.20.0` | [`sha256:339067e083430e0c97007541bef9cfdbac89bee13f7228772c77ae8aead14b8b`](../../deploy/kind-mvp/prerequisites/upstream/kyverno-pre.json) | `iori/upstream/reg.kyverno.io/kyverno/kyvernopre:v1.20.0@sha256:0b3ef40d1570c36b5f00c2847e48c1be80130af2eb97712f78f6fb225a064625` |
| `reg.kyverno.io/kyverno/background-controller:v1.20.0` | [`sha256:c72df38320a48fc9de10f9d23d087a117853bb08207b7f60f6d1e8457fb3ddb7`](../../deploy/kind-mvp/prerequisites/upstream/kyverno-background.json) | `iori/upstream/reg.kyverno.io/kyverno/background-controller:v1.20.0@sha256:a487519fe607c3ff01f7e1d1493d7c7bc84cb4118a2b5edc24611b1a507cb6f3` |
| `reg.kyverno.io/kyverno/cleanup-controller:v1.20.0` | [`sha256:0f9ce0c203561c52499e871a987ff987371f57385fcafe7af1a01dfd6db1feee`](../../deploy/kind-mvp/prerequisites/upstream/kyverno-cleanup.json) | `iori/upstream/reg.kyverno.io/kyverno/cleanup-controller:v1.20.0@sha256:2c3356d8aa2d2b3001c804a5168d0d6604201b03694dd5bceb0e2db7a3520dcf` |
| `reg.kyverno.io/kyverno/reports-controller:v1.20.0` | [`sha256:f54e3cc106fadb1a615d0ec11c42f741f51d3580a5f70dfbe7bd7ec58864ef03`](../../deploy/kind-mvp/prerequisites/upstream/kyverno-reports.json) | `iori/upstream/reg.kyverno.io/kyverno/reports-controller:v1.20.0@sha256:a9b9bec641d46ef51d010769aac2bf4b6a2df1ff073bc8004a4ae970d6ebaf1b` |

Внутрикластерный Zot обслуживает прикладные образы и проверяет полномочия через Kaname. Для развертывания платформы используется отдельный сборочный реестр.

### Образы узла и сервисов для linux/amd64

До создания основного Kind издатель размещает в сборочном Zot ещё 19 образов из таблицы ниже по адресу `172.18.0.1:30555`. Для исходных OCI-манифестов сохраняются исходные байты. У шести образов Kubernetes и четырёх образов cert-manager исходный формат Docker v2. Реестр принимает эти манифесты в OCI. При преобразовании меняются только типы содержимого и сериализация JSON. Порядок, размеры и digest слоёв и конфигурации сохраняются. В столбце индекса стоит прочерк, если поставщик публикует этот образ по ссылке на одиночный манифест.

Пять штатных проверок Kyverno используют последнюю строку таблицы напрямую из GHCR. Проверьте доступность этого адреса для узла. Также требуется доступ к образу узла Kind и системным компонентам, которые поставляет сам Kind. Профиль рассчитан на установку с доступом к сети.

| Исходный образ | Индекс поставщика | Манифест linux/amd64 | Точный образ для загрузки |
|---|---|---|---|
| `registry.k8s.io/kube-apiserver:v1.37.0` | [`sha256:d1045e5c6d2f016797d22143eba7502e1bb712a4681836a7c35763a9c192dd70`](../../deploy/kind-mvp/prerequisites/upstream/kube-apiserver.index.json) | [`sha256:83f25d9626d2860003425ad0e31b4d3c73738b2ee16505fca9645d6443b719da`](../../deploy/kind-mvp/prerequisites/upstream/kube-apiserver.manifest.json) | [`172.18.0.1:30555/iori/upstream/registry.k8s.io/kube-apiserver:v1.37.0@sha256:01f809fd8e1fc928f22ea4e21aaee74f52f7feda0a0b9dacc539acb269e07ca3`](../../deploy/kind-mvp/prerequisites/upstream/kube-apiserver.oci.json) |
| `registry.k8s.io/kube-controller-manager:v1.37.0` | [`sha256:997c997924eb8574f63f204a0b0af133aaf33c10df84009c32d34037f4e0e077`](../../deploy/kind-mvp/prerequisites/upstream/kube-controller-manager.index.json) | [`sha256:9db48abfafe1ca12b8cd6208331e0867fa225cb173e7588627cdada1818bcee9`](../../deploy/kind-mvp/prerequisites/upstream/kube-controller-manager.manifest.json) | [`172.18.0.1:30555/iori/upstream/registry.k8s.io/kube-controller-manager:v1.37.0@sha256:5fd8920241fbd082414e2906ab6f1d75684717477d8388f2959ad3333eb4a1aa`](../../deploy/kind-mvp/prerequisites/upstream/kube-controller-manager.oci.json) |
| `registry.k8s.io/kube-scheduler:v1.37.0` | [`sha256:a27622f132aa09cf2461ba077894a070c0186ec607366d14e805912d4804d11f`](../../deploy/kind-mvp/prerequisites/upstream/kube-scheduler.index.json) | [`sha256:f705b23a4c819ed0f571ce1f618531acf59e3d53bec13896eb1c3a1d28488041`](../../deploy/kind-mvp/prerequisites/upstream/kube-scheduler.manifest.json) | [`172.18.0.1:30555/iori/upstream/registry.k8s.io/kube-scheduler:v1.37.0@sha256:9eab76af16fa6f122c1f6fe000bc5eebdf704049c860e053c0ccad79da09ec7c`](../../deploy/kind-mvp/prerequisites/upstream/kube-scheduler.oci.json) |
| `registry.k8s.io/etcd:3.7.0-0` | [`sha256:6ecefbe2510c4a30573a62a4d6dd175acf881ca67003fcd91849a16df7a724d5`](../../deploy/kind-mvp/prerequisites/upstream/etcd.index.json) | [`sha256:1f445fa5dd06b08f3c0cf9f46e2891e9bc66cbf7e0b9c66627c40658edf4bc98`](../../deploy/kind-mvp/prerequisites/upstream/etcd.manifest.json) | [`172.18.0.1:30555/iori/upstream/registry.k8s.io/etcd:3.7.0-0@sha256:2ac66fcef5c7c2874b17d747e701dd67c6faa705b38d930ef2140eca24861c6f`](../../deploy/kind-mvp/prerequisites/upstream/etcd.oci.json) |
| `registry.k8s.io/kube-proxy:v1.37.0` | [`sha256:77bf2b08ff8ac1a4a446cffaa85e79e87379c8cb54fcf60f2cb6c62c966829c8`](../../deploy/kind-mvp/prerequisites/upstream/kube-proxy.index.json) | [`sha256:f12572a048cde334f140cd7cbe04d7d1f064d630c65dacd9a979adc030d5998f`](../../deploy/kind-mvp/prerequisites/upstream/kube-proxy.manifest.json) | [`172.18.0.1:30555/iori/upstream/registry.k8s.io/kube-proxy:v1.37.0@sha256:1259bf6a2d8cf7e28bde0c519c9ee5098670bca681d1b26d74bc25f83e5096a7`](../../deploy/kind-mvp/prerequisites/upstream/kube-proxy.oci.json) |
| `registry.k8s.io/coredns/coredns:v1.14.6` | [`sha256:900f9c109f7a33545d3c811516e8376df9019147b750f5ce3e254468769176ea`](../../deploy/kind-mvp/prerequisites/upstream/coredns.index.json) | [`sha256:1ba6f47265602e2e50a9c4669e3a955e4298a0d30dc82f39293d4bf1a851e0ff`](../../deploy/kind-mvp/prerequisites/upstream/coredns.manifest.json) | [`172.18.0.1:30555/iori/upstream/registry.k8s.io/coredns/coredns:v1.14.6@sha256:7c0318ba7331afb111107e464a8a483d9f1463b7ded6c3156fabd2cbe6eb9384`](../../deploy/kind-mvp/prerequisites/upstream/coredns.oci.json) |
| `quay.io/jetstack/cert-manager-controller` | [`sha256:9f4f96a33c7774cef24466fcd85031997531a03a8d117f151126baa8d1290dcc`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-controller.index.json) | [`sha256:9b262e9493ab3e0daebc2c9cfbddc6df68b9ac91afc036a759584f3d49d607e5`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-controller.manifest.json) | [`172.18.0.1:30555/iori/upstream/quay.io/jetstack/cert-manager-controller@sha256:3f25606e8d15ec4178ad9de20e880dfbb7e8f83cfd07fc97af8f939f3776c019`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-controller.oci.json) |
| `quay.io/jetstack/cert-manager-webhook` | [`sha256:055ac8e9de6a0ba6763794838fe38944acc650f68ebe1b01dd8be079e580f458`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-webhook.index.json) | [`sha256:fc2845cc042ab57c8b98c5ff62462d50dcd5d8d3302f9e6875cd05042ce1020b`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-webhook.manifest.json) | [`172.18.0.1:30555/iori/upstream/quay.io/jetstack/cert-manager-webhook@sha256:5d70f4aad0a995f880b18c1d394e79e774f4fd7d0bfcec75fc95fcc2b9bd9756`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-webhook.oci.json) |
| `quay.io/jetstack/cert-manager-cainjector` | [`sha256:083d0e906f8eb44e255fe4ff817ae54e49f9ed82e22f1011bb4e9e4f4b8a641f`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-cainjector.index.json) | [`sha256:165691f631d61931a27e4fbbb82bbed8205431d0446b3c14d170081aeff75f0a`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-cainjector.manifest.json) | [`172.18.0.1:30555/iori/upstream/quay.io/jetstack/cert-manager-cainjector@sha256:bf4ef80d5fe5ea8c630ec48b7f2bc8ce61e070811094ad6a1ee410915c625ced`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-cainjector.oci.json) |
| `quay.io/jetstack/cert-manager-startupapicheck` | [`sha256:1c519d4afca1413d1e4ccd78bdc756184418ab55a34569a3b3de39d32f9974e1`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-startupapicheck.index.json) | [`sha256:6b9e17adc075c80c0c5cb1f901654f0efa4c5d4b1a8b369985ac67f5bbb0b8d2`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-startupapicheck.manifest.json) | [`172.18.0.1:30555/iori/upstream/quay.io/jetstack/cert-manager-startupapicheck@sha256:70ad5e67898458c5f39adc58c477bfd529c5d3a9f4ed65707bfe75e66998b442`](../../deploy/kind-mvp/prerequisites/upstream/cert-manager-startupapicheck.oci.json) |
| `quay.io/jetstack/trust-manager` | [`sha256:783afe31d39f122a811b96ac3aedab9f358488088df21622ae5b057b4a38b5c2`](../../deploy/kind-mvp/prerequisites/upstream/trust-manager.index.json) | [`sha256:5540fc21fd49a048fae2eab303ee35425497f936838f7d9cd91cc01430c21a45`](../../deploy/kind-mvp/prerequisites/upstream/trust-manager.manifest.json) | [`172.18.0.1:30555/iori/upstream/quay.io/jetstack/trust-manager@sha256:5540fc21fd49a048fae2eab303ee35425497f936838f7d9cd91cc01430c21a45`](../../deploy/kind-mvp/prerequisites/upstream/trust-manager.manifest.json) |
| `ghcr.io/openbao/openbao:2.7.3` | — | [`sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b`](../../deploy/kind-mvp/prerequisites/upstream/openbao-agent-envoy.manifest.json) | [`172.18.0.1:30555/iori/upstream/ghcr.io/openbao/openbao:2.7.3@sha256:b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b`](../../deploy/kind-mvp/prerequisites/upstream/openbao-agent-envoy.manifest.json) |
| `ghcr.io/project-zot/zot-linux-amd64:v2.1.24` | — | [`sha256:9988964dc3f76fed99ad9097d096724d2ebce996643de27fc3915c83491b5a91`](../../deploy/kind-mvp/prerequisites/upstream/zot-registry.manifest.json) | [`172.18.0.1:30555/iori/upstream/ghcr.io/project-zot/zot-linux-amd64:v2.1.24@sha256:9988964dc3f76fed99ad9097d096724d2ebce996643de27fc3915c83491b5a91`](../../deploy/kind-mvp/prerequisites/upstream/zot-registry.manifest.json) |
| `ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0` | [`sha256:6ed63fb1eabc68487e1abdc5ca70973ccb8caced885f887a8953f0260ca9293e`](../../deploy/kind-mvp/prerequisites/upstream/cnpg-generated-bootstrap.index.json) | [`sha256:4bdeaa816d16a2f762505ed08420ce4d91c63cf1f8713c487661d7be58c757b6`](../../deploy/kind-mvp/prerequisites/upstream/cnpg-generated-bootstrap.manifest.json) | [`172.18.0.1:30555/iori/upstream/ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0@sha256:4bdeaa816d16a2f762505ed08420ce4d91c63cf1f8713c487661d7be58c757b6`](../../deploy/kind-mvp/prerequisites/upstream/cnpg-generated-bootstrap.manifest.json) |
| `ghcr.io/axllent/mailpit:v1.35.1` | [`sha256:1f1a10999bb1ff72519f4d2693b1e08d878dd90f3beeb6abb5ecf1889f960721`](../../deploy/kind-mvp/prerequisites/upstream/kaname-mailbox.index.json) | [`sha256:c77114b22db59fa1ce39612a85f000fd078fc518d8f75283310b7b08a54ade77`](../../deploy/kind-mvp/prerequisites/upstream/kaname-mailbox.manifest.json) | [`172.18.0.1:30555/iori/upstream/ghcr.io/axllent/mailpit:v1.35.1@sha256:c77114b22db59fa1ce39612a85f000fd078fc518d8f75283310b7b08a54ade77`](../../deploy/kind-mvp/prerequisites/upstream/kaname-mailbox.manifest.json) |
| `docker.io/envoyproxy/envoy:distroless-v1.40.2` | [`sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded`](../../deploy/kind-mvp/prerequisites/upstream/envoy-dataplane.index.json) | [`sha256:16e0d4dac937ffa34103aa6ba1013dc2030b9de2a249273c8d23c7c5c2989664`](../../deploy/kind-mvp/prerequisites/upstream/envoy-dataplane.manifest.json) | [`172.18.0.1:30555/iori/upstream/docker.io/envoyproxy/envoy:distroless-v1.40.2@sha256:16e0d4dac937ffa34103aa6ba1013dc2030b9de2a249273c8d23c7c5c2989664`](../../deploy/kind-mvp/prerequisites/upstream/envoy-dataplane.manifest.json) |
| `docker.io/victoriametrics/operator:v0.76.0` | [`sha256:c0655485e33b4bcac00839f4842778fa807a9344d33729684a14f26e5a1e2755`](../../deploy/kind-mvp/prerequisites/upstream/victoria-operator.index.json) | [`sha256:6ac82f92bf6a0985432147663a9fef3891b8181ac233dbf8430ae86467bdc2aa`](../../deploy/kind-mvp/prerequisites/upstream/victoria-operator.manifest.json) | [`172.18.0.1:30555/iori/upstream/docker.io/victoriametrics/operator:v0.76.0@sha256:6ac82f92bf6a0985432147663a9fef3891b8181ac233dbf8430ae86467bdc2aa`](../../deploy/kind-mvp/prerequisites/upstream/victoria-operator.manifest.json) |
| `docker.io/victoriametrics/victoria-logs` | [`sha256:66f069eca6c23ac2480e4344df62e70875834d90659d54897ab8ab46380ab673`](../../deploy/kind-mvp/prerequisites/upstream/victoria-logs.index.json) | [`sha256:7d586655fd870c28e8b7625227fd3f95b60b49fe51a57e8ac9c07a7f2b718c0a`](../../deploy/kind-mvp/prerequisites/upstream/victoria-logs.manifest.json) | [`172.18.0.1:30555/iori/upstream/docker.io/victoriametrics/victoria-logs@sha256:7d586655fd870c28e8b7625227fd3f95b60b49fe51a57e8ac9c07a7f2b718c0a`](../../deploy/kind-mvp/prerequisites/upstream/victoria-logs.manifest.json) |
| `docker.io/victoriametrics/victoria-metrics` | [`sha256:ba4d76cc1259e3cd11333778b303a9ba3e0929c7d6331888596abb056b31e4af`](../../deploy/kind-mvp/prerequisites/upstream/victoria-metrics.index.json) | [`sha256:91d2db57e6bdb694e3131ab906c183d9c9e9ae48a4653331268e32f3d7eecd14`](../../deploy/kind-mvp/prerequisites/upstream/victoria-metrics.manifest.json) | [`172.18.0.1:30555/iori/upstream/docker.io/victoriametrics/victoria-metrics@sha256:91d2db57e6bdb694e3131ab906c183d9c9e9ae48a4653331268e32f3d7eecd14`](../../deploy/kind-mvp/prerequisites/upstream/victoria-metrics.manifest.json) |
| `ghcr.io/kyverno/readiness-checker:v1.20.0` | [`sha256:6079a30d75fe7ba868a5a7e5dfa71ee92a3a8bae97adcea1c8cfb1009280ee6c`](../../deploy/kind-mvp/prerequisites/upstream/kyverno-tests.index.json) | [`sha256:db5b8331335ff4b799daf3b6f112a744ed2891a1ef8507ee4e42669a8b576e18`](../../deploy/kind-mvp/prerequisites/upstream/kyverno-tests.manifest.json) | [`ghcr.io/kyverno/readiness-checker:v1.20.0@sha256:6079a30d75fe7ba868a5a7e5dfa71ee92a3a8bae97adcea1c8cfb1009280ee6c`](../../deploy/kind-mvp/prerequisites/upstream/kyverno-tests.index.json) |

При старте узла kubeadm читает шесть деклараций из смонтированного только для чтения каталога `node/bootstrap`. Для четырёх статических Pod, DaemonSet kube-proxy и Deployment CoreDNS kubeadm проверяет исходный образ перед заменой. Несовпадение прерывает создание узла. Используются [встроенные цели kubeadm 1.37.0](https://github.com/kubernetes/kubernetes/blob/v1.37.0/cmd/kubeadm/app/util/patches/patches.go). Проверка доступа kubelet остаётся в режиме `AlwaysVerify`.

Чарт `iori-cert-manager` включает настройки зеркала. Сборочный Kind закреплён отдельно на версии 0.32.0 с Kubernetes 1.36.1. Он устанавливает cert-manager до запуска собственного Zot.

## Последовательность установки

При первом `helm install` для trust-manager, OpenBao и Iori задайте одинаковый профиль `iori-database`, как в командах ниже. Helm закрепляет выбор в `openbao-trust-source` и проверяет совпадение при установке. При ошибке исправьте исходные параметры и повторите установку на чистом Kind.

Рабочий каталог — `deploy/kind-mvp/prerequisites` распакованного пакета. Для создания чистого Kind используйте команду `kind create cluster --config kind-openbao.yaml --name iori-rollout --wait 180s` с отдельным kubeconfig. Сверьте контекст с именем нового кластера. Дальнейшее развёртывание состоит исключительно из установок Helm. Дождитесь успешного завершения каждой команды. В этом профиле `KUBECONFIG` указывает на один файл. Все архивы в `../../platform/helm` готовы к установке. Загрузка зависимостей и генерация values на машине оператора не требуются.

```sh
helm install --create-namespace --wait --timeout 5m cert-manager ../../platform/helm/iori-cert-manager-0.2.0.tgz -n prt-cert-manager
helm install --create-namespace --wait --timeout 5m trust-manager ../../platform/helm/iori-trust-manager-0.2.0.tgz -n prt-trust-manager --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string certificateProfile=iori-database
helm install --create-namespace --wait --timeout 10m openbao ../../platform/helm/iori-openbao-0.2.0.tgz -n prt-openbao --set-string openbao.ioriAdapterImage="$IORI_ADAPTER_IMAGE" --set-string certificateProfile=iori-database --set-string openbao.server.extraEnvironmentVars.IORI_CERTIFICATE_PROFILE=iori-database
helm install --create-namespace --wait --timeout 5m cnpg ../../platform/helm/iori-cnpg-0.2.0.tgz -n prt-cnpg --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set managedQualification.enabled=true --set managedQualification.kindAudit=true
helm install --create-namespace --wait --timeout 10m zot ../../platform/helm/iori-zot-0.2.0.tgz -n prt-zot --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string carrierDigest="$IORI_CARRIER_DIGEST"
helm install --create-namespace --wait --timeout 10m envoy ../../platform/helm/iori-envoy-0.2.0.tgz -n prt-envoy --no-hooks --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string gateway-helm.global.images.envoyGateway.image="$IORI_ENVOY_GATEWAY_IMAGE"
helm install --create-namespace --wait --timeout 10m iori-observability ../../platform/helm/iori-observability-0.2.0.tgz -n prt-observability --server-side=false --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 15m iori-kyverno ../../platform/helm/iori-kyverno-0.2.0.tgz -n prt-kyverno -f ../../platform/kyverno/registry-helper.yaml --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string "kyverno.admissionController.extraInitContainers[0].image=$IORI_ADMIN_IMAGE"
helm install --create-namespace --wait --timeout 15m kaname ../../platform/helm/iori-kaname-0.2.0.tgz -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string kaname.image="$KANAME_IMAGE"
helm install --create-namespace --wait --timeout 10m application-publisher ../../platform/helm/iori-oci-publish-0.2.0.tgz -n prt-oci-publish --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.registry="$IORI_BOOTSTRAP_REGISTRY" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
helm install --create-namespace --wait --timeout 15m iori ../../platform/helm/iori-0.2.0.tgz -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string kindApplication.sourceRevision=044eca450142dfdcb33ee467eb39ee658f66bc2e --set-string kindApplication.images.api="$IORI_API_IMAGE" --set-string kindApplication.images.controller="$IORI_CONTROLLER_IMAGE" --set-string kindApplication.images.adapter="$IORI_ADAPTER_IMAGE" --set-string kindApplication.images.admin="$IORI_ADMIN_IMAGE" --set-string kindApplication.notesDigest="$IORI_NOTES_DIGEST" --set-string kindApplication.images.projection="$IORI_PROJECTION_IMAGE" --set-string kindApplication.carrierDigest="$IORI_CARRIER_DIGEST" --set-string kindApplication.images.wal="$IORI_WAL_IMAGE" --set-string kindApplication.kanameImage="$KANAME_IMAGE" --set-string certificateProfile=iori-database --set openBaoBindingLease.enabled=true --set databaseOrder.nativeRuntime=true --set databaseOrder.managedQualification=true --set databaseOrder.kindWriterFence=true
```

Перед завершением установки `trust-manager` Helm ждёт проверочный Pod `trust-manager-startupapicheck`. Штатная проверка `/readyz` обращается к самому Pod контроллера. Для следующего релиза нужен доступ через `trust-manager.prt-trust-manager.svc:443`. Поэтому проверочный Pod сверяет предъявленный TLS-сертификат с публичным `tls.crt` и отправляет напрямую вебхуку пробный `AdmissionReview` с `dryRun: true` для `trust-openbao-root`. Он проверяет разрешение и UID ответа, не создаёт Bundle и не получает токен ServiceAccount, закрытый ключ или права Kubernetes. На повторные попытки при временной сетевой ошибке отведено 60 секунд. Helm удаляет Pod при успехе и оставляет его для диагностики при отказе. Прохождение запроса от API-сервера и синхронизацию Bundle проверяют при установке OpenBao и при приёмке.

Каждая команда ждёт готовности релиза. Контроллер платформы связывает квитанцию модели Kaname с реальными UID и состоянием PostgreSQL. Перед готовностью `application-publisher` сверяет закреплённый OCI-образ лаунчера в Zot, его подпись и открытое подтверждение. Дальнейшие установки читают эти данные. Для настройки не требуется запускать Job или изменять Kubernetes вручную.

В [штатном чарте Kyverno 3.10.0](https://github.com/kyverno/kyverno/blob/v1.20.0/charts/kyverno/templates/admission-controller/deployment.yaml) есть обязательный init-контейнер `kyverno-pre`. Он [выбирает лидера и очищает данные старой установки](https://github.com/kyverno/kyverno/blob/v1.20.0/cmd/kyverno-init/main.go). На чистом Kind старая установка отсутствует. Вместе с защитой служебных учётных записей Helm в релизе OpenBao устанавливает политики `iori-kyverno-fresh-install` и `iori-kyverno-init-isolation` с их привязками. Перед установкой Kyverno его родительский чарт читает все четыре объекта и сверяет владельца и спецификации. При создании Pod только для `prt-kyverno/kyverno-admission-controller` встроенная [MutatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/mutating-admission-policy/) исключает из шаблона закреплённую версию `kyverno-pre`. ValidatingAdmissionPolicy требует единственный локальный помощник реестра с двумя томами `emptyDir`. В Deployment остаётся исходный шаблон вендора. Приёмка проверяет запущенные Pod и отсутствие Lease `kyvernopre` и `kyvernopre-lock`. Этот профиль предназначен только для новой установки.

У Envoy флаг `--no-hooks` отключает штатную генерацию закрытых ключей. TLS Secret заполняет cert-manager. Helm создаёт CRD, закрытый `WALAdmission` поколения 0, исходную NetworkPolicy и единственный Cluster Iori из двух экземпляров PostgreSQL. `iori-controller` сверяет UID кластера, дисков и экземпляров, подтверждает репликацию исходного WAL и меняет список разрешённых клиентов. `iori-migrate --require-wal` в Pod API читает допуск, выполняет SQL и завершается. У него нет полномочий изменять объекты Kubernetes. [Условия допуска и поведение при отказе](openbao-bootstrap-calls.md#как-открывается-доступ-к-postgresql). В единственном Cluster Iori задан `wal_level=replica` для физической синхронной репликации. Если локальная запись отстаёт, Iori может ускорить её отправку пустым маркером. Для каждой защищённой операции остаётся обязательным отдельное подтверждение исходной границы WAL на назначенной реплике через `WALAdmission`.

Две реплики `iori-gateway` стартуют последовательно. Единственный init-контейнер `prepare-gateway` читает Deployment Iori и три подтверждения регистрации, проверяет их и подготавливает локальные файлы. Регистрацию клиентов, сверку прав и активацию JWT в OpenBao выполняет `openbao-platform-controller`. Envoy направляет запросы в общий шлюз, который проверяет пользователя и права на защищённые методы Iori.

Объекты Kubernetes создаёт Helm, дальнейшие изменения выполняют контроллеры при сверке состояния. Init-контейнеры и проверки готовности могут читать входные данные, готовить локальные файлы и выполнять миграции БД. Изменять через них политики, RBAC, допуски, Secret или ConfigMap запрещено. Повторное развёртывание проходит через Helm либо согласованный GitOps-контроллер. Для этой чистой приёмки используются только приведённые команды Helm.

При импорте OCI-образа публичный API сохраняет в PostgreSQL заявку с подтверждением WAL. Контроллер `application-publisher` забирает заявки по mTLS с `iori-api.prt-iori.svc.cluster.local:18443`. Перед созданием Job в `prt-oci-publish` он запрашивает разрешение у API, который заново проверяет допуск. В Job `trust-zot-server` задаёт доверие к HTTPS-адресу Zot, а `trust-openbao-root` и `trust-image-signing` дают два отдельных файла для проверки цепочки подписи. Команда `iori image import` читает сохранённый результат и сверяет адрес и digest. [Контракт импорта](../product/production/image-import.md)

### Откуда компоненты получают доверенные CA

1. cert-manager поднимает TLS вебхука trust-manager и начального слушателя OpenBao. Оба механизма запуска работают до создания PKI платформы. Их сертификаты не входят в доверенные CA приложений.
2. При первом запуске OpenBao создаёт единый корень и ключи выпуска. В `prt-trust-manager/openbao-trust-source` контроллер платформы сохраняет открытые сертификаты, UID этой ConfigMap и SHA-256 её содержимого. Запись разрешена в пустой резерв с проверкой UID и версии. При следующих запусках контроллер сверяет уже опубликованные данные. Подписывающие ключи PKI платформы остаются в OpenBao.
3. В профиле `iori-database` trust-manager распределяет 29 полей каталога через 29 `Bundle` в 71 целевую ConfigMap. Каталог содержит один корень, 26 промежуточных CA и два самоподписанных якоря PostgreSQL. Из промежуточных CA 24 обслуживают системные сертификаты, `d5-binding-client` предназначен для клиентов подтверждённых заказов, а `operator-client` задаёт доверие для обслуживания. В каталоге 27 разных открытых ключей. Якоря повторно используют ключи соответствующих CA. Для PostgreSQL Kaname сохраняется Bundle `bao-certificates-trust` с ключом `kaname-postgres.ca.crt` в `prt-kaname` и `prt-openbao`. Полный набор проекций находится в `prt-openbao`, а локальные копии получают только потребители. [Распределение доверия по профилям](../../deploy/kind-mvp/prerequisites/helm/bao-certificates/README.md#каталог-и-распространение-доверия)
4. В самом релизе OpenBao первый Vault Issuer работает через начальный TLS на порту 8215. Для `bao-managed-https-issuer-client` контроллер платформы после сверки каталога устанавливает новое TLS-соединение с OpenBao на порту 8200, доверяя только `trust-openbao-server`. Он публикует тот же публичный CA в `prt-openbao/openbao-serving-ca` только после успешной проверки `GET /v1/sys/health`. cert-manager наблюдает за именованным `caBundleSecretRef`. Поэтому создание Secret становится сигналом повторить проверку Issuer с уже действующей цепочкой. В последующих релизах родительский чарт берёт `caBundle` из проверенного результата `trust-openbao-server`. cert-manager получает короткоживущий токен нужного ServiceAccount и выпускает сертификат через именованную роль PKI в OpenBao. Вебхукам Kubernetes доверие доставляет cainjector по аннотации.
5. [CNPG](https://github.com/cloudnative-pg/cloudnative-pg/blob/v1.31.0/pkg/reconciler/instance/certificate/reconciler.go#L238-L265) и [Kyverno](https://github.com/kyverno/kyverno/blob/v1.20.0/pkg/tls/reader.go#L12-L27) ожидают CA в Secret. Уже работающий `openbao-platform-controller` сверяет проекции всех CA с отпечатком первичного каталога и создаёт ещё четыре неизменяемых объекта помимо `openbao-serving-ca`. Для двух PostgreSQL это раздельные `ca.crt`, для обоих вебхуков Kyverno это `tls.crt`. В этих объектах нет закрытых ключей. Разрешения контроллера ограничены именами, а trust-manager не получает чтение Secret приложений. Ключи пользователей БД остаются в клиентских TLS Secret от cert-manager. Отдельные объекты для владельцев initdb содержат открытое имя и пустое поле пароля, чтобы оператор не выпустил пароль.

При недоступности Bundle проверьте `Synced`, UID владельца целевой ConfigMap и `status.conditions` у Issuer. При расхождении отпечатков контроллер снимает готовность, существующие CA не перезаписываются. Текущая схема не предусматривает автоматическую смену корня или замещение утраченного ключа выпуска. Перевыпуск рабочих сертификатов обслуживает cert-manager.

### Хранение журналов и метрик

В релизе `iori-observability` сначала запускается оператор Victoria. Его вебхук использует сертификат cert-manager, проверку с `failurePolicy: Fail` и цепочку доверия OpenBao. После готовности оператора Helm создаёт VLSingle и VMSingle через `post-install`. Параметр `--server-side=false` задаёт создание через POST. Если после проверки имени другой процесс успел создать объект с тем же именем, Helm завершится с конфликтом и сохранит появившийся объект. Эти два объекта и ограничивающая входящий трафик NetworkPolicy сохраняются при удалении релиза. Очистка самого кластера Kind уничтожает его локальные тома. Не используйте этот способ для сохранения журналов между разными кластерами.

С формата v71 управляемый HTTPS-маршрут получает уникальную отметку при создании. Контроллер сверяет Gateway и HTTPRoute, затем сохраняет привязку к аккаунту, проекту, приложению и окружению в `prt-observability/iori-observation-registry`. Он может читать и обновлять только эту ConfigMap в пространстве наблюдаемости. Helm сохраняет реестр при удалении релиза. При повторной установке чарт проверяет владельца и останавливается, если хранилища сохранились без реестра. Резервная копия хранилищ должна включать соответствующий реестр, чтобы номера клиентов VictoriaLogs не достались другим приложениям.

Vector на каждом узле читает журналы контейнеров Envoy в `prt-envoy`. Для новых файлов задан интервал поиска в одну секунду. Для этого у него есть доступ только на чтение к каталогу узла `/var/log/pods`, а также `list` и `watch` для Pod и Node. Фильтр выбирает стандартный вывод прокси по меткам. Соседний контейнер `observation-collector` получает по локальному HTTP только разрешённые поля, проверяет привязку и отправляет записи в VictoriaLogs и счётчики в VictoriaMetrics. У этого контейнера нет токена Kubernetes и тома с журналами узла. В записи нет пути, параметров запроса, тела или заголовков HTTP.

Доставка ConfigMap через kubelet может отставать от первых запросов. Сборщик хранит в памяти до 512 ещё не привязанных событий на узел, до 128 на отметку маршрута, не дольше двух минут от начала запроса. До проверки привязки они не попадают в хранилища. Время события берётся из поля `request_start` Envoy. Время записи CRI служит верхней границей при проверке события. Счётчик обновляется при обработке. Переполнение, перезапуск или недоступность хранилища могут привести к пропускам. В журнале сборщика ищите `observation collector dropped data` и счётчики `invalid_events`, `unbound_events`, `failed_log_events`, `discarded_metric_events`.

Запросы пользователя идут через Iori API. Для частного сервиса чтения cert-manager выпускает `tls-iori-observability-query-server` от существующего CA `backend-servers`. Сервис проверяет клиентскую цепочку и идентификатор сертификата `tls-iori-api-to-proxy-client`. Пользователю нужны только [команды консоли](cli.md#частота-запросов-и-ошибок-http). В приёмке сценарий `web` сверяет конкретный ответ HTTPS с записью ingress, затем проверяет обе серии HTTP. Сборщик и сервис чтения получают проекции независимо. Проверка отводит две минуты на доставку привязки и ещё два шага по 15 секунд на измерения. Если обе проверки прошли, ожидание сразу завершается. По строкам `TIMING web_observation` видны число событий, точное совпадение с запросом, число точек обеих серий и результат проверки частот. Проверка не охватывает загрузку CPU, памяти, диска и сети.

### Имена и границы доступа

В `prt-iori` базовый профиль объявляет 34 сертификата, а `iori-database` — 49. В профиле базы сертификат подписи подтверждений CNPG принадлежит центральному Iori API. Две клиентские пары регистрации OAuth выпускаются для контроллера в `prt-openbao`. Реплики одного компонента используют одну идентичность. В `prt-iori` имя Secret совпадает с именем Certificate. [Инвентарь и назначения](kind-certificates.md)

| Пример | Кто предъявляет сертификат |
|---|---|
| `tls-iori-api-server`, `tls-kaname-server` | Сервер на своих DNS-именах. API использует один сертификат для пяти слушателей, включая `18443` для издателя. |
| `tls-iori-api-to-kaname-client` | Iori API при подключении к Kaname. |
| `tls-application-publisher-client` | `application-publisher` из `prt-oci-publish` при получении заявки с Iori API. |
| `tls-iori-controller-to-proxy-client` | Контроллер при обращении к сервисам proxy. |
| `tls-iori-proxy-internal-client` | Proxy при вызове собственных слушателей. |
| `tls-envoy-peer` | Участник обмена, которому нужны оба назначения TLS. |
| `tls-iori-controller-workload-signer` | Контроллер для подписи подтверждения. У ключа нет назначения TLS. |

Клиентские сертификаты `tls-iori-oauth-bootstrap-to-kaname-client` и `tls-iori-bootstrap-to-kaname-client` получают разные права Kaname. Сертификаты `tls-iori-postgres-server` и `tls-iori-postgres-replication-client` использует CNPG. Контроллер и proxy получают только открытые части этих двух сертификатов для сверки WAL.

В базовый профиль `prt-iori` входят 24 клиентских, 5 серверных сертификатов и 5 ключей подписи. Клиент репликации PostgreSQL выделен отдельно. Для OpenBao чтение метаданных и проверка профиля имеют разные политики. Для заказов пользовательской базы профиль Kind использует `iori-database`. Слушатель проверки проекции работает в `iori-proxy` в обоих профилях. В `prt-observability` родительский чарт заказывает `tls-victoria-operator-webhook-server` у `Issuer/bao-victoria-webhook`. VictoriaMetrics Operator читает Secret `iori-victoria-operator-validation`. Сервер валидации включён через `extraArgs`, а его 27 правил задаются через `extraObjects` по CRD того же архива. Имена Secret для штатных потребителей заданы в `spec.secretName`.

### DNS для обращений к владельцу WAL

В профиле Kind для `iori-api`, `iori-controller`, `iori-acl-controller` и `iori-proxy` действует `ClusterFirst`. У имён вида `iori-wal-owner.prt-iori.svc.cluster.local` четыре точки. Параметр `ndots:4` ставит полное имя первым при разрешении адреса. Успешный ответ исключает три лишних поиска по суффиксам Kubernetes. Резолвер Go с `use-vc` начинает запрос по TCP. Настройки `timeout:1` и `attempts:2` задают секунду на обмен и до двух попыток для адреса DNS. Действующий срок RPC может прервать запрос раньше. Правила сети, полные имена в сертификатах и проверка собеседника при каждом подключении сохранены.

Для события `WAL client verification unavailable` сопоставляйте `stage` и `dns_state`. Поле `dns_started_after_ms` измеряет время с начала HTTP-обмена до начала разрешения имени. Состояние `pending` и поле `dns_pending_ms` означают, что на момент фиксации ошибки ответ ещё не наблюдался. Для `succeeded` и `failed` отдельно записывается `dns_duration_ms`. При отсутствии DNS-события полей нет. Журнал не содержит адреса, содержимого запроса или текста ошибки резолвера.

### Вебхук контроллера

Kubernetes вызывает Service `iori-controller-native-create.prt-iori.svc:443`. Service направляет запрос в `iori-controller` на порт 9444. Сервер предъявляет `tls-iori-controller-admission-server`. В обратном направлении контроллер обращается к API Kubernetes с токеном ServiceAccount `prt-iori/iori-controller`.

В обеих конфигурациях вебхука проверьте заполнение `caBundle` и `failurePolicy: Fail` для всех шести путей. `/validate/native-create` и `/validate/native-update` проверяют операции с ресурсами приложения, `/validate/native-material-create` проверяет материалы доставки, `/mutate` и `/validate` подготавливают и проверяют Pod. Путь `/validate/managed-https-create` проверяет создание объектов маршрута для конкретного web-компонента. Приёмочный сценарий выполняет эти проверки до регистрации пользователя.

## Какие Pod остаются после установки

В профиле с отдельным [хранилищем аудита OpenBao](../product/production/openbao-platform.md) к StatefulSet подключается PVC `audit` на 2 GiB с доступом ReadWriteOnce. Проверьте состояние `Bound` и отдельный том `data` для PebbleDB. Установочный контейнер создаёт закрытый каталог на диске аудита. Журнал не нужно передавать в консоль пользователя или монтировать вместе с данными OpenBao в Iori.

Сверяйте имя владельца, namespace и готовность его реплик. Суффикс имени Pod меняется при замене. Отдельно проверяйте состояние объектов, которыми управляют контроллеры.

| Namespace | Владелец Pod | Что проверять |
|---|---|---|
| `prt-trust-manager` | Deployment `trust-manager` | Поддерживает CA в назначенных ConfigMap по ресурсам Bundle. |
| `prt-iori` | StatefulSet `iori-gateway` | `prepare-gateway` завершён. Обе реплики готовы принимать запросы от Envoy. |
| `prt-openbao` | Deployment `iori-managed-https-issuer-owner` | Сам читает задания Iori API на порту `18443`, сверяет UID и сообщает результат в тот же API. Настраивает в OpenBao роль подписи для одного имени. Создаёт Issuer в пространстве приложения. В Pod один контейнер. Контроллер сам обращается к OpenBao API через Kubernetes Auth с разными аудиториями для чтения и записи. При старте издатель открывает закрытый каталог `journal` на прежнем PVC. Повторный старт сохраняет квитанции. |
| `prt-openbao` | Deployment `openbao-platform-controller` | Сверяет Shamir, KV, авторизацию Kubernetes, политики, открытые ключи и отпечатки, регистрацию клиентов Kaname и роль входа по JWT. Задания регистрации PostgreSQL и приём отчёта проверяйте по [контракту Iori API](openbao-bootstrap-calls.md#регистрация-пользовательской-базы). |
| `prt-iori` | Deployment `iori-controller` | Сверяет исходный WAL и доступ к PostgreSQL, применяет назначения и обслуживает вебхук допуска. |
| `prt-oci-publish` | Deployment `application-publisher` | Сверяет публикацию, подпись и digest лаунчера в Zot. Готовность подтверждает `/readyz`. Обрабатывает пользовательские заказы на импорт. |
| `prt-kaname` | Deployment `kaname` | Goose и публикация трёх манифестов завершились. Квитанция относится к установленной модели и текущей БД. |
| `prt-kaname` | ConfigMap `iori-kind-identity` | Контроллер платформы сверяет issuer и JWKS Kubernetes и запечатывает открытые параметры федерации. Повторная сверка сохраняет те же идентификаторы. |
| `prt-openbao` | Контроллер платформы | Проверяет выпущенные cert-manager сертификаты и соответствующие CertificateRequest, сверяет SAN и назначение, публикует открытые данные. Для этого ему не нужны приватные ключи сертификатов. |

Три OAuth-клиента разделены по получателю токена (`aud`). Клиентские секреты сохраняются через Agent в OpenBao. В Kubernetes публикуются открытые квитанции регистрации. Контроллер создаёт ключи для каждой службы при первом запуске и повторно использует их при перезапуске. Kaname защищает ими JWKS, второй фактор и почтовые коды, Envoy использует HMAC для OIDC, Iori защищает сессии CLI, курсоры, предусловия операций и сведения о запросах к хранилищу. [Подробные вызовы, девять путей ключей и распределение ролей](openbao-bootstrap-calls.md#откуда-берутся-ключи-приложений) описаны отдельно.

## Приёмка чартов

После последнего install выполните три команды на том же стенде до создания пользовательских маршрутов. Для проверки PKI нужен Python с пакетом `cryptography`, поддерживающим проверку цепочки X.509.

```sh
python3 -IB "$IORI_PACKAGE/deploy/platform/tests/helm_service_checks.py" --accept --kubeconfig "$KUBECONFIG" --kube-context kind-iori-rollout
helm test iori-kyverno -n prt-kyverno --kube-context kind-iori-rollout
python3 -IB "$IORI_PACKAGE/scripts/verify-kind-pki.py" --context kind-iori-rollout
```

Проверка PKI читает публичные объекты и обращается к TLS-службам. Для сравнения с каталогом trust-manager ей нужен именованный GET публичного Secret `prt-openbao/openbao-serving-ca` и чтение связанных Role, ClusterRole и привязок. Для профиля `iori-database` ожидаются 29 Bundle и 71 целевая ConfigMap, 90 системных сертификатов и отдельная пара вебхука trust-manager. Проверка прерывается при отсутствующей или лишней цели, постороннем владельце Bundle и расхождении данных с исходным каталогом. [Инвентарь и проверка сертификатов](kind-certificates.md)

Должны завершиться три проверки родительских чартов OpenBao и Zot и пять штатных тестов Kyverno. Стандартный тест Zot ожидает открытый каталог, а стандартный тест OpenBao наследует серверные тома. Они не входят в эти восемь проверок. Выбор закрытых проверок сверяет имя, источник и свежесть результата каждого Pod.

Тест OpenBao проверяет доверенную цепочку, имя сервера и состояние активного распечатанного узла. В тестовый Pod монтируется только публичный CA. Доступ в NetworkPolicy ограничен этим Pod в `prt-openbao` и портом 8200. Анонимный тест Zot ожидает готовность сервиса и отказ HTTP 401 с Bearer challenge на каталоге. Второй тест сначала требует отказа без токена, затем проверяет SHA-256 манифеста `iori/system/iori-launch-init` с токеном `zot-acceptance`. У этой учётной записи нет доступа к образам приложений. Оба сервиса проверяются по TLS 1.3.

## Приёмка из Pod admin

Проверка начинает с локального файла `bin/iori` и Pod `iori-admin-0`. Она сверяет контрольную сумму CLI, исходную ревизию, UID владельца Pod и фактические digest обоих контейнеров с пакетом. В `worker` участник последовательно передаёт ссылки из `get accounts -o name` в списки проектов, приложений и окружений. Полученная ссылка `env/ENV_ID` должна подходить для `describe` и чтения ревизий. Инструкция для [повторения в интерактивной консоли](cli.md#работа-через-iori-admin-0) использует те же команды. Длительная нагрузка и пиковый прогон ждут отдельного подтверждения владельца после личной проверки удобства.

При повторном подключении в сценарии `worker` приёмка останавливает две реплики командой `stop env/ENV_ID --revision N`. Она сверяет состояние `suspended`, сохранённый масштаб и отсутствие даже завершающихся Pod. Попытка `start` с прежним номером ревизии должна завершиться конфликтом. Запуск с актуальным номером возвращает два новых Pod с прежними идентификаторами Deployment и ServiceAccount, тем же образом и прежними версиями секрета и конфигурации. Для каждой команды повторный `resume` должен вернуть ту же операцию. Сверки Kubernetes выполняет только наблюдатель приёмки. Пользователь управляет приложением через Iori.

После установки сохраните текущий контекст этого Kind. До регистрации приёмка сверяет digest служебного образа из `release.json`, параметры издателя и квитанцию `prt-zot/iori-launch-publisher`. У worker при первом запуске, подключении значений, масштабировании и откате проверяются единственный init-контейнер `iori-launch-init`, адрес образа, фактический `imageID`, аргументы, монтирования и код завершения. Две проекции одного ServiceAccount с различными аудиториями доступны только этому init-контейнеру. `IORI_PACKAGE` указывает на корень того же распакованного пакета. Порт 48123 локального компьютера нужен для обратного вызова OAuth. Требуются Linux, Python 3.10+, Helm и kubectl. Проверка запускается без прав на изменение конфигурации стенда. Ей нужны чтение статуса релизов, публичных ConfigMap, Deployment, установочных Job, Pod и вывода тестового контейнера, а также перенаправление портов на loopback. Доступ к истории Helm выдавайте только оператору приёмки. Сценарий создаёт нового пользователя и тестовые ресурсы через опубликованные API. Данные остаются в изолированном кластере.

```sh
python3 -B "$IORI_PACKAGE/deploy/iori/tests/accept_openbao_kind.py" --context kind-iori-rollout --package "$IORI_PACKAGE" --registry "$IORI_BOOTSTRAP_REGISTRY" --scenario all
```

В поставке v77 режим `all` выполняет по порядку `worker`, `web`, `promote`, `catalog`, `account-replay`, `web-update`, `revocation` и `database`. Каждая проверка начинает работу с новым пользователем. Между ними процесс хранит только публичные адреса подтверждённых web-приложений, чтобы каждый раз проверять полный перечень сертификатов. Для отдельного запуска вместо `all` выберите один сценарий и передайте `--managed-https-route ACCOUNT/PROJECT/APPLICATION/ENVIRONMENT` для каждой уже созданной пары. На чистом стенде этот параметр не нужен.

В сценарии `worker` из текущего дерева новый пользователь сверяет три входа, находит личный аккаунт и создаёт отдельный проект `iori-worker-smoke`. Проверяются чтение `project status`, повтор с исходным журналом и отсутствие второго проекта. Затем приёмка по ID сверяет выдачи читателю регистрации и контроллеру, запускает приложение в новом проекте и проверяет `get apps`, `get envs` и `describe env` на той же готовой ревизии. Порядок для самостоятельной проверки приведён в [руководстве консоли](cli.md#работа-через-iori-admin-0). Исполняйте приёмку из проверяемого комплекта. Ранее собранные архивы сохраняют свои сценарии.

В режиме `all` перед нагрузкой запоминаются UID Pod контроллера, время последнего перехода в Ready и счётчик перезапусков контейнера. После каждого сценария требуется прежняя тройка и состояние Ready. В конце снова проверяется реальное соединение с вебхуком. Даже если контроллер успел восстановиться до следующего снимка, изменение времени перехода останавливает приёмку.

При одновременном обновлении декларации контроллер может один раз начать чтение списков проектов и целей с первого элемента. Повтор возможен в двух случаях. Первый — приватный метод V20 `GetTarget` вернул `ABORTED` без данных цели. Обязательны поля `ErrorInfo` с доменом `iori.kacho.cloud`, причиной `ASSIGNMENT_CONFLICT`, `nextAction=reread_target` и `retryable=false`. Второй — успешные чтения одной цели показали строгое увеличение ревизии. Это правило действует для активного назначения первого поколения в пользовательском аккаунте, обслуживаемом контроллером установки. Для повтора остаётся только неиспользованное время исходного 45-секундного интервала. Старый список и конфликт сами по себе не продлевают Ready.

Контроллер проверяет сохранение прежних адресов и поколений, строгое продвижение ревизии по спорной цели и заново подтверждает весь список. Для этой цели проверяются действующая федеративная идентичность и совпадение UID слота с сохранённой квитанцией. Если ревизия сменилась внутри защищённого чтения `read-slot`, владелец отказывает старой ревизии. При точном конфликте V20 без данных владелец может один раз запросить новый снимок в пределах того же срока. Для повторного обхода координатор должен независимо увидеть тот же новый снимок. При повторном чтении требуется прежняя квитанция, включая UID. Утрата доступа, неизвестный исход обращения, ошибка владельца, повторный конфликт или истечение срока завершают проверку ошибкой. Для диагностики на API ищите событие `Iori private GetTarget failed`. Его поля `stage`, `code`, `source` и `reason` помогают различить этап проверки клиента, отказ обработчика, известную зависимость и подтверждённую смену ревизии. Значение `source=unknown` означает, что источник не удалось определить.

Отдельно проверяется первое назначение. Только при успешном чтении `GetTarget` возможен один полный повтор обхода после появления первой декларации в `pending_barrier` либо после перехода в `active` с прежними поколением и ревизией. Подтверждение требует того же нового снимка при повторе. Для двух полных чтений допускается изменение только полей одного перехода. Если до перехода был только список, прежнее содержимое декларации и политики из него установить нельзя. При активации сверяются квитанция создания, кластер, срок рабочей идентичности и фактический UID Deployment. При первой публикации проверка обходится без выделения ресурсов. Обход не изменяет барьеры и не публикует статус приложения. Ошибка V20 для ожидающего назначения не даёт права на этот повтор.

При нехватке квоты ищите `stage=handler code=ResourceExhausted` и `reason=rate_limited` в предупреждениях API. Проверяйте время обращения контроллера к `ListTargets` и `GetTarget`. Оба метода расходуют один бюджет чтений для субъекта и проекта. При подтверждённом ответе `RATE_LIMITED` с корректным `RetryInfo` обход назначений допускает два повтора того же чтения в исходном сроке. Фиксированный предел ресурсов, отказ в доступе и ошибка WAL останавливают проверку. Перед каждой записью HTTPS выполняется свежая проверка цели. Координатор и встроенный владелец одной операции начинают чтения с интервалом не менее 400 мс для этого окружения.

Для контроллера прав `iori-acl-controller` проверьте, какой проход прервался, `human` или `workload`. В стадиях `read_desired` и `recheck_fenced_desired` причины `pending_candidates_changed`, `published_inventory_changed` и `project_inventory_changed` означают расхождение двух проверенных снимков. При изменении вычисленной политики после открытия попытки возможна причина `compiled_projection_changed`. На второй стадии эти причины публикуются только после подтверждения завершения попытки в журнале. Если причина не указана, по одному названию стадии нельзя установить, что состояние изменилось. При `pending_candidates_unbound` проверьте привязку OAuth-клиента `vault`.

В конце прохода по пользователям контроллер может один раз перепроверить каждого затронутого субъекта. Основание даёт смена двух проверенных списков ожидающих публикаций до записи либо изменение вычисленной политики при первой проверке внутри попытки, которую журнал закрыл через WAL в состоянии `disabled` без изменений в OpenBao. Сначала обрабатываются остальные субъекты. Повтор заново проверяет разрешения, кандидатов и опубликованные версии. Ошибка другого субъекта с неопределённым исходом, завершение контекста или ошибка подтверждения WAL исключают повтор. При массовых изменениях измеряйте длительность всего прохода и возраст последней успешной проверки обоих контроллеров.

Контроллер обрабатывает до четырёх приложений параллельно. Для одной пары Account и Application он выполняет одну задачу за раз. Начальную подготовку двух приложений одного Account он также выполняет последовательно, пока создаётся общее пространство имён. После этого для каждой цели отдельно назначается время следующей попытки. После неуспеха задержка растёт до 15 секунд. Для готовой цели следующий замер планируется через 40 секунд от времени наблюдения, с учётом минимального интервала опроса. Для проверки интервала между фактическими замерами сравнивайте время самих наблюдений.

Через 45 секунд после успешной проверки всего списка контроллер при очередном опросе начинает следующую полную проверку назначений. Одно чтение списка не продлевает готовность. Ошибка получения списка снимает готовность и останавливает выдачу новых задач. При подтверждённой смене ревизии контроллер приостанавливает выдачу задач для затронутого приложения на время повторного обхода. Остальные приложения продолжают свои проверки. Маркер готовности действует две минуты.

До регистрации [сценарий](../../deploy/iori/tests/accept_openbao_kind.py) сверяет состав, первую ревизию и статус одиннадцати релизов, по одному на namespace. Для владельца Issuer проверяются 11 политик допуска и соответствующие привязки с действием `Deny`. Затем он проверяет принадлежность, целостность и содержимое публичных подтверждений контроллеров, соответствие модели живой БД Kaname и отсутствие устаревших установочных Job.

Сценарий проверяет отсутствие прежнего клиентского DaemonSet и донастройки API-сервера, источник CA, точный корень OpenBao и `failurePolicy: Fail` на всех шести путях. Запрос `GET /mutate` к Service с проверкой DNS и CA без клиентского сертификата должен дойти до обработчика и получить HTTP 405 с `Allow: POST`. Он не создаёт объект.

Сценарий с PostgreSQL проверяет готовность 91 системного сертификата и 92 Issuer, отдельно проверяет пару вебхука trust-manager, соответствие имён назначению и отсутствие общих выходных Secret. Контрольная сумма связей включает имя, пространство имён, Issuer, роль OpenBao, путь подписи, имя Secret, назначения ключа, CN и SAN. Перестановка двух Issuer или изменение получателя прерывает приёмку. Встроенный почтовый ящик разрешён только этому профилю. В сценарии `worker` новый пользователь подключает TOTP, получает десять разных резервных кодов, выходит из Kaname и входит заново с паролем. До ввода резервного кода тест требует ACR 1, после него проверяет подтверждённый адрес и ACR 2. Затем через OAuth с PKCE он проверяет первую ревизию worker и её назначение, выдачу двух объектов, выбор закреплённой версии при наличии более новой, масштабирование с одной до двух реплик, отзыв обеих выдач и откат. Для двух новых Pod требуются разные UID, прежний ServiceAccount с тем же UID, одинаковый материал доставки, подтверждение обеих версий каждым процессом и две исходные активные выдачи Kaname. Токены доступны только init-контейнеру доставки. При точном ответе `HTTP 503, DEPENDENCY_UNAVAILABLE` и подтверждённом пути журнала `deploy` или `rollback` тест вызывает `resume` для того же запроса. Допускается до четырёх возобновлений за 180 секунд. Конфликт, неизвестный исход или другой путь прерывает сценарий. Секреты тестового пользователя и тела ответов не печатаются. Подтверждение результата требует успешного выхода теста. Каждый запуск создаёт нового пользователя. В сценариях проверяется квитанция подтверждения через `operation get` и аудит назначенного окружения через `audit list`. Если CLI сообщит о временном сбое регистрации дочернего ресурса в Kaname или подтверждения в Iori с признаком `retry=true`, проверка может повторить `resume` по сохранённому журналу до трёх раз за 250 секунд. При HTTP 500 на регистрации дочернего ресурса допускается одна повторная проверка по тому же журналу. Повторный HTTP 500, сбой при выпуске удостоверения workload, отказ в доступе и некорректный полный ответ прерывают прогон.

Для федерации сохранённый ID операции Kaname позволяет повторить чтение. Ошибка `registration workload federate` сообщает фазу ответа и, когда это подтверждено, вид операции и числовой код gRPC. HTTP 200 при опросе ещё не означает выдачу ключа. При неизвестном исходе отправка останавливается. Только [подтверждённый откат](#откат-выдачи-федеративного-ключа) позволяет CLI получить одну принятую замену на том же ServiceAccount. Сам сценарий приёмки выдачу не повторяет.

После масштабирования worker сценарий сверяет обе привязки, отзывает их и читает исходный ID каждой командой `workload grant --binding`. Успехом проверки отзыва считается точный ответ Kaname о состоянии `REVOKED` для этой привязки. После этого сценарий откатывает декларацию к запуску без привязок.

Строки `TIMING revision_status` показывают миллисекунды с начала опроса конкретной ревизии до первого наблюдения каждого изменения статуса через CLI. Отсчёт начинается заново после каждого принятого запроса. Опрос выполняется с паузой в пять секунд. Для измерения запуска самого Pod используйте время создания, начало и завершение init-контейнеров и время перехода условия `Ready` в Kubernetes.

Второй сценарий (`web`) выбирает единственный готовый Pod нужной ревизии. По приватному порту 8080 он открывает два соединения и отправляет оба запроса `GET /ready` до чтения ответов. В обоих случаях требуются HTTP 200 и точное тело ответа этой ревизии. Проверка не повторяет оборванный запрос.

Приёмка рабочего дерева отдельно проверяет связь маршрута с журналами. Для Gateway она вычисляет отпечаток по установленным ID, точному адресу приложения, UID пространства имён и имени маршрута. Для HTTPRoute дополнительно учитываются UID Deployment и ID исходной операции создания, которая владеет аннотацией в `managedFields`. Изменение порта не меняет эту привязку. Чужой владелец, второй источник ID, отсутствующая или лишняя аннотация прерывают проверку. В пакете `de380a22` проверка ещё ожидала только три аннотации и останавливалась на корректно привязанном HTTPRoute.

Для каждой web-ревизии приёмка также ждёт выдачи сертификата. Она сверяет Issuer, Certificate, одобренный CertificateRequest и сертификат, который возвращает Envoy. До подключения проверяются актуальные поколения Gateway и HTTPRoute, порт Service и готовый EndpointSlice для того же Pod, который ответил на приватную пробу. При ожидании выводятся этап и оставшееся время. Перед контрольной парой запросов проверяется, что Envoy уже отдаёт ожидаемый ответ текущей ревизии по HTTPS с выданным сертификатом. Оба последующих независимых соединения к Service на 443 должны вернуть HTTP 200 и точное тело ревизии. Затем пользователь внутри `admin` выполняет `web check --env ENVIRONMENT_ID` с собственными правами. Проверяются точный URL пробы, ревизия и код ответа. Это адрес внутри Kind. Внешний DNS и доступ извне здесь не проверяются.

Третий (`--scenario promote`) регистрирует второе окружение, проверяет каталоги, `spec history`, `spec show` и `status --watch`. После `promote` проверяются готовность обеих выкладок и совпадение дайджестов спецификаций. Заказ БД и задания требуют отдельных проверок.

Четвёртый сценарий (`catalog`) проверяет Secret и Config в новом окружении до первой выкладки. Для каждого объекта он проверяет регистрацию в Kaname, выдачу прав сервисной учётной записи, обновление, список и чтение, отзыв прав и удаление. После обновления проверяются явная версия 1 Secret и текущая версия 2 Config. После защищённой записи файла CLI возвращает метаданные, по которым сценарий сверяет идентификатор объекта, версию и имена ключей. Аудит должен содержать идентификаторы операций создания, обновления и удаления. Значения читаются в отдельные файлы сеанса без вывода в журнал.

Для чтения списка или метаданных Secret и Config CLI может повторить тот же запрос после явного временного отказа. Перед повтором он проверяет учётные данные и сохраняет исходные параметры страницы. Чтение значений Secret и команда Config с `--include-values` этим механизмом не повторяются. Если отказ сохраняется, запишите идентификатор запроса. Для отказа `wal_authority` администратор может связать события API и владельца WAL по `request_id` и `wal_request_ref`. В журналах указываются этап соединения или проверки, бюджет и длительность запроса.

При проверке декларации допускаются три повтора той же команды `spec validate` с паузами 2, 5 и 10 секунд. Повтор разрешает только полный ответ `503 DEPENDENCY_UNAVAILABLE`, за которым может следовать одна строка с идентификатором запроса. Консоль проверяет активные профили входа перед каждой попыткой. Ошибка связи, отказ в доступе, неоднозначный ответ или неверная декларация останавливают проверку. Для записи ревизии действует отдельный порядок с исходным журналом намерения.

Пятый сценарий (`account-replay`) проверяет развёртывание двух независимых пользователей. Каждый пользователь получает собственные Account, Project, Application и Environment. Клиент сверяет историю до и после возобновления операции с прежней квитанцией и после повторного запроса. Проверки в обе стороны требуют HTTP 404 при чтении чужого окружения и подтверждают доступность собственного приложения.

В командном аккаунте первый пользователь приглашает второго и регистрирует приложение и окружение. С правом `iam.project.view` коллега видит проект и пустой список приложений. Выдача `iori.observer` открывает только выбранное приложение и сводку окружения. Сценарий проверяет состав списка, чтение без доступа к декларации и возврат к пустому списку после отзыва. После отзыва права просмотра проекта проверяется и потеря доступа к проекту.

Шестой сценарий (`web-update`) проверяет обновление web и откат. Клиент регистрирует нового пользователя, сверяет квитанции повторной регистрации и назначения, разворачивает первую ревизию на порту 8080, меняет ответ HTTP и порт на 8081, затем возвращает исходный ответ и порт через откат. Для Service, NetworkPolicy и HTTPRoute проверяются прежние UID и актуальный порт каждой ревизии. Проверяются три ревизии, точный образ, история, аудит и состояния предыдущих ревизий. В полном прогоне после двух независимых выкладок из `account-replay` этот сценарий создаёт седьмую выкладку. Отдельно запускать подготовительные сценарии не требуется.

### Кто получает доступ к Secret и Config

Права приложения в Kaname принадлежат его федеративному сервисному аккаунту. Регистрация связывает `clusterId/accountId/applicationId` с конкретными UID пространства имён и Kubernetes ServiceAccount. Имя ServiceAccount совпадает с `applicationId`. У сервисного аккаунта в Kaname есть собственный `serviceAccountId`. Добавление второй реплики сохраняет эту регистрацию и выданные права.

1. При прямой доставке аннотация `iori.pro-robotech.io/vault-delivery=kaname-jwt` выбирает способ запуска. Iori проверяет план и добавляет один `iori-launch-init`. Он устанавливает обёртку и готовит значения. Два проецируемых токена одного ServiceAccount предназначены для разных получателей. Приложению эти тома не монтируются.
2. Iori через Kubernetes `TokenReview` сверяет получателей, ServiceAccount и привязку токенов к запущенному Pod. UID Pod подтверждает источник запроса. Выдавать разрешение каждой реплике отдельно не требуется.
3. При проверке доступа Iori вызывает `InternalIAMService.Check` в Kaname по mTLS с `HIGHER_CONSISTENCY`. Сервисный сертификат удостоверяет вызывающий компонент Iori. Проверяемый субъект в `subjectId` равен `service_account:<serviceAccountId>`. Для конкретных объектов Kaname проверяет `v_usesecret` и `v_useconfig`. Одна аннотация прав не даёт.
4. Если есть привязки, Iori обменивает федеративный токен через `POST /iam/v1/token`, сверяет аккаунт, клиент и сервисную учётную запись, повторно проверяет разрешение и получает разрешённые значения из OpenBao. Без привязок обмен и чтение пропускаются. В основном контейнере обёртка читает подготовленные данные из тома в памяти и запускает исходную команду.

При проблемах с доступом сначала проверьте регистрацию приложения и состояние привязки командой `workload grant --binding` в консоли admin с идентификатором из квитанции. Ответ `WorkloadGrantRevoked` подтверждает отзыв в Kaname. Он не доказывает остановку уже запущенного процесса или удаление ранее прочитанных данных из памяти приложения.

### Кто получает доступ к данным подключения PostgreSQL

В формате поставки v63 добавлена проверка привязок PostgreSQL для инжектора. В v64 реестр OpenBao хранит профиль одноразового чтения и срок, до которого нужно дождаться завершения выданных разрешений перед заменой поколения. В v65 менеджер атомарно активирует привязки метаданных и данных каждого нового опубликованного заказа. В v66 родительский чарт OpenBao устанавливает десять политик допуска и десять привязок с действием `Deny` для выдачи доступа к пользовательским БД. Политики ограничивают операции с RBAC, сертификатами, служебными аккаунтами и их токенами. Они сами по себе не предоставляют контроллеру права на эти операции. [Проверка политик](../product/production/quality.md#политики-доступа-к-postgresql-в-v66)

Контроллер OpenBao проверяет обе родительские роли в `iori-databases` при помощи двух собственных коротких сессий. Он сверяет обе политики и привязки Kubernetes Auth. На этом этапе дочерние пространства пользовательских БД ещё не нужны. Результаты аудита не содержат JWT или токены OpenBao.

В профиле Kind v77 включены `databaseOrder.nativeRuntime`, `databaseOrder.managedQualification` и `databaseOrder.kindWriterFence`. Режим `--scenario all` выполняет проверку `database` восьмой, после `revocation`. Программа сохраняет ID созданных ранее HTTPS-маршрутов до конца приёмки. Для отдельной диагностики на новом стенде замените `--scenario all` на `--scenario database`. Заказ остаётся на стенде для проверки. Следующий полный прогон с нуля ожидает исходный набор системных сертификатов.

Новый пользователь создаёт заказ `notes-db`, читает его через `get databases` и `describe database/SOURCE_ID`, дожидается свежего ответа владельца и проверяет привязку Kaname по ID. Следующая ревизия получает две ссылки одной версии. Приёмка проверяет итоги запуска единственного init-контейнера, неизменность ServiceAccount, сетевое правило для primary, точное DNS-имя сертификата базы, готовность worker и свежие измерения CPU и памяти через `top`. Worker проверяет формат URL и CA и удаляет их из окружения перед запуском пробы. Запись и чтение прикладных данных требуют отдельной проверки с SQL-клиентом. [Повторить заказ в консоли](project-file.md#порядок-действий-в-консоли-admin)

По контракту первый запрос PostgreSQL может входить в первую декларацию. [Проверка перед назначением](../product/production/readiness.md#первый-заказ-в-пустом-окружении-в-v67) должна подтвердить регистрацию окружения и его родителей в Kaname, состояние основной БД, WAL и готовность провайдера. У приложения в этот момент может ещё не быть Pod и собственной роли PostgreSQL.

#### Продолжение заказа после изменения WAL

При подтверждении окружения регистратор возвращает допуск WAL только после проверки фактической границы чтения. В сессии записи заказа сохраняются поколение допуска, сервер PostgreSQL, линия WAL и канал синхронной реплики. При каждой транзакции записи контроллер независимо проверяет действующий допуск через владельца WAL. Изменение любого из этих параметров прекращает действие прежнего допуска. Продолжение требует нового чтения назначения, федеративной идентичности и подтверждённой пары ролей PostgreSQL. Проверка запускается локально командой `scripts/test-dl01.sh --database-orders` в дереве исходников. Для подтверждения работы в Kind требуется включённый провайдер и отдельное испытание переключения.

#### Аудит создания ресурсов PostgreSQL в v69

В профиле Kind v69 узел передаёт kube-apiserver [политику](../../deploy/kind-mvp/prerequisites/node/cnpg-audit-policy.yaml) при создании кластера. Вручную менять параметры работающего API-сервера не требуется. Для `CREATE` ресурсов `clusters`, `databases` и `databaseroles` группы `postgresql.cnpg.io` в `prt-cnpg` сохраняются `RequestReceived` и `ResponseComplete` с уровнем `RequestResponse`. Запросы других субъектов к тем же трём коллекциям нужны для обнаружения конкурирующих записей. Запросы к Secret, подресурсам и другим пространствам имён в этот журнал не попадают.

Журнал находится внутри узла Kind в `/var/log/iori-cnpg-audit/private/events.jsonl`. Его содержимое включает тела запросов. Файл не передаётся в пользовательский Pod и не публикуется в отчёте приёмки. API-сервер создаёт каталог с режимом `0700` и файл с режимом `0600`. Ротация начинается с 32 МиБ, задано до двух предыдущих файлов и до суток хранения. [Режим blocking-strict](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/#event-batching) останавливает запрос при ошибке записи начального события. Полноту последующих событий проверяет отдельный источник аудита. При потере участка истории, смене процесса или файла действующее подтверждение использовать нельзя.

Для подтверждения допуска к записи сборщику нужны три независимых `dryRun=All` от имени установленного контроллера. Каждому отказу настроенного webhook должен соответствовать отдельный ответ в аудите с тем же Audit-ID. Смена версии webhook между пробами, отказ только со стороны RBAC и неполная история исключают допуск. Для живой выдачи ещё требуется подключить подтверждение непрерывности журнала и отдельного владельца, который может отозвать права, остановить и дождаться завершения начатых записей. Профиль v69 не выдаёт контроллеру дополнительных прав на создание ресурсов.

#### Проверка платформы при запуске контроллера в v67

Во время установки чарт Iori получает UID активного пространства `prt-cnpg`. Контроллер сверяет его через Kubernetes API до и после чтения UID своего ServiceAccount в `prt-iori`. На существующем сервисе `iori-controller-native-create` появляется путь `/validate-cnpg-create`. cert-manager заполняет `caBundle` по аннотации. Обработчик принимает только запросы создания `Cluster`, `Database` и `DatabaseRole` в `prt-cnpg`. До назначения и между операциями он отклоняет записи. Платформенные базы в `prt-iori` и `prt-kaname` остаются вне этого правила.

На чистой установке OpenBao создаёт в `iori-databases` роль `iori-database-offer-reader` для `prt-iori/iori-controller`. Отдельный проецируемый токен Kubernetes имеет срок 600 секунд и аудиторию `iori://kind/iori-database-offer-reader`. Контроллер использует корень из `trust-openbao-root`. Сессия OpenBao живёт до трёх секунд и разрешает только чтение трёх служебных политик и трёх ролей Kubernetes Auth. Доступа к пользовательским значениям эта роль не даёт.

Одновременно контроллер открывает соединение регистратора с сертификатом компонента, сверяет идентификатор установки и права в транзакции только для чтения с подтверждением WAL. При первой успешной проверке в журнале появляется `database order registrar, WAL and OpenBao enrollment confirmed`. До этого `waiting for database order installation` указывает на незавершённый этап. При временном отказе контроллер повторяет проверку и продолжает обрабатывать обычные назначения. Это сообщение подтверждает только начальную проверку платформы.

Эта поставка рассчитана на чистые тома. Повторный unseal и запуск существующего PostgreSQL не выполняют начальную настройку ролей и SQL заново. Том предыдущей версии требует миграции перед включением новых проверок.

Владелец окружения запрашивает PostgreSQL по правам `v_writespec` и `v_requestdatabase` на `iori_environment:<environmentId>`. Для запуска приложения Iori проверяет в Kaname право `v_usedatabase` на `iori_database:<sourceId>` у `service_account:<serviceAccountId>`. Это тот же федеративный аккаунт приложения, что и при чтении Secret и Config. Все реплики используют общую регистрацию. UID конкретного Pod нужен для проверки подлинности запроса.

План фиксирует версию регистрации базы, поля `ca` и `dsn`, поколение регистрации OpenBao, идентификатор дочернего пространства и идентификатор точки монтирования KV. Для базы предусмотрено отдельное пространство в `iori-databases`, вычисляемое по идентификаторам установки, аккаунта, проекта, приложения и окружения. Роль приложения в основном KV не получает прав на эти пути. Один Guard проверяет подписанный запрос и действующие права для всего набора привязок. Каждое чтение значения требует одноразового токена для версии 1 по точному пути. Изменение любой привязки до возврата результата прерывает выдачу всего набора.

При чистой установке SQL создаёт поля регистрации OpenBao в реестре заказов и журнале публикаций. Обновление существующих установок v62 и v63 с сохранением данных пока не проверено.

### Проверка отзыва у федеративного сервисного аккаунта

Седьмой сценарий входит в общую команду приёмки. Для раздельной проверки выберите `--scenario revocation` и передайте по одному `--managed-https-route` на ранее выданный маршрут. Второе поле каждой строки `MANAGED_HTTPS_ROUTE` содержит полный адрес ресурсов.

Сценарий поочерёдно отзывает права на Secret и Config у одного приложения. Второе право остаётся активным. Приёмка сверяет отрицательное решение Kaname по `decision_ref` в журнале API с точной ревизией, субъектом, UID ServiceAccount и версией ресурса. Журнал содержит только отпечаток запроса. Ожидание, ошибка зависимости и отсутствие Pod сами по себе не подтверждают отказ. После возврата права должны запуститься обе реплики той же ревизии без повторной отправки декларации. В конце проверяются откат, аудит и сертификаты.

У пакета `a57716f0` такого режима ещё нет. При отдельном прогоне 19 декабря обе ревизии восстановились после возврата права. Причина остановки по журналу этого пакета осталась неподтверждённой.

### Откат выдачи федеративного ключа

Если регистрация федерации прервалась, сохраните журнал CLI. При продолжении CLI читает `GET /operations/{id}` в Kaname от имени того же пользователя и сверяет операцию `IssueSAKey` с журналом. Проверяются инициатор, тип операции, аккаунт, ServiceAccount, ключ и исходный запрос. Код HTTP 200 подтверждает получение ответа об операции. Для замены нужны одновременно `done=true`, код gRPC `ABORTED` (10) и точное сообщение Kaname об откате транзакции из-за конфликта сериализации.

CLI сохраняет ID отклонённой операции и ключа перед новой отправкой. Допускается одна принятая замена для того же ServiceAccount, в том числе после перезапуска CLI. Если ID не получен или исход операции неизвестен, CLI прекращает выдачу. Сохраните журнал для диагностики. Удаление журнала лишит CLI сведений о предыдущей попытке. [Продолжение из журнала](cli.md)

<!-- package:end -->

## Свидетельства и недостающие проверки

### Проверка пакета `135f4701`

20 декабря 2026 года по [закреплённой инструкции v72](https://github.com/PRO-Robotech/iori/blob/4c8ec5cd432e6113d8cde02b6cd9eff92502b547/docs/deployment/openbao-kind.md) на чистом Kind за 566 секунд установились 11 релизов в 11 пространствах имён. [CI](https://github.com/PRO-Robotech/iori/actions/runs/50561750188) опубликовал и проверил семь образов вместе с лаунчером. В [снимке приёмки](../product/production/evidence/135f4701/installation.json) все релизы имеют ревизию 1. Прошли восемь тестов Helm. У 52 Pod суммарно ноль перезапусков. Миграции Iori в обоих Pod API завершились. Работали два экземпляра одного Cluster Iori с обязательной синхронной репликой и локальный допуск WAL. Восемь установочных Job дали 11 завершений. Проверены 63 готовых Certificate, 29 синхронизированных Bundle и 19 TLS-слушателей.

Пакетный запуск `--scenario all` за 12 секунд дошёл до резервирования приложения в первом сценарии `worker`. CLI вывел идентификатор операции восстановления рядом с квитанцией, и проверка отклонила этот ответ. Два отдельных диагностических запуска подтвердили соответствие ID и выявили ещё один дефект. При проверке права на проект клиент отклонял собственную резервацию до записи в Kaname, поскольку не вычислял ожидаемый отпечаток профиля восстановления. Ни один пользовательский сценарий в общем прогоне не завершился. Время до готовности приложения для этого кандидата неизвестно.

### Проверка пакета `de380a22`

20 декабря 2026 года по [инструкции v71](https://github.com/PRO-Robotech/iori/blob/032b94a6d158c88b01a72b8a24acbae3f86fc2a3/docs/deployment/openbao-kind.md) [11 релизов установились за 796 секунд](../product/production/evidence/de380a22/installation.json). Пройдены восемь тестов Helm. В Kaname один раз перезапустился контейнер миграции. Дополнительная проверка сертификата Victoria использовала устаревшее ожидание по издателю. [CI](https://github.com/PRO-Robotech/iori/actions/runs/50550649554) подтвердил публикацию семи образов.

В общем прогоне прошёл `worker`. В `web` после внутреннего ответа HTTP 200 проверка не учла привязку журнала доступа в аннотациях маршрута. Диагностика выявила также слишком сложное для Envoy выражение фильтра. Доступ через публичный HTTPS в этом прогоне не подтверждён. Успешные отдельные повторы `catalog`, `revocation` и `promote` учтены только в диагностике.

### Проверка пакета `044eca45`

20 декабря 2026 года на [чистом Kind](../product/production/evidence/044eca45/installation.json) все 11 релизов дошли до `deployed` с первой ревизией за 676 секунд. Через 10 секунд после установки у 34 работавших и 11 завершившихся Pod было ноль перезапусков. Миграция SQL прошла в составе каждого из двух Pod API. PostgreSQL Iori работал как один Cluster с двумя экземплярами и одной обязательной синхронной репликой. В профиле `kind-single-node` допуск WAL действует локально. Реплика находится на том же узле, испытание отказа узла сюда не входит.

[CI](https://github.com/PRO-Robotech/iori/actions/runs/50540006000) подтвердил архив `61837a1519d2138fe0257d1105553f61e74d77d5babd0790d28c472eba6a6fc3`, опубликовал [семь образов](../product/production/evidence/044eca45/ci.json) и скачал все семь без авторизации по digest. Две независимые сборки с пустыми кэшами совпали с исходным архивом. Два прохода формирования 20 документов SPDX дали одинаковые файлы. Локальная проверка подписи с тестовым ключом OpenBao приняла исходный архив и отвергла изменённый. Полномочий на подтверждение production у этого ключа нет.

За 62 секунды прошли восемь проверок Helm и проверка PKI. Готовы 61 сертификат платформы и отдельная пара вебхука trust-manager, 29 Bundle и 66 целевых ConfigMap. Проверены 19 слушателей TLS и подстановка CA на шести маршрутах допуска.

**Общий прогон `--scenario all` завершился с кодом 1.** Успели пройти `worker`, `web`, `promote` и `catalog`. В `account-replay` два пользователя развернули независимые приложения. Все четыре проверки чтения чужих данных получили HTTP 404. При проверке доступа коллеги тест ошибочно требовал HTTP 403 на списке приложений. Повторное открытие консоли скрыло исходную ошибку. В отдельной диагностике запрос до регистрации вернул HTTP 404. После регистрации пользователь с правом просмотра проекта получил HTTP 200 и пустой список. В следующем кандидате проверяется состав видимых приложений до выдачи права наблюдателя, во время действия права и после его отзыва.

Отдельно на той же установке прошли `web-update` за 405 секунд и `revocation` за 1120 секунд. Первый проверил три версии ответа по HTTPS, включая откат. Второй по очереди отозвал доступ к Secret и Config. В каждом случае Kaname подтвердил отказ на нужной цели, проверка не обнаружила Pod новой ревизии, а после восстановления права эта же ревизия достигла `Ready` на новых Pod. Итоговый откат сохранил исходный ServiceAccount. Эти два запуска не заменяют полный прогон.

### Проверка пакета `d39669ca`

19 декабря 2026 года [CI](https://github.com/PRO-Robotech/iori/actions/runs/50529092160) сверил сборку v69 и семь образов в Docker Hub. На чистом Kind за 11 мин 35 с установились все 11 релизов. Прошли проверки OpenBao, Zot, Kyverno, выпуск 62 сертификатов и проверка доверия. На момент снимка оба экземпляра PostgreSQL Iori были готовы. Одноузловой Kind не подтверждает удалённую репликацию при отказе узла.

Приёмка пакета остановилась до регистрации. Проверка окружения API Gateway отклонила два предусмотренных идентификатора. С отдельной диагностической версией проверки пользователь зарегистрировался, создал проект, развернул обработчик, сменил версии секрета и конфигурации, проверил две реплики и выполнил откат. После сценария проверка обнаружила потерю Ready контроллером. При смене ревизии 2 на 3 в журнале был отказ `read-slot` для старой версии. Контроллер восстановился без перезапуска, но требование непрерывной готовности не выполнено. Остальные шесть сценариев не запускались. Результат v69 не засчитывается за приёмку следующей версии.

### Остановка установки `70b46d3e`

19 декабря 2026 года [CI](https://github.com/PRO-Robotech/iori/actions/runs/50522979622) сверил архив и семь образов в Docker Hub. На чистом Kind из пакета v68 за 19 мин 38 с установились 10 из 11 релизов. Helm остановился на `Deployment/prt-iori/iori-controller` с `Progress deadline exceeded`. У обеих реплик API запустился `iori-migrate`, оба Pod API стали Ready. Кластер `iori-postgres` имел две готовые реплики, допуск WAL был открыт в профиле `kind-single-node`. Контроллер завершался с `database registry controller or federation binding mismatch`. Проверки после установки и сценарии пользователя не запускались.

Причина в том, что регистратор баз запрашивал идентичность будущего приложения при установке. В следующей сборке он сверяет кластер профиля подготовки, контроллер и его домашний аккаунт с конфигурацией установки. Идентичность приложения привязывается, когда появляется его назначение. Исправление требует новой установки с нуля.

### Чистый Kind с пакетом `a57716f0`

19 декабря 2026 года все 11 релизов развернулись с ревизией 1. Платформенные Pod прошли запуск без перезапусков. Завершились восемь установочных Job и восемь тестов Helm. До приложений готовы 62 сертификата, сверены 28 Bundle, 64 целевых ConfigMap и 19 TLS-слушателей. У Iori один кластер CNPG с двумя готовыми экземплярами и обязательной синхронной репликацией. Проверен переход `WALAdmission` в активное состояние. В каждом из двух Pod API миграцию выполняет init-контейнер `iori-migrate`.

За один запуск `--scenario all` с 14:53:59 до 15:22:09 МСК прошли `worker`, `web`, `promote`, `catalog`, `account-replay` и `web-update`. Семь новых пользователей прошли регистрацию. Проверены шесть публикаций OCI, 13 запусков Pod, четыре адреса HTTPS с доверием к CA стенда, повтор команд, отказы для чужого аккаунта и возврат с порта 8081 на 8080. У всех семи Deployment были готовы требуемые реплики. Контроллер admission оставался готовым на протяжении приёмки.

Дважды потребовалось продолжить сохранённую операцию и один раз повторить чтение каталога после HTTP 503. У контроллера ACL были временные потери готовности. Причинная связь с этими ответами не установлена. Отдельно требуется проверить запрет выдачи при новом запуске после отзыва прав, обслуживание пользовательских баз, отказоустойчивость и подписи комплекта выпуска.

### Проверка пакета `1f7d84f6`

[CI остановил публикацию](https://github.com/PRO-Robotech/iori/actions/runs/50479022514/job/155756841470) при проверке ссылок из инструкции. В архиве отсутствовал файл с описанием отката операции Kaname. На этой ревизии стенд не устанавливали. В `a57716f0` [порядок восстановления](#откат-выдачи-федеративного-ключа) входит в инструкцию. Верификатор проверяет локальные ссылки и заголовки внутри пакета.

### Чистый Kind с пакетом `e2f162de`

19 декабря 2026 года на новом `iori-rollout` выполнены 11 команд установки из [инструкции для этого пакета](https://github.com/PRO-Robotech/iori/blob/743368ca5a1e823f0a453450a22d30074e6fc448/docs/deployment/openbao-kind.md#последовательность-установки). Все релизы находятся в ревизии 1 со статусом `deployed`. До запуска приложений готовы 62 сертификата, в том числе 36 в `prt-iori`. Синхронизированы 28 объектов Bundle. Проверены 19 TLS-слушателей, шесть маршрутов admission с `caBundle` от cert-manager, восемь проверок Helm и выдача сертификата для пользовательского HTTPS. У кластера `iori-postgres` готовы оба экземпляра и действует обязательная синхронная репликация. Для записи действует `WALAdmission`. У `kaname-postgres` готов один экземпляр.

При холодном запуске `iori-controller` четыре раза перезапустился в ожидании имени `iori-postgres-rw`. После появления сервиса контроллер стал готов без вмешательства. Первая попытка регистрации федерации остановилась после создания ServiceAccount. Попытка с новым аккаунтом прошла полный сценарий worker, включая две реплики, отзыв прав и откат. В обоих прогонах worker при масштабировании вебхук временно отклонял создание Pod до подтверждения плана запуска. [Разбор границ проверки](../product/production/reviews.md#проверка-федеративного-запуска-e2f162de)

В повторном прогоне проверены worker, HTTPS через Envoy, продвижение при неизменном источнике, каталог Secret и Config, повтор сохранённых операций и изоляция двух аккаунтов. Четыре запроса к чужому статусу и аудиту вернули `404 TARGET_NOT_FOUND`. Этим проверкам предшествовала отдельная неудачная регистрация на том же стенде.

В шестом сценарии проверены HTTPS-ответы на портах приложения 8080, 8081 и снова 8080, история трёх ревизий и аудит. От начала опроса статуса до Ready прошло 152,563, 126,989 и 256,725 секунды соответственно. При откате `iori-controller` потерял Ready с 10:53:28 до 10:54:03 UTC. В это время API регистрировал тайм-ауты проверки WAL. Оба экземпляра PostgreSQL были готовы при проверке. Связь между этими наблюдениями требует отдельного подтверждения. Итог `--scenario all` — ошибка на проверке непрерывной готовности контроллера после `web-update`. Успешными считаются пять сценариев из шести.

Сборка архива размером 302 717 979 байт воспроизведена локально и в [CI](https://github.com/PRO-Robotech/iori/actions/runs/50471051915). [Повторный прогон](https://github.com/PRO-Robotech/iori/actions/runs/50471522171) после первого отказа в `TestRegistrationHonorsCallerDeadline` прошёл без смены коммита. Проверены семь образов Docker Hub по дайджестам, включая `iori-launch-init`. Для 20 компонентов повторно получены совпадающие SPDX SBOM. Локальная проверка подписи архива и заявления о сборке через OpenBao прошла с `productionApproval=false`.

### Пакет `b2b1f310` остановился на входе шлюза в OpenBao

19 декабря 2026 года три независимые сборки ревизии
`b2b1f310bea0ca812e889f99c332323172d79565` дали архив с SHA-256
`cf7496e065cb8611c32042f783e483a3c30a1117ba848e6d51c5d6452c1b7134`.
На чистом Kind установились первые десять релизов. Все 28 Bundle
синхронизировались. Проверка 64 ConfigMap и 36 готовых сертификатов Iori
прошла, но первичная регистрация шлюза остановилась на `openbao-access`.
Agent продолжал работать, а ожидание первой операции KV занимало 60 секунд.

В рабочей версии после истечения времени ожидания `openbao-access` может
содержать обезличенный код последней завершённой проверки.

| Код | Что проверить |
|---|---|
| `unix-socket-unavailable` | Путь и режим сокета Agent, UID процесса и запуск дочернего Agent. |
| `transport-timeout` | Разрешение имени OpenBao, оба направления сетевых политик и доступность сервера. |
| `http-401`, `http-403` | Совпадение ServiceAccount, аудитории JWT, привязки роли и разрешений на пути KV. |
| `http-429` | Ограничение частоты запросов на пути к OpenBao. |
| `http-5xx` | Доступность OpenBao, состояние распечатки, рабочий TLS и подключение Agent к серверу. |

Неизвестная причина оставляет только фазу. Не публикуйте ответы Agent,
содержимое токенов, ключей и значения KV при разборе сбоя.

Проверьте селекторы обеих NetworkPolicy. В `prt-iori/iori-gateway` исходящее
правило должно выбирать сервер OpenBao в `prt-openbao` на TCP 8200.
В `prt-openbao/openbao-iori-ingress` входящее правило должно выбирать
`prt-iori` и обе метки Pod, `app.kubernetes.io/name=iori-gateway` и
`app.kubernetes.io/instance=iori-gateway`. В пакете `b2b1f310` входящее
правило ещё ссылалось на Pod `iori-oauth-initializer`. Такое имя сохранилось
у роли OpenBao и в аудитории JWT. Для входа используется ServiceAccount
`kacho-iori-gateway`. Правка родительского чарта меняет только селектор
источника. При устранении дефекта повторите установку на чистом Kind.

Проверки начального WAL привязаны к именам допуска, квитанции и сетевой
политики базы в `prt-iori`. Kubernetes отбирает объект по namespace и имени
до чтения обязательного параметра политики. Отсутствие параметра блокирует
изменение защищённого объекта, сохраняя возможность обновлять другие объекты.

### При установке пакета `8c6b6e8d` не запустился Agent шлюза

19 декабря 2026 года три сборки ревизии `8c6b6e8d9e7d8feff6e9fddc32b925ceb28ddf78`, включая две с пустым кешем Go, дали одинаковый архив с SHA-256 `64fb7bd5bb0e6167879c0ee2151b257d9f0213f89d309e52e71d418d7f19271c`. SHA-256 ведомости для 582 файлов равен `2eeb2badc6adee18167953f347be70e46d325c3e578f6aed1eb005e4c2bd1651`. Два выпуска SPDX для 20 компонентов совпали. Локальная проверка подписи с отклонением изменённого файла прошла. Утверждения выпуска нет.

На чистом Kind проверочный Pod подтвердил доступность вебхука, а API-сервер создал все 28 Bundle. Проверены 28 сертификатов CA с 26 разными ключами, 64 точные копии в ConfigMap и 36 готовых Certificate Iori. OpenBao перечитал рабочую пару в 05:00:03 МСК. После последней ошибки x509 в 04:59:18 cert-manager повторил обращение в 05:04:18. От переключения TLS до выпуска сертификата прошло 255 секунд.

Установились 10 релизов из 11. В `iori-gateway-0` инициализатор `gateway-oauth` остановился на `primary` при подключении к OpenBao Agent. При пустом окружении OpenBao 2.7.3 пытался вызвать `sh` для поиска домашнего каталога. Это воспроизведено с закреплённым бинарным файлом и тестовым сервером. С заданным `HOME` и без `PATH` Agent создал сокет `0600`, выполнил вход на тестовом сервере и передал запрос. Приёмка стенда на этой ревизии не проводилась.

### Установка пакета `55b15575` остановилась на создании Bundle

19 декабря 2026 года три сборки ревизии `55b15575460d0e1f8414ef8f24148be8b08a757c`, включая две с пустым кешем Go, дали одинаковый архив. Его SHA-256 равен `00f16a7e4575adc9d93478342ec19f1e0a3123baa08de386bbc2c8bdef394e0c`. SHA-256 файла `SHA256SUMS` с 582 записями равен `77addc0737d633695acb773f0f94bebef7ed1355a1c1ac9ae7d49f187674557d`. Подпись проверена локально. Подтверждения выпуска нет.

На чистом Kind установились cert-manager и trust-manager. Во время установки OpenBao API-сервер создал один Bundle. Для остальных 27 он получил `connection refused` от Service вебхука на порту 443 через секунду после готовности Deployment. К этому моменту вебхук уже слушал порт в Pod. Установку остановили на третьем релизе. Приёмка стенда не начиналась.

### Проверка поставки `ffa23d3a` до установки

Сборка с прямыми путями для OAuth воспроизведена три раза. SHA-256 архива равен `6718878c3d3445084453144cf62be2615df077e68d48eb587c83b934a1a4c33d`. Локальная проверка подписи пройдена. При сверке динамических Job обнаружена ссылка на устаревшую ConfigMap в `prt-oci-publish`. Пакет не передан на установку. Следующая сборка содержит исправление в образе `iori-adapter`, из которого запускается сервер публикации.

### Установка пакета `3ac53e8d` остановилась при регистрации OAuth

19 декабря 2026 года на чистом Kind десять из одиннадцати релизов ревизии `3ac53e8d242ed9bc5dd70bcc8d91b56807ec5472` достигли состояния `deployed`. SHA-256 файла `SHA256SUMS` для 582 файлов равен `906e7a9bcb05a830afed26b46ffe6177f747a44627d7f3b5ea16c27be2892f8d`. Три сборки дали одинаковый архив с SHA-256 `268e070da5f58f7228e81988e1119cf65ddd3f105c2c3ebfa3e6d4d83bd92836`. Локальная проверка подписей не подтверждает одобрение выпуска.

Проверка доверия подтвердила 28 разных CA-сертификатов, 26 открытых ключей, синхронизацию всех 28 Bundle и точное совпадение 80 целевых ConfigMap. В `prt-iori` были готовы 36 сертификатов. В одиннадцатом релизе `gateway-oauth` отказался читать `primary.json` через символьную ссылку `/var/run`. На тех же трёх конфигурациях воспроизведены отказ через ссылку и успешная загрузка через настоящий каталог. Установка и пользовательская приёмка этого пакета не пройдены.

### Прерванная установка пакета `a93d5280`

19 декабря 2026 года на чистом Kind началась установка ревизии `a93d5280ef028bb12848c136bd64fdb8caed3f0c`. SHA-256 файла `SHA256SUMS` для 582 файлов равен `cde01579898b4c6ec99cdf54da8170d47e3f57bb2efc87ecf7072784745bda9d`. После установки cert-manager и trust-manager хост перезагрузился во время третьей команды Helm. Релиз OpenBao остался в состоянии `pending-install`.

После перезагрузки kube-proxy не смог создать наблюдатель inotify. Когда на хосте восстановили лимит `fs.inotify.max_user_instances`, OpenBao распечатался на сохранённом томе, контроллер проверил конфигурацию, все 34 Bundle этой ревизии показали `Synced`. Все 33 поля проекции совпали с каталогом, SHA-256 совпал с квитанцией до перезагрузки. Это частичная проверка восстановления. Завершение установки и пользовательские сценарии на этой ревизии не подтверждены.

### Чистый Kind с пакетом `25f8cb50`

19 декабря 2026 года в 03:12 МСК началась установка ревизии `25f8cb50826d8304253f503d882f1ba1dbfb2045`. SHA-256 файла `SHA256SUMS` для 582 файлов равен `6bb940f6222ba2c9055da85eb6ba8c0e7abb8a46af53d8db458a365d1ba82a9e`. Три сборки дали один архив с SHA-256 `ff26f1f4af90b94fd2bc325e3a4efe400d8c7988371ee55d0545979939193c23`. Проверка локальной подписи и отказ на изменённом архиве не дают разрешения на выпуск.

Установились два релиза из одиннадцати. Третий, OpenBao, остановился через десять минут на готовности `openbao-platform-controller`. В `prt-trust-manager` подтверждён единственный неизменяемый источник с 33 открытыми CA. Все 34 объекта `Bundle` получили `Synced=True`. У 33 целевых ConfigMap в `prt-openbao` не было завершающего LF, присутствовавшего в каждом исходном PEM. SHA-256 исходного каталога совпал с опубликованной квитанцией. SHA-256 проекций не совпал. Контроллер прекратил обработку до публикации CA для потребителей. Все четыре Issuer стали Ready самостоятельно. Следующие релизы и пользовательская приёмка не запускались.


### Чистый Kind с пакетом `e2ef7c2a`

18 декабря 2026 года с 23:20:53 до 23:31:40 МСК за 10 минут 47 секунд выполнены десять установок Helm. Каждый релиз получил `deployed` на первой ревизии. Завершились 19 установочных Job, восемь проверок Helm и 22 группы проверок интеграций до пользовательского прогона. Сверены образы девяти временных Pod, включая проверку запуска cert-manager.

Релиз OpenBao устанавливался с 23:21:08 до 23:27:35. Рабочий сертификат был готов в 23:21:57. До загрузки на порту 8200 ещё действовал начальный сертификат. Последняя ошибка доверия при входе Issuer отмечена в 23:22:13. OpenBao загрузил рабочую пару в 23:22:59, а cert-manager успешно проверил `bao-managed-https-issuer-server` в 23:27:13. Из 300 секунд между попытками на ожидание после загрузки пришлось 254 секунды. [Три Job инициализации ключей](openbao-bootstrap-calls.md#как-работают-системные-job) начали работу позже. Их длительность с двумя последовательными Pod составила 14 секунд для Envoy, 15 для Kaname и 10 для Iori.

У одного Cluster Iori первичным был `iori-postgres-1`, синхронной репликой — `iori-postgres-2`. Подтверждены физическая репликация, первое поколение WALAdmission и восемь ссылок на SQL. В обоих Pod API `iori-migrate` ответил HTTP 204, а API вернул `mutationsReady=true`. Готовы 59 системных Certificate, в том числе 33 в `prt-iori`. В шести точках входа вебхука подтверждён обычный серверный TLS с подставленным CA.

Из Pod `admin` новый пользователь подтвердил почту, настроил второй фактор и вошёл через OAuth. В сценарии `worker` приложение продолжило читать закреплённые первые версии секрета и конфигурации после публикации вторых. Проверены две реплики с общей идентичностью, отзыв доступа и откат. Четыре ожидания Ready заняли 88,407, 119,759, 73,113 и 58,599 секунды. Дважды после HTTP 503 клиент продолжил исходное намерение. Для `web` получен Ready через 93,948 секунды. Прошли две проверки HTTP внутри сети и две проверки HTTPS через Envoy.

В `promote` два окружения одного приложения достигли Ready за 100,019 и 68,431 секунды. Содержимое совпало, исходная ревизия сохранилась. Проверены повторное чтение и аудит. Однако с 23:47:11 до 23:47:26 МСК контроллер назначений терял Ready. UID Pod и число перезапусков сохранились. Проверка непрерывности завершилась ошибкой. Сценарии `catalog`, `account-replay` и `web-update` не запускались. Повторные 22 группы проверок интеграций прошли при четырёх существующих развёртываниях в трёх аккаунтах с одним HTTPS-адресом. Полный пользовательский путь остаётся открытым.

[Состав тестов](../product/production/quality.md#результаты-e2ef7c2a) и [свидетельства](../product/production/reviews.md#проверка-e2ef7c2a-на-чистом-kind) относятся только к этому пакету.

### Чистый Kind с пакетом `2633d7af`

18 декабря 2026 года с 22:27:37 по 22:38:57 МСК на чистом Kind установили десять релизов, по одному на namespace. Все получили статус `deployed` с первой ревизии. От первой команды Helm до завершения последней прошло 11 минут 20 секунд. Серверный сертификат OpenBao был готов в 22:28:41, Issuer и сертификат для управляемого HTTPS в 22:33:58. В течение этих 317 секунд завершилось переключение TLS OpenBao, а cert-manager повторил настройку Issuer. Последнее событие `x509` зарегистрировано за 300 секунд до готовности Issuer.

Завершены 19 установочных Job. Каждая [Job создания ключей](openbao-bootstrap-calls.md#как-работают-системные-job) принадлежала своему родительскому релизу. Для каждой подтверждены ServiceAccount, два успешных Pod, отсутствие неудачных попыток и неизменяемая отметка `ready/1`. Время в таблице московское. Интервалы контейнеров учитывают только работу `initializer`. В полную длительность Job входят ожидание реплики, запуск Agent и создание второго Pod.

| Namespace и релиз | Первый initializer | Второй initializer | Job целиком |
|---|---|---|---|
| `prt-envoy`, `envoy` | 22:35:12–22:35:13 | 22:35:26–22:35:27 | 21 с |
| `prt-kaname`, `kaname` | 22:36:17–22:36:18 | 22:36:24–22:36:25 | 14 с |
| `prt-iori`, `iori` | 22:37:31–22:37:32 | 22:37:36–22:37:38 | 12 с |

Пройдены восемь проверок Helm и 22 группы до пользовательской нагрузки. Зафиксированы образы и успешные выходы девяти временных Pod с учётом проверки запуска cert-manager. Сверены восемь SQL-ссылок. В обеих репликах API перезапускаемый init-контейнер `iori-migrate` ответил HTTP 204, API подтвердил `mutationsReady=true`. В одном Cluster Iori первичным был `iori-postgres-1`, синхронной репликой `iori-postgres-2`. Подтверждены активный физический слот и первое поколение `WALAdmission`. Проверены шесть маршрутов вебхука с серверным TLS, запись и чтение метрики и строки журнала, отсутствие строки у соседнего арендатора.

В сценарии `worker` из Pod `admin` новый пользователь создал приложение, подключил закреплённые версии Secret и Config, увеличил число реплик до двух, проверил потребление версии 1, отозвал права и выполнил откат. От начала наблюдения до Ready первая ревизия заняла 83,2 секунды, подключение данных 119,6 секунды, масштабирование 72,9 секунды и откат 53,3 секунды. При записи второй ревизии CLI дважды возобновил исходное намерение после HTTP 503. Проверка непрерывности Ready контроллера назначений прошла.

Пользователь сценария `web` развернул приложение. Ревизия стала Ready через 88,3 секунды наблюдения. Приложение дважды ответило HTTP 200 напрямую, затем прошло две проверки HTTPS через Envoy с выданным сертификатом. Последующая проверка непрерывности Ready завершила `all` с кодом 1. Контроллер назначений потерял Ready в 22:53:16 и восстановил его в 22:54:40 МСК. Четыре следующих сценария не выполнялись.

С 22:53:07 до 22:54:31 МСК API зафиксировал 101 отказ `GetTarget` на стадии `handler` с кодом `ResourceExhausted`. В журнале контроллера за тот же период восемь отказов `ListTargets` и четыре отказа `GetTarget`. Это измерения с двух сторон. Складывать их нельзя. Оба метода расходуют бюджет чтений того же субъекта в проекте цели. Код `2633d7af` не сохранял различие между `RATE_LIMITED` и другими отказами с этим кодом. Вывод об исчерпании квоты основан на совпадении времени и разборе обработки вызовов.

После остановки `all` заново прошли 22 группы проверки стенда, включая один созданный маршрут, 59 разных ключей сертификатов, запись и чтение в Victoria. Из них 33 сертификата находятся в `prt-iori`. Итоговая проверка семи развёртываний из шести аккаунтов не состоялась.

Кандидат отклонён из-за потери Ready и [двух ошибок в тестах](../product/production/quality.md#результаты-2633d7af). [Протокол и контрольные суммы](../product/production/reviews.md#проверка-2633d7af-на-чистом-kind) относятся только к этому пакету.

### Чистый Kind с пакетом `d2187e68`

18 декабря 2026 года с 21:39:01 по 21:49:45 МСК последовательно установили десять релизов. Все получили `deployed` с ревизией 1. Установка заняла 10 минут 44 секунды без учёта создания узла Kind. В 21:40:04 был готов серверный сертификат OpenBao. Issuer и сертификат для управляемого HTTPS стали готовы в 21:45:22. Эти 318 секунд ожидания пришлись на этап OpenBao до запуска трёх Job инициализации ключей.

Все 19 установочных Job завершились. У каждой из [трёх Job инициализации](openbao-bootstrap-calls.md#как-работают-системные-job) проверены владелец релиза, ServiceAccount, два разных Pod, два успешных завершения без ошибок и неизменяемая ConfigMap со значениями `ready/1`. Время приведено по Москве. В двух средних столбцах указаны интервалы работы контейнера `initializer`, в последнем — полная длительность Job со стартом обоих Pod.

| Namespace и релиз | Первый запуск | Проверка в следующем Pod | Job целиком |
|---|---|---|---|
| `prt-envoy`, `envoy` | 21:46:17–21:46:19 | 21:46:25–21:46:25 | 11 с |
| `prt-kaname`, `kaname` | 21:47:04–21:47:05 | 21:47:11–21:47:12 | 14 с |
| `prt-iori`, `iori` | 21:48:18–21:48:19 | 21:48:24–21:48:25 | 13 с |

В каждом Pod API проверена готовность перезапускаемого init-контейнера `iori-migrate`. При осмотре оба работали с `restartPolicy: Always`. Проверены восемь ссылок на SQL, два экземпляра одного Cluster CNPG, синхронная репликация, физический слот и активный `WALAdmission` поколения 1. Готовы 59 сертификатов, включая 33 в Iori. Проверены 17 TLS-слушателей Iori и все шесть путей вебхука с CA от cert-manager.

Прошли три проверки OpenBao и Zot, пять тестов Kyverno и проверка API при запуске cert-manager. До и после пользовательского сценария прошли 22 из 22 групп технической приёмки, включая запись и чтение метрики и журнала Victoria и изоляцию тестового арендатора. В ходе самого сценария зафиксирована [потеря готовности контроллера](../product/production/reviews.md#проверка-d2187e68-на-чистом-kind). Положительные результаты двух срезов не подтверждают непрерывность работы.

Пользователь из `admin` зарегистрировался, подтвердил почту, настроил второй фактор и вошёл в три OAuth-клиента. Первое развёртывание worker достигло Ready за 83,081 с. При подключении первой версии секрета и конфигурации клиент дважды возобновил сохранённую операцию после HTTP 503. Вторая ревизия достигла Ready за 119,637 с. Масштабирование до двух реплик заняло 72,862 с. Проверены общий ServiceAccount и оба исходных разрешения. После отзыва обоих разрешений откат к варианту без привязок занял 53,237 с. Приёмка `all` остановилась на контроле непрерывной готовности после `worker`. Остальные сценарии в этом запуске не выполнялись.

### Чистый Kind с пакетом `3b2c8f37`

18 декабря 2026 года в 20:49:31–21:00:15 МСК установлены все десять релизов с первой ревизии. Каждый владеет ресурсами своего namespace. Helm получил `deployed` для каждого. Время от старта первой установки до завершения последней составило около 10 минут 44 секунд. Создание узла Kind в это время не входит. Нет дополнительных релизов для ключей, политик, сертификатов, PostgreSQL и регистрации клиентов.

На этапе OpenBao рабочий серверный сертификат стал готов в 20:50:35. После переключения TLS следующий успешный вход Issuer для владельца HTTPS произошёл в 20:55:52. До запуска CNPG прошло ещё 24 секунды. Приведённые интервалы относятся к одному запуску. Увеличение прав и отключение проверки TLS не требовались.

Все 19 установочных Job завершились. У [трёх инициализаторов](openbao-bootstrap-calls.md#как-работают-системные-job) дополнительно проверены разные UID двух последовательных Pod, отсутствие ошибок и перезапусков инициализатора, ServiceAccount каждого Pod, назначение и срок JWT для Agent и неизменяемое состояние `ready/1`. Измерение длительности Job использует `startTime` и `completionTime`. Интервалы контейнеров приведены по московскому времени с точностью Kubernetes до секунды.

| Namespace и релиз | Первый `initializer` | Повторная проверка | Job целиком |
|---|---|---|---|
| `prt-envoy`, `envoy` | 20:56:49–20:56:50 | 20:56:55–20:56:56 | 13 с |
| `prt-kaname`, `kaname` | 20:57:36–20:57:37 | 20:57:42–20:57:43 | 13 с |
| `prt-iori`, `iori` | 20:58:49–20:58:51 | 20:58:55–20:58:56 | 12 с |

В Iori подтверждены все восемь ссылок SQL и неизменяемые ConfigMap. В обоих Pod API завершились `wait-database-clients` и `iori-migrate`. У каждого API проверены готовность миграции и допуск изменений. У `Cluster/iori-postgres` готовы два экземпляра. Активный `WALAdmission` поколения 1 связан с первичным экземпляром, синхронной репликой и физическим слотом. Проверены 59 системных сертификатов и соответствующие Issuer, все шесть путей вебхука и 17 TLS-слушателей Iori. В `prt-iori` 30 сертификатов используются постоянно и три нужны при запуске. Неиспользованных сертификатов в срезе нет.

В итоговом прогоне до нагрузки прошли все проверки интеграций (21 из 21). Прошли три проверки OpenBao и Zot, пять тестов Kyverno и проверка API при запуске cert-manager. Для пяти Pod тестов Kyverno идентичность образа Linux/amd64 дополнительно сверена по дайджесту конфигурации OCI и UID завершённого Pod. Пробные метрика и запись журнала получены из Victoria. В соседнем тестовом контуре записи нет. До пользовательской нагрузки контроллер на время потерял готовность при превышении срока чтения назначений. В 21:02:04 готовность восстановилась без перезапуска. В сценарии `worker` непрерывная готовность снова нарушилась.

Через Pod `admin` новый пользователь прошёл подтверждение почты, второй фактор и вход в три клиента. Клиент выполнил первое развёртывание, закрепил версии конфигурации и секрета, запустил две реплики с прежними правами одного ServiceAccount, отозвал оба разрешения и откатил приложение. Статус Ready для этих четырёх ревизий получен через 62,607, 124,678, 102,844 и 58,410 с соответственно. Две попытки после HTTP 503 использовали ранее сохранённый запрос.

В 21:16:39–21:16:44 МСК контроллер потерял Ready без перезапуска. Приёмка остановилась после `worker`. Последующая проверка 21 из 21 групп интеграций подтверждает восстановление стенда. Остальные пользовательские сценарии этим запуском не проверены. Подробности приведены в [журнале проверки](../product/production/reviews.md#потеря-готовности-при-проверке-worker).

### Установка `71f105e1` остановилась на начальном SQL Iori

18 декабря 2026 года в 20:22–20:35 МСК проверена установка `71f105e1fa5090f959ff2c0dcfbbffe26af2993b` на чистом Kind. SHA-256 ведомости из 576 файлов равен `7806671cdb6280f578bebaf29ddfef25bc5d450103335a8b0e31fdb7ddd214e4`. Девять релизов установлены. Подтверждён запуск владельца HTTPS до Envoy с адресом действующего Kubernetes EndpointSlice. Повторная попытка входа Issuer заняла пять минут. В `prt-envoy`, `prt-kaname` и `prt-iori` каждый Job `bao-agent-keys` принадлежал релизу своего сервиса, завершился за 13 секунд, имел два успешных Pod без неудачных попыток и неизменяемое состояние `ready` формата 1.

Релиз Iori не достиг готовности. У CNPG из восьми ссылок `postInitApplicationSQLRefs` отсутствовали две ConfigMap для `attempts.sql` и `journal.sql`. Обязательный файл `intake.json` к этому времени уже был опубликован. Первичный Pod PostgreSQL оставался на стадии монтирования томов. Проверка объединённого чарта теперь требует полный порядок ссылок и наличие всех восьми непустых SQL в неизменяемых ConfigMap того же namespace до запуска CNPG. Для устранения ошибки требуется новый чистый прогон.

### Установка `468402d6` остановилась на втором релизе

18 декабря 2026 года в 20:05–20:16 МСК на чистом Kind проверялся `468402d6e321f66173e395d5a600bcc6d480c617`. SHA-256 ведомости из 576 файлов равен `432874f52550470e3767dfbb5bf49eff2627c7b29b397f1bea3fb7b8cbd33d5b`. После установки cert-manager релиз OpenBao не дождался Deployment `iori-managed-https-issuer-owner`. Процесс сообщил `invalid Kubernetes reader configuration`. Повторное форматирование порта после декодирования JSON испортило адрес Kubernetes. Исправленный шаблон читает готовое поле `origin` из общего шаблона EndpointSlice. Регрессионный тест проверяет адрес в двух контроллерах и соответствующий маршрут в NetworkPolicy. Остальные восемь установок не запускались.

Отдельно зафиксирована задержка при переходе OpenBao на рабочий сертификат. В 20:07:13 МСК Issuer для управляемого HTTPS ещё отклонил цепочку сервера. Автоматический повтор cert-manager в 20:12:13 завершился успешно. Все четыре сертификата в `prt-openbao` имели условие `Ready=True` до остановки Helm. Проверяйте тип условия, поскольку первым в списке может идти `Issuing`.

### Диагностический прогон `af6e631c` на прежних 44 релизах

18 декабря 2026 года в 18:38–19:07 МСК проверялся `af6e631c8380cbe65150838af82a7a40de6a04eb`. Пакет v59 с 561 файлом имел SHA-256 ведомости `7a8579278c91e2cda3db7a0eeebe7fd46634f6a6725e6607da8ca41288ef39f0`. Установлены 44 релиза первой ревизии. Прошли восемь Helm-тестов прежней сборки и 21 из 21 проверок до нагрузки, включая шесть путей admission с обычным серверным TLS. Цепочка из admin остановилась после двух успешных повторов выкладки при повторном чтении состояния первого аккаунта. Фактическое поле расхождения старая проверка не сохраняла. Создано шесть Deployment. После нагрузки полный набор проверок не запускался.

По 173 отсчётам одного Pod контроллера потеря Ready длилась 15 секунд с 18:58:53 до 18:59:08 МСК без перезапуска. При подтверждении прикладной политики зарегистрирован HTTP 503 с причиной `not-ready`. Интервал между принятыми отчётами одной цели достиг 238 секунд при сроке актуальности 120 секунд. Просроченное наблюдение могло вызвать отказ, но прежний ответ status не позволяет установить это однозначно. Этот прогон не подтверждает приёмку десяти новых релизов.

[Вызовы Kubernetes, Kaname и OpenBao при установке](openbao-bootstrap-calls.md) описывают проверку серверного сертификата вебхука, инициализацию ключей, регистрацию клиентов OAuth и активацию JWT-роли.

### Чистый Kind с пакетом `f4876c5c`

18 декабря 2026 года, 17:17–17:23 МСК. На новом `iori-rollout` установлены 44 релиза в опубликованном порядке, у всех статус `deployed` и ревизия 1. Прошли семь установочных Job, восемь тестов Helm и startupapicheck. У 59 системных Certificate и Issuer подтверждена готовность, 33 пары относятся к Iori. Все шесть путей admission работают через серверный TLS с CA от cert-manager. Оба Pod API выполнили SQL-миграцию в init-контейнере. Проверены один CNPG Cluster Iori с синхронной репликой, WALAdmission и 21 группа проверок до нагрузки.

В начале `all` не было пользовательских выкладок. В `worker` готовы четыре ревизии, в том числе две реплики с одним ServiceAccount, отзыв разрешений и откат. В `web` проверены выпуск сертификата через OpenBao, два запроса по HTTPS через Envoy и пользовательская команда `web check`. В `promote` подтверждены история и повторное продвижение. В `catalog` после полного цикла Secret и создания второй версии Config консоль не получила ожидаемый список Config. API сообщил о недоступности `wal_authority` при вызове `ConfigService/List`. Причину этого ответа по журналу установить не удалось. Общий прогон завершился с кодом 1.

Отдельно с новыми пользователями прошли `catalog`, `account-replay` и `web-update`. Для двух аккаунтов проверены четыре отказа 404 при чтении чужого статуса и аудита. При смене порта 8080 → 8081 → 8080 сохранились адрес HTTPS и UID Deployment, Service, NetworkPolicy и HTTPRoute. На каждом шаге проверены ответы соответствующей ревизии.

После нагрузки готовы семь выкладок в шести пространствах аккаунтов и четыре прикладные пары Issuer и Certificate. Первая проверка дала 19 из 21. При занятой очереди обработка назначений задержалась дольше двух минут, `iori-controller` потерял Ready. Из-за этого не удалось подтвердить пять подключений сертификатов к готовому Pod и доступность admission. После самостоятельного восстановления прошла 21 группа. Затем контроллер повторно терял Ready, в том числе на 35, 20 и 40 секунд, без перезапусков. Общий прогон и устойчивость контроллера требуют повторной проверки на новой установке.

### Чистый Kind с пакетом `f848df56`

18 декабря 2026 года в 16:33–16:39 МСК на новом `iori-rollout` установлены все 44 релиза по порядку. У всех ревизия 1 и состояние `deployed`. Прошли семь установочных Job, восемь тестов Helm и startupapicheck. Проверены 59 готовых Certificate и Issuer, из них 33 пары в `prt-iori`. Все шесть путей admission получили CA от cert-manager и приняли TLS без клиентского сертификата. Оба Pod API выполнили SQL-миграцию в init-контейнере. Проверены primary и синхронная реплика одного CNPG Cluster Iori, WALAdmission и все 21 группы проверок стенда.

Режим `all` начался без пользовательских Deployment. В `worker` пользователь зарегистрировался, опубликовал подписанный OCI-образ и создал Secret и Config. При обновлении CLI дважды возобновил одно намерение после HTTP 503. Все четыре ревизии дошли до Ready за 57,3, 124,5, 83,2 и 84,1 секунды от начала соответствующего опроса. Две новые реплики читали версии 1 с одним ServiceAccount по прежним разрешениям. Пользователь отозвал оба разрешения, откатился на ревизию без привязок и проверил журнал.

В `web` другой пользователь получил Ready через 67,7 секунды и два ответа HTTP 200 на приватном адресе. Владелец HTTPS создал ServiceAccount, Role, RoleBinding и Issuer в пространстве аккаунта. Проверка `managed-https-issuer-token.iori.pro-robotech.io` отклонила TokenRequest cert-manager. Issuer остался в `VaultError`, Certificate не появился. Режим `all` остановился через 180 секунд ожидания выпуска. `promote`, `catalog`, `account-replay` и `web-update` не запускались. Установка оставлена без ручных исправлений.

В следующей редакции политика допускает отсутствие `boundObjectRef` и его значение `null` для непривязанного запроса cert-manager. Непустая привязка и пустой объект запрещены. Сохраняются точные ServiceAccount, пространство аккаунта, две аудитории OpenBao, срок 600 секунд и запрет дополнительных attestations. Для токена самого владельца по-прежнему требуется привязка к Pod. Исправление проверяется заново на чистом Kind.

### Чистый Kind с пакетом `3255b16c`

18 декабря 2026 года в 15:42–15:49 МСК на новом `iori-rollout` установлены 44 релиза Helm. Все имеют ревизию 1. Успешно завершились семь установочных Job и восемь тестов Helm. В отдельном Pod cert-manager прошёл startupapicheck. Подтверждены 59 готовых сертификатов и соответствующие Issuer, из них 33 пары в `prt-iori`. Обе конфигурации вебхуков получили `caBundle` из `prt-iori/tls-iori-controller-admission-server`. Все шесть путей используют серверный TLS без клиентского ключа на kube-apiserver. Миграции SQL прошли в init-контейнерах обоих Pod API. В одном Cluster CNPG Iori проверены primary, синхронная реплика и WALAdmission.

Режим `all` остановился в первом сценарии. Остальные сценарии выполнялись по отдельности на этой же установке с новыми пользователями.

| Сценарий | Проверенный результат |
|---|---|
| `worker` | Три ревизии достигли Ready за 78,0, 129,9 и 72,8 с от начала опроса. Вторая потребовала двух возобновлений того же намерения после 503. Две реплики использовали общий ServiceAccount и прежние права на версии 1 Secret и Config. После отзыва прав откат создал ревизию 4. Однократное чтение её статуса вернуло 429. Контроллер позже получил подтверждение готовности ревизии 4 в 15:58:50 МСК. Пользовательская проверка отката не завершена. |
| `web` | Ready через 83,2 с и два точных ответа HTTP 200 внутри Pod. Время ожидания выпуска сертификата и Service Envoy истекло. |
| `promote` | Проверены два готовых окружения, перенос с совпадающим содержимым, неизменность источника, история и аудит. |
| `catalog` | Проверены регистрация, выдача, обновление, чтение, отзыв, удаление и аудит Secret и Config. |
| `account-replay` | Первый web достиг Ready через 88,8 с и дважды вернул HTTP 200 на приватном порту. Проверка остановилась до второго пользователя при ожидании HTTPS. |
| `web-update` | Первая ревизия достигла Ready через 138,3 с. Обе приватные пробы прошли. Таймаут HTTPS предшествовал обновлению и откату. |

Успешны два сценария из шести. На этапе проверки web в пользовательских пространствах имён отсутствовали управляемые Issuer. Контроллер регистрировал `owner transport unavailable`. Воспроизведение с реальным серверным обработчиком показало, что канал между контроллером и владельцем выпуска отклонял действующий сертификат клиента до завершения TLS. Это отдельное соединение между сервисами платформы.

[Сверка пакета](../product/production/reviews.md#техническая-сверка-пакета-3255b16c) · [Границы тестов](../product/production/quality.md#условные-тесты-3255b16c)

### Чистый Kind с пакетом `be57ee70`

18 декабря 2026 года в 14:43–14:49 МСК создан новый `iori-rollout`. Из проверенного пакета установлены 43 релиза в первой ревизии. Завершились семь установочных Job и восемь тестов Helm. В 18 группах проверок подтверждены в том числе один CNPG Cluster Iori с синхронной репликой, допуск `WALAdmission`, миграция в обоих Pod API, открытые и внутренние шлюзы, метрика и журнал Victoria с изоляцией данных.

Cert-manager подставил CA в пять путей двух конфигураций admission. Проверены серверный TLS без клиентской пары, отказ GET с HTTP 405 и допущенные запросы CREATE. Специальные настройки API-сервера и старый DaemonSet отсутствовали. В системе было 58 Certificate, в том числе 33 у Iori.

| Сценарий в Pod admin | Что произошло |
|---|---|
| `worker` | Три ревизии достигли готовности через 62,5, 98,7 и 67,5 секунды от начала опроса. Два Pod с одной ServiceAccount получили первые версии Secret и Config. Оба разрешения отозваны. При откате к декларации без привязок CLI получил HTTP 429. |
| `web` | Оба соединения с приватным Pod вернули HTTP 200 с ожидаемым телом. |
| `promote` | Обе выкладки готовы. Содержимое совпало. Источник не изменился. |
| `catalog` | Проверены два каталога, старые и новые версии, выдача и отзыв прав, чтение, удаление и аудит. |
| `account-replay` | Повторены операции двух пользователей. Четыре запроса к чужому статусу и аудиту вернули HTTP 404. Владельцы сохранили доступ. |
| `web-update` | Проверены изменение и восстановление ответа по двум соединениям на каждую ревизию. История содержит три ревизии. Готовность наблюдалась через 109,7, 83,7 и 68,2 секунды от начала опроса. |

Пройдены пять из шести сценариев. На момент завершения у шести аккаунтов было семь Deployment и восемь готовых реплик. У `worker` осталась третья ревизия с двумя репликами. Из сообщения HTTP 429 нельзя определить, произошло ограничение до сохранения намерения или после. Пользовательский HTTPS и выдача базы приложению в эту проверку не входили.

[Сверка пакета](../product/production/reviews.md#техническая-сверка-пакета-be57ee70) · [Границы тестов](../product/production/quality.md#условные-тесты-be57ee70)

### Чистый Kind с пакетом `fa01b21a`

18 декабря 2026 года в 13:58–14:05 МСК на новом `iori-rollout` установлены 43 релиза в опубликованном порядке. У всех ревизия 1 и состояние `deployed`. Прошли восемь тестов Helm и 18 групп проверок интеграций. Миграции выполнили init-контейнеры двух Pod API. В единственном кластере PostgreSQL для Iori проверены primary, синхронная реплика и допуск через `WALAdmission`.

Cert-manager подставил CA в пять записей двух конфигураций вебхука. Без клиентского сертификата HTTPS-запрос GET к `/mutate` получил ожидаемый HTTP 405 с `Allow: POST`. Проверены вызовы при создании приложений. У kube-apiserver штатные параметры admission и JWKS. Из 33 сертификатов Iori 30 нужны работающим компонентам, ещё три использовались при инициализации.

| Сценарий из Pod admin | Результат первой попытки |
|---|---|
| `worker` | Готовы три ревизии. Два Pod с одной ServiceAccount получили исходные версии Secret и Config. Отзыв доступа к Config остановился на HTTP 429. |
| `web` | Оба запроса к приватному приложению вернули HTTP 200. |
| `promote` | При регистрации окружения CLI вернул JSON вместе с сообщением об ошибке. Причина исходной ошибки не установлена. |
| `catalog` | Проверены права, версии, чтение, удаление и аудит Secret и Config. |
| `account-replay` | Проверены повторные запросы и вход. Четыре чтения из чужого аккаунта вернули HTTP 404. Владелец сохранил доступ. |
| `web-update` | После обновления изменился ответ HTTP, после отката вернулся исходный. Сохранилась история трёх ревизий. |

В отдельном запуске `promote` на новом аккаунте обе выкладки достигли готовности с одинаковым содержимым. Источник остался без изменений. Итог первого прогона — четыре из шести. Заказ пользовательской базы и внешний HTTPS этим прогоном не проверялись.

[Сверка пакета](../product/production/reviews.md#техническая-сверка-пакета-fa01b21a) · [Границы тестов](../product/production/quality.md#условные-тесты-fa01b21a)

### Чистый Kind с пакетом `d6250965`

18 декабря 2026 года с 01:33 по 02:25 МСК проверен пакет v59 на новом Kind `iori-bao52-01a27eab`. Все 43 релиза установлены в указанном порядке с ревизией 1. Пройдены восемь тестов Helm и 16 групп проверок работающих интеграций. В момент проверки интеграций в пользовательских пространствах работали четыре готовых Pod. Для окончательной приёмки требуются все сценарии на одном кандидате.

| Сценарий из Pod admin | Последний подтверждённый результат |
|---|---|
| `worker` | В первом запуске консоль не получила ожидаемый JSON при проверке привязки секрета. В отдельном запуске новый Pod стал Ready за 28 с с момента создания, но CLI не дождался готовой ревизии за восемь минут. |
| `web` | Два запроса к внутреннему web-приложению вернули HTTP 200. Проверен аудит окружения. |
| `promote` | Подтверждены две готовые выкладки с одинаковым содержимым. Источник остался без изменений. |
| `catalog` | Создание секрета завершилось HTTP 503 после шести запросов. |
| `account-replay` | Оба приложения достигли готовности по отдельности. При возврате к первому аккаунту проверка текущей ревизии и назначения не прошла. Дальнейшие проверки изоляции остались открыты. |
| `web-update` | Первый Pod стал Ready за 32 с с момента создания. CLI не дождался первой готовой ревизии за восемь минут. Обновление и откат не проверены. |

[Подробности сверки](../product/production/reviews.md#техническая-сверка-пакета-d6250965) · [Границы тестов](../product/production/quality.md#условные-тесты-d6250965)

### Чистый Kind с пакетом `83fcf8dd`

17 декабря 2026 года на `kind-iori-bao50-01a27eab` выполнены 43 установки из [опубликованной последовательности](#последовательность-установки). Все релизы получили состояние `deployed` с ревизией 1. Завершились семь установочных Job и восемь тестов Helm. Во всех четырёх Job для настройки авторизации и OAuth проверены адрес API `10.244.0.1:6443` и соответствующие правила исходящего трафика. Установка не потребовала ручной настройки.

Для сверки исходников используйте коммит `83fcf8dd1a379eff5e311716913bbd8d14404e29` и дерево `3fdbc79a1f1d8de56f00a49c7f5c5190f84855d5`. Коммит `61a36b50d87f181cc4d730a41f85a1e6cb592151` фиксирует инструкцию для этого пакета. Сборка использует Go 1.26.12. SHA-256 файла `release.json` равен `311669271be5fe717d8d252050a486c4097f647c4c2dd89adfc4d519597bb289`. Ведомость `SHA256SUMS` из 553 строк имеет SHA-256 `9f4d5d183c1ff7b68137211064f58aacf6113011acf14f8f586e76300cc3e32e`.

| Проверка через Pod admin | Результат | Готовых выкладок после проверки |
|---|---|---:|
| `worker` | Зарегистрированы Secret и Config. После записи версий 2 приложение получило закреплённые версии 1. Проверены отзыв прав и откат. Два ответа HTTP 503 потребовали возобновления одного сохранённого намерения | 1 |
| `web` | Два одновременно открытых соединения вернули HTTP 200 и ожидаемое тело ответа | 2 |
| `promote` | Во втором окружении подтверждён тот же образ. Исходная выкладка сохранилась | 4 |
| `catalog` | Проверены обе версии, чтение, отзыв, удаление и аудит. Чтение Config версии 2 прошло после двух ответов HTTP 503 | 4 |
| `account-replay` | Два аккаунта получили исходные квитанции при возобновлении операции. Повтор без изменения декларации сохранил историю. Четыре обращения к чужим статусам и аудиту получили только HTTP 404 `TARGET_NOT_FOUND` | 6 |
| `web-update` | Проверены первоначальное тело HTTP-ответа, его изменение и возврат исходного тела при откате. История содержит три ревизии | 7 |

Перед запуском `web-update` снимок зафиксировал шесть готовых Deployment. После завершения сверены семь цепочек Deployment → ReplicaSet → Pod в шести аккаунтах с точными образами и подписями при импорте. Проверка HTTP обращалась к приватному Pod. Для пользовательского HTTPS нужен отдельный маршрут с выдачей сертификата и проверкой имени.

Во всех трёх проверках интеграций пройдено по 16 групп. На первом снимке пользовательских Pod ещё не было. Два последующих снимка, до и после перезапуска системных компонентов, проверили все семь пользовательских Pod и соответствие фактических образов. Проверены единственный Cluster Iori с primary и синхронной репликой, активный физический слот и `WALAdmission`, отдельный Cluster Kaname, мигратор и готовность записи обеих реплик API. Проверены три маршрута платформы через Envoy, политика допуска Kyverno, запись и чтение метрики и журнала в Victoria с изоляцией тестового журнала от соседнего арендатора.

Выпущены 59 сертификатов с разными открытыми ключами. Для 57 рабочих сертификатов проверены общий корень OpenBao и 25 промежуточных CA. Ещё два удостоверения нужны для первой инициализации. В `prt-iori` проверено назначение 25 клиентских, четырёх серверных и четырёх подписывающих пар. Из них 30 используются работающими компонентами, три нужны только при запуске. На 17 адресах Iori проверен TLS 1.3.

**Проверка повторного запуска.** На выделенном тестовом Kind последовательно вытеснены Pod OpenBao, Kaname, две исходные реплики Iori API по одной и контроллер Envoy Gateway. До каждого запроса проверены UID и готовность владельцев. Использован `policy/v1 Eviction` с предусловием UID и штатными ограничениями PDB. Каждый следующий шаг начат после готовности замены. Контроллеры и хранилища не перенастраивались. При восстановлении OpenBao рабочая проверка TLS вернула HTTP 200 на `/v1/sys/health`. Сохранились PVC, PV, идентификатор хранилища, отпечатки CA, UID и версии Secret с долями Shamir и TLS. Для Secret запрашивались только метаданные. Все семь неизменяемых квитанций первоначальной настройки сохранили UID и версии.

До замены пользователь записал две версии Secret и прочёл первую. После замены та же консоль без продления OAuth получила обе версии через CLI. Проверены адрес, идентификатор, версия и запись результата в закрытый файл. Значения не выводились и побайтно не сравнивались. Аудит содержит не менее четырёх разных событий чтения. Подтверждены отзыв обеих выдач и очистка каталога. При чтении Config версии 2 повторились два ответа HTTP 503. В этом опыте не перезапускали узел, PostgreSQL или прокси трафика Envoy. Доступность во время самого вытеснения не измерялась.

**Граница подписания.** Архив из 20 компонентов размером 297 249 911 байт имеет SHA-256 `353a05a7acf42edb06343b1eb652a5740a820b41ee4258c330980e0094b3d2eb`. Совпали исходный архив, две независимые сборки и 20 пар документов SPDX. Локальная предварительная подпись OpenBao Transit и Cosign проверена с отклонением изменённого входа. В заявлении зафиксированы `trustedBuild=false` и `productionApproval=false`. После завершения приёмки локальный сборщик [подписал архив и 20 заявлений о сборке](../product/production/evidence/local-builder-83fcf8dd/README.md). Внешнее подтверждение доверия и подпись владельца выпуска остаются открытыми. Решение о выпуске остаётся **NO-GO**. [Результаты тестов](../product/production/quality.md#условные-тесты-83fcf8dd) · [Ограничения измерений](../product/production/reviews.md#техническая-сверка-пакета-83fcf8dd)

### Чистый Kind с пакетом `940b1de8`

17 декабря 2026 года на отдельном Kind 0.33.0 с Kubernetes 1.37.0 установлены 43 релиза первой ревизии из `940b1de808830ca8d2441c96dc27a3f5ff1298dd`. SHA-256 файла `SHA256SUMS` равен `05099d47eadf5e731bedf9f2c1840d16de1631428a0bd41c5ddb111e7cc48b13`. Все восемь тестов Helm прошли. Подтверждены миграции в двух Pod API, синхронная реплика PostgreSQL, допуск WALAdmission, чтение и запись данных наблюдаемости. В `prt-iori` готовы 33 сертификата.

Приёмка остановлена. Job `prt-openbao/openbao-authorization-controller` записала неизменяемый публичный профиль, но не подтвердила его чтением и завершилась с `BackoffLimitExceeded`. Клиент обращался через Service, а правило egress разрешало прямой адрес API. В следующей редакции контроллер и контейнеры ожидания OAuth получают тот же адрес, из которого чарт строит сетевое правило. Ожидание готовности OpenBao Agent ограничено первым чтением. Кластер после установки не исправляли.

В отдельной диагностике через Pod admin прошёл сценарий `worker` с обновлением Secret и Config, проверкой версий, отзывом прав, откатом и аудитом. Сценарий `web` остановился при чтении первого HTTP-ответа. На том же Pod без перезапуска прошли 12 последовательных запросов. В каждой из трёх пар одновременных запросов одно соединение оборвалось. Одноразовый слушатель тестового Alpine заменён постоянным с ограниченным временем обработки каждого соединения. Публичный HTTPS этим опытом не проверялся.

### Две чистые установки с пакетом `9fd3911f`

Исходная ревизия `9fd3911f7a47df279cb5920af1ae26aa8c1aa009`, инструкция `b96a7adb5c1a1016f635df0543ffa7575823a471`. 516 файлов в описи, SHA-256 описи `7822563117977dfb0f77c6bc7df59c955b67e33fdb6ffc992090b2b5504c94b3`. Три сборки архива совпали, SHA-256 `43d9901ffb44defb0a798b4fa7ecfc19f58bb4c03430adc6a10f122538bd164d`. Сверены 20 пар SPDX и предварительная подпись Transit. Одобрения выпуска нет.

17 декабря 2026 года статические Pod первого узла стали готовы через 24 секунды. При исчерпанном лимите inotify kube-proxy не смог создать наблюдатель. Первый релиз не достиг готовности. Пустой тестовый кластер удалили после проверки отсутствия томов и пользовательских данных.

Повторная установка того же архива получила новый UID пространства `kube-system` — `41bb6953-344e-49ce-896e-d457af3606fd`. Все четыре статических Pod готовы через 19 секунд, перезапусков не было. К окончанию ожидания первого релиза образ kube-proxy ещё загружался, у cert-manager зарегистрирована ошибка TLS при обращении к CDN Quay. Релизов в состоянии deployed нет. Новый профиль закрепляет kube-proxy, CoreDNS и основные образы чартов в сборочном реестре.

### Создание Kind с пакетом `14de73b4`

Пакет `14de73b4a58904f0f406c991b319f7dd7bb0bde4` содержал 500 файлов в описи. Её SHA-256 равен `b7b59c19fc675a4f3f9df731a4e69f070802f9495c02ef69d2ca479d7b38981d`. Три сборки архива совпали, SHA-256 равен `e92226d850d83e33dd9454cfc2f3bf5497dec896a40081166dde9654d0e50b32`. Проверены 20 пар SPDX и предварительная подпись OpenBao Transit. Одобрения выпуска нет.

17 декабря 2026 года на `iori-bao47-01a27eab` проверка kubeadm зафиксировала готовность API через 2,502 секунды, планировщика через 161,003 секунды. Через 240 секунд kube-controller-manager ещё не принимал соединения на порту 10257. Установка Helm не началась. Журнал kubeadm не устанавливает причину задержки контроллера. В новом профиле для четырёх статических Pod устранена зависимость от загрузки образов из внешнего реестра при старте.

Изолированный прогон Go с детектором гонок остановился на проверке времени жизни консоли. Приёмка OpenBao в отдельном наборе с PostgreSQL получила отказ на повторную запись и успела прочесть служебные метаданные до их удаления. Оба результата считаются неуспешными для этого кандидата.

### Чистая установка с пакетом `31da54b8`

Пакет v59 собран из `31da54b87d7d7e25b4960be5002cdc06f9adca5a`, инструкция опубликована локально в `1364d142d2fc2934db58f2a1b5d9cd41ebba16a2`. Три архива размером 297 196 166 байт совпали побайтно. SHA-256 архива — `09e01c5d3a2830172bae2dbc69f78cbc431eddd26c7a006b2fd3597b7fcabdc6`. Совпали по две описи SPDX для 20 компонентов. Проверены предварительные локальные подписи архива и ведомости сборок с OpenBao Transit и Agent. Отдельное одобрение владельца выпуска и запись журнала прозрачности отсутствуют.

На `iori-bao46-01a27eab` узел с `kubernetesAPICall=4m0s` зарегистрирован. Подтверждены три одновременные загрузки и `AlwaysVerify`. Четыре Deployment Kyverno стали доступны за 379 секунд. Перед установкой Kaname готовы 37 релизов. Единственный Cluster Iori вышел в Ready с двумя экземплярами. На 38-м релизе Kaname получил `ProgressDeadlineExceeded` в 20:28:41 МСК 17 декабря 2026 года. После двух сбоев получение образа PostgreSQL Kaname заняло ещё 500,343 секунды и завершилось в 20:28:45. Статус релиза остался `failed`. Остальные пять команд не выполнялись. Этот прогон не прошёл приёмку.

В следующей поставке исходные OCI-индексы PostgreSQL и контроллеров Kyverno входят в пакет. Этап публикации проверяет их дочерние манифесты для linux/amd64 и доставляет их через сборочный реестр перед установкой.

### Создание Kind с пакетом `50f512bc`

Исходники — `50f512bc9d92431ff04c49b9c6529474720291be`, инструкция — `7f2ecd2e8f1d9b90fdb7cb45fb35def70094a7e7`. Три архива v59 (297 195 768 байт) совпали побайтно, SHA-256 — `a5eefb3bfb61ef2c27ef79d8562e03df0f6103787ca7e0ac03ad4cd1793059d0`. Дважды сверены 20 описей SPDX. Локальные подписи архива и описи сборки проверены с ключом OpenBao Transit. Изменённое содержимое отклонено. Записи в журнале прозрачности и подписи владельца выпуска нет.

На `iori-bao45-01a27eab` этап создания Kind завершился ошибкой до первого Helm-релиза. В течение минуты API не принял соединение для первой ClusterRoleBinding. Повторная диагностика с тем же профилем подтвердила доступность всех девяти системных Pod, корректный SAN API, OIDC issuer и JWKS. В ней загрузка образа API заняла 19,811 с, а контроллера — 76,119 с. Для CoreDNS зафиксирован таймаут TLS, для provisioner — сбой DNS. Оба Pod заработали после штатных повторов. Журналы первого узла утрачены вместе с ним, точная причина его задержки не установлена.

В следующем профиле для [первой привязки RBAC](https://github.com/kubernetes/kubernetes/blob/v1.36.1/cmd/kubeadm/app/phases/kubeconfig/kubeconfig.go#L653-L657) увеличен `InitConfiguration.timeouts.kubernetesAPICall`. Режим проверки образов `AlwaysVerify` сохранён. Из внутренней инструкции убрана прямая ссылка на собственную опись, чтобы восстановить проверку состава пакета.

### Предварительная проверка пакета `1d6786b8`

Для ревизии `1d6786b80e39900edf1bd31723f0aaf88f2ea933` получены три побайтно совпадающих архива v59 по 297 198 842 байта. SHA-256 архива — `53496a604c5f36cde9e1350d9576efa898c712513ea77126970d1ab52aed9e2f`. Все 11 образов прочитаны по digest из сборочного Zot. Локально прошли 2 085 тестов Go и `go vet`. Предварительная проверка остановилась до установки. При добавлении v59 изменился SHA-256 программы проверки исторических подписей. В следующей ревизии обновлён пин этой программы после сравнения кода и проверки исходного архива `bc521284`. В профиле Envoy закреплён образ отключённой службы ограничения запросов.

### Чистый Kind с пакетом `7ff88ccb`

Исходники — `7ff88ccba92e912cdbd4e5c4ed17816514bd8d27`. SHA-256 файла `SHA256SUMS` пакета v58 равен `904a49a5ac40f1ebadfc2d4258b435ca1da59538e97a211450cedf9cc41cb472`. Команды и digest этой установки закреплены в коммите `f64294e51e0fa8d07617927d12f1668a410ab79c`.

В первом прогоне `iori-bao43-01a27eab` установлены 43 релиза, восемь проверок Helm завершились успешно. Перезагрузка хоста прервала сценарий worker. Docker назначил другие IP узлу API и сборочному реестру. У Pod PostgreSQL сменились IP при сохранении UID. Старые сетевые правила и адреса SQL не позволили подтвердить полное восстановление.

Для повторной установки выдан новый сертификат сборочного реестра на адрес моста `172.18.0.1`. Все одиннадцать образов прочитаны по закреплённым digest. В `iori-bao43b-01a27eab` 28 релизов установлены, установка `iori-kyverno` завершилась ошибкой. Deployment контроллера допуска создан 17 декабря 2026 года в 19:12:28 МСК и стал доступен в 19:22:40. Из 612 секунд 107 заняло ожидание загрузки локального образа, а загрузка `kyvernopre` вместе с очередью заняла 400 секунд. Через 600 секунд Helm получил `ProgressDeadlineExceeded`. Сценарии пользователя для этой установки не запускались.

Оба прогона оставляют приёмку открытой. В следующем профиле ограничена параллельная загрузка, закреплены адреса сборочного реестра и API и добавлена [проверка размещения при смене IP PostgreSQL](../product/production/postgresql-authority.md#смена-ip-без-смены-идентичности-в-одноузловом-kind).

### Чистый Kind с пакетом `bb1dead1`

17 декабря 2026 года. Ревизия `bb1dead195165598a278b06b06be03f904d0113e`, дерево `4703ad22939f1f0738311a168bfee92c8a82b5f1`. Перед созданием `iori-bao42-01a27eab` точные инструкции, включая digest и порядок команд, сохранены в локальной ветке Iori коммитом `b0528ea8c1158caed7cd522f62f7f115ea03cd60`. Для старта использован отдельный TLS-реестр `172.18.0.2:30555`. Лимит хоста `fs.inotify.max_user_instances` ранее был увеличен с 128 до 512. После создания узла выполнены только 43 опубликованные команды установки, затем приёмка.

* Все 43 релиза получили `deployed` и ревизию 1. Сверены все имена и пространства. Установленные манифесты и хуки Helm не содержат объектов Secret. В системных пространствах готовы 21 Deployment, 4 StatefulSet и 2 DaemonSet. Во время запуска отмечены временные ожидания томов и проверок готовности. Ручное изменение объектов не потребовалось.
* В `prt-iori` один Cluster CNPG, два готовых экземпляра, активный физический слот и одна синхронная реплика. `WALAdmission` активен. В обоих Pod API миграция работает в составе init-контейнеров и начальная загрузка Agent завершилась успешно. Для Kaname проверены отдельная БД, публикация модели, работа подписывающего Agent и JWKS по TLS.
* Прошли восемь тестов Helm. Пять тестов Kyverno взяты из исходного чарта, у OpenBao и Zot заменены только [тестовые Pod](#приёмка-чартов). Получены HTTP 200 для активного OpenBao и готовности Zot и 401 для анонимных запросов к каталогу и API реестра. Подтверждены оба Gateway, цепочки webhook Kyverno и Victoria, запись и чтение контрольных данных VictoriaMetrics и VictoriaLogs.
* Проверены 59 различных открытых ключей и 59 пар Certificate и Issuer. На 17 слушателях Iori по TLS 1.3 предъявлены точные выданные сертификаты. В [описи](kind-certificates.md) указаны все 33 удостоверения Iori, их роли и потребители.
* Две сборки с независимыми пустыми кешами Go совпали побайтно с архивом установленного комплекта. Файл `iori-components-linux-amd64-bb1dead1.tar.gz` содержит 297064407 байт, SHA-256 `24fa0a9d284134cb171faf512672c243a38a271c62942c04781b93dcc968c39f`. Совпали 491 контрольная сумма и 20 пар SPDX 2.3. Сверены генерация API и копия OpenAPI.

**Приёмка Pod admin.** Успешны `worker`, `web` и `promote`. Проверены привязки Secret и Config к версии, перенос того же digest во второе окружение, HTTP 200 на приватном порту, откат до исходного состояния с новой ревизией и аудит. В `catalog` прошёл цикл Secret. После обновления Config чтение вернуло четыре HTTP 503. В журнале proxy есть отказы `owner_acl / capability_missing`. Статус применения политики совпадал с журналом, но нужное разрешение ещё отсутствовало. Доступ остался закрыт.

**Дополнительные прогоны.** Внешняя проверка повтора операции в двух аккаунтах остановилась на первом развёртывании. Появился Namespace, а у приложения спустя восемь минут отсутствовал ServiceAccount. В метриках API Kubernetes зарегистрированы один HTTP 504 при создании ServiceAccount и один отказ webhook `native-create`. Без точной записи допуска успешное создание подтвердить нельзя. В `web-update` прошла первая выкладка. При ожидании второй оборвалось соединение с консолью, поэтому изменение и возврат HTTP-ответа не подтверждены.

**После перезагрузки хоста.** В 13:29 МСК узел сообщил `Rebooted`. При системном лимите 128 экземпляров inotify процесс kube-proxy остановился с `too many open files`, зафиксированы отказы `postStart` OpenBao. На первом снимке оставались готовы 6 из 21 Deployment платформы и ни один из пяти пользовательских. Все релизы сохранили `deployed`, все 59 публичных цепочек, имена, UID и ревизии Certificate совпали с первым снимком. Эти признаки сами по себе не подтверждают восстановление служб. Адрес узла прежнего сборочного реестра вышел за границы его сертификата. Для следующего испытания [новый реестр](../../deploy/kind-mvp/prerequisites/README.md#сборочный-реестр-на-отдельном-kind) подготовлен отдельно с проверкой IP.

### Чистый Kind с пакетом `bc521284`

17 декабря 2026 года. Исходники `bc521284f39296e5b19db46963e9dfec7020f747`, дерево `cd2184ed8a552fe1b3beba48fcbc538a8b57350e`. До создания кластера в локальной ветке закреплены [команды установки](#последовательность-установки) коммитом `8cc031689b3ce2c8f248303f595bcd7e5bf17b3b`. Использован доступный до установки TLS-реестр `172.18.0.2:30555`. На хосте с несколькими Kind заранее поднят предел `fs.inotify.max_user_instances` со 128 до 512. Это наблюдение о хосте. Минимум для одного кластера не измерялся.

**Установка.** Все 43 релиза установлены с первой ревизией. В манифестах Helm и хуках нет объектов Secret. В системных пространствах имён готовы 21 Deployment, четыре StatefulSet и два DaemonSet. У обоих Pod API завершились init-контейнеры миграции. Три клиента OAuth зарегистрированы с отдельными квитанциями. У Iori один CNPG Cluster с первичной БД и синхронной репликой, активным физическим слотом и допуском WALAdmission. Проверены идентификаторы образов 55 служебных контейнеров.

**Интеграции.** Успешны пять исходных тестов Kyverno и три [адаптированных теста](#приёмка-чартов) OpenBao и Zot. Запрет анонимного чтения Zot сохранён. Подтверждены два Gateway со статусом Programmed, JWKS, десять webhook Kyverno, webhook Victoria и запись с последующим чтением в VictoriaMetrics и VictoriaLogs. В [описи сертификатов](kind-certificates.md) проверены 59 Certificate и 59 Issuer. В `prt-iori` работают 30 удостоверений и ещё три используются при инициализации. Сверены 17 слушателей TLS 1.3, пройдены шесть отрицательных проверок.

**Сценарии в `iori-admin-0`.** Все четыре сценария из пакета пройдены на том же стенде. Пользователи зарегистрированы с подтверждением почты, MFA и входом CLI через OAuth с PKCE.

| Сценарий | Результат и повторы |
|---|---|
| `worker` | Подписанный образ в Zot, допуск Kyverno, готовая первая ревизия. Вторая получила Secret и Config версии 1 после публикации версии 2. Значения и тома Secret отсутствуют в Pod. Проверены обе привязки, отзыв обоих разрешений, откат третьей ревизией и аудит. |
| `web` | Готовая нагрузка ответила HTTP 200 через приватный порт 8080. Внешний HTTPS не проверен. |
| `promote` | После 503 от проверки WAL одна операция продолжена по сохранённому намерению. В обоих окружениях готова первая ревизия с одним digest. Исходное окружение не изменилось. |
| `catalog` | Проверены историческая версия Secret, текущая версия Config, удаление и аудит. Чтение Config v2 трижды получило 503 с причиной `capability_missing`, затем прошло после пауз в 2, 5 и 10 секунд. |

Дополнительная проверка `tests/accept-account-replay41.py` входит только в архив результатов. Два новых пользователя воспроизвели вход, развёртывание и возобновление операции с той же квитанцией. Повторный запуск под новым идентификатором вернул `already_current` без второй ревизии. Оба владельца читали свои статус и аудит. Для чужих данных все четыре запроса получили 404 `TARGET_NOT_FOUND`. Один раз повторена проверка декларации. В итоге у шести пользователей готовы шесть выкладок в пяти аккаунтах с нагрузками. У всех шести совпали digest запущенных образов. Восемь срабатываний политики подтверждены сводным счётчиком Kyverno. Отдельных PolicyReport по UID нет.

**Устойчивость.** После четырёх основных сценариев контроллер ACL потерял готовность на 45 секунд. При запуске шестой нагрузки контейнер `iori-delivery` перезапустился трижды. Подтверждение ACL не всегда укладывалось в 15 секунд. При последовательной замене Pod OpenBao, Kaname, обеих реплик API и Envoy готовность ACL также временно пропадала. OpenBao автоматически распечатался. Сохранены исходные квитанции, CA, JWKS, 59 публичных цепочек и состояние шести выкладок. Повторный снимок подтвердил готовность всех релизов и нагрузок. Длительный прогон и отказ хоста не проверялись.

**Дополнительная проверка седьмой выкладки.** После завершения четырёх сценариев и проверки двух аккаунтов запущен отдельный сценарий обновления web. Первый клиент остановился на разборе повторного подтверждения регистрации. С обработчиком подтверждения новый пользователь получил в точности те же квитанции регистрации и назначения. До первой выкладки проверены пустая история и отсутствие декларации. Подписанный образ импортирован, первая ревизия принята. За восемь минут она не стала готовой. При повторной проверке в 12:26 МСК Pod оставался в Pending после семи перезапусков `iori-delivery`. До изменения ответа и отката дело не дошло. Все 43 релиза оставались на ревизии 1. В протоколе proxy зафиксированы исчерпание 15 секунд на заключительной проверке проекции и остаток общего бюджета. Успех четырёх основных сценариев не закрывает этот отказ.

В последнем снимке около 12:31 МСК из семи выкладок готовы шесть. У седьмой зафиксировано восемь перезапусков доставки. Отдельное неподписанное дополнение `iori-bc521284-addendum.tar.gz` имеет SHA-256 `2731400a08de96200fd4d3db1f999fe5239906b307bc2899f8bd8c6daaf3f0a4`. В нём сохранены исходный клиент дополнительного сценария, оба результата и сопоставление 12 ранее пропущенных тестов. Для трёх тестов владельцев общий прогон в K3s не завершился успешно.

**Проверяемые материалы.** Четыре локальные сборки v58, включая две с пустыми кешами Go, дали побайтно одинаковый архив. Сверены 491 контрольная сумма, 20 пар SPDX 2.3 и результат генерации API. Формат подписей и границы доверия заданы в [инструкции выпуска](platform.md). После фиксации исходного протокола локальный сборщик подписал точный сжатый архив, индекс и 20 аттестаций SLSA. В исходном протоколе сохранился статус до подписания. Подписи проверены Cosign и OpenSSL. Для этого архива нет аттестаций независимого доверенного сборщика и подписи владельца. Подпись прикладного образа в тесте `worker` не удостоверяет пакет Iori.

| Файл | SHA-256 |
|---|---|
| `iori-components-linux-amd64-bc521284.tar.gz` | `3ba6a902416e26b795b4a575427baf99ee3ddb5dafd092c7a23747b074773ec5` |
| `iori-bc521284-local-signed.tar` с неизменённым сжатым архивом и открытыми материалами подписи | `b5cd45d2171947d99cdcce4ab3bba967c80ab3a814bc9f61d202e598705ebc2c` |
| `iori-bc521284-local-signatures.tar.gz` с открытыми материалами подписи без двоичного пакета | `0df4f1b289c60406a4eaf1d5c4677023d277b1c7b7105af1c4e816656d400f88` |
| `iori-bc521284.bundle` с историей по коммит инструкции | `9e8a67e263b092bca2830b9e9c0353e85a22a0a32c8dfe14bb2d5b9196faa88a` |
| `iori-bc521284-evidence.tar.gz` с 130 файлами, включая контрольные суммы, опись, SPDX и протоколы | `be29a805f7bceccca17591b8d10f665b74bd4ac59e2293f8adeafbde913405d9` |

[Порядок полной офлайн-проверки](../product/production/release-checklist.md) связывает открытые материалы подписи с архивом и исходным протоколом приёмки. Для 12 условных тестов из исходного архива отдельные результаты приведены в [плане приёмки](../product/production/quality.md#условные-тесты-bc521284). Открытые пользовательские возможности перечислены в [§7](../product/production/implementation.md#7-целевая-поставка-iori).

### Чистый Kind с пакетом `25e7b720`

Коммит `88b8348817c656c5a4eb0cdf75ebdbe2559d8ba3` закрепил 43 команды на исходниках `25e7b72036b0bc87ea74cc9ef92d1fdc1e122a46`, дерево `31b990041c58f1d397d5e1da055d2722396d1713`. На новом Kind все 43 релиза установились с первой ревизией. Установлены 21 Deployment, четыре StatefulSet и два DaemonSet. Все готовы. В манифестах и хуках Helm не обнаружено объектов Secret. Сертификаты и общедоступные квитанции проверялись отдельно. Новый порядок дал три разных OAuth-клиента, три полные квитанции и ноль неудачных Pod регистрации. Оба Pod API запустили мигратор в initContainers. В единственном Cluster Iori работали primary и одна физическая синхронная реплика, `WALAdmission` активен.

Прошли пять тестов Kyverno и три теста из закреплённых копий OpenBao и Zot. Проверены 59 сертификатов, 59 Issuer, 59 разных открытых ключей, шесть отрицательных проверок PKI и 17 TLS-слушателей Iori. 57 сертификатов ведут к общему корню OpenBao. Два обслуживают его первоначальный запуск. Список 33 сертификатов Iori и их потребителей совпал с `e8c32fcc`. Проверены JWKS Kaname, вебхуки Victoria и Kyverno, оба системных Gateway, запись и обратное чтение тестовых данных VictoriaMetrics и VictoriaLogs. У 55 контейнеров, использовавших закреплённые образы из загрузочного реестра, совпали ссылки и фактические imageID.

**Приёмка пользователей не прошла.** Сценарий `catalog` завершился, включая исторический Secret, текущий Config, отзыв, удаление и аудит. При чтении Config v2 дважды получен 503 с причиной `capability_missing`. Третья попытка успешна. Сценарий `promote` подтвердил две готовые выкладки, совпадение деклараций и неизменность источника. Для одного Pod доставка потребовала перезапуска init-контейнера.

В `worker` готова первая ревизия. Проверка ссылок Secret и Config перед второй остановилась на `spec validate`. В тот же момент два подтверждения ссылок исчерпали срок на этапе `api_projection`, владелец ACL зафиксировал `journal_unavailable`. В `web` во время первой валидации API зарегистрировал недоступность `wal_authority`. В обоих случаях старая приёмка сообщила лишь об отсутствии ожидаемого JSON. Она не сохранила точный ответ консоли. Отставание реплики этими журналами не доказано. Дополнительная проверка двух аккаунтов подтвердила пустую историю после назначения у первого и остановилась на импорте образа. Эти результаты не подтверждают изоляцию аккаунтов.

При последовательной замене Pod OpenBao, Kaname, обеих реплик API и Envoy не изменились хранилище, объект с долями Shamir, общая CA, квитанции первого запуска, JWKS и 59 открытых цепочек. OpenBao восстановился автоматически. Первая общая проверка после рестарта обнаружила неготовый ACL-контроллер. Следующая подтвердила восстановление всех нагрузок, 43 релиза и все сертификаты без изменения настроек.

Две сборки с прогретыми кешами и две из раздельных пустых кешей Go дали одинаковый архив v58. SHA-256 `iori-components-linux-amd64-25e7b720.tar.gz` равен `271ee4c3a905d29a6644e2c44ebf4e1d977aa3ff87c98afe8f6925e444e1833d`. Совпали 491 запись SHA256SUMS и 20 пар SPDX 2.3. В двух режимах Go прошли по 2039 тестов в 103 пакетах. В отдельной PostgreSQL прошли все 134 целевых теста без пропусков. После сверки дополнительных прогонов остались 12 условных тестов для отдельных установочных профилей и удостоверений. Подпись выпуска и допуск v1 отсутствуют.

### Чистый Kind с пакетом `f702a9da`

На ревизии `f702a9dadc995f9e7efb334d1ced095e7bd11a73`, дерево `26259de112ff865533953bba21e5f7122a7d99ad`, установлено 42 из 43 релизов. Коммит `1db292371b100bb63b01b67f45c12d691f16f11c` в локальной ветке Iori закрепил инструкцию до старта Kind. У Iori оба экземпляра базы были готовы. Kaname и его база работали. Все 59 Certificate и 59 Issuer имели статус Ready. Последний релиз Iori не стал готов. Приёмка через Pod admin и тесты Helm для этого пакета не начаты.

Установочные Job клиентов `registration` и `vault` сохранили полные неизменяемые квитанции. У `primary` после трёх попыток осталось одно поле `attempt`. Без подтверждённого клиента API и admin остались закрыты. [Разбор](../product/production/reviews.md#подготовка-oauth-на-f702a9da) описывает порядок действий и границу допустимого повтора.

У двух сборок пакета v58 совпали 491 запись контрольных сумм, архив и 20 документов SPDX. SHA-256 архива `iori-components-linux-amd64-f702a9da.tar.gz` равен `4652ccf23ea0403b9704f9fcd22ca318397420aa3b546f809ff50dd97b837fd8`, SHA-256 файла `SHA256SUMS` равен `674b5fd07da03d68900136c0607327d6d4d6d2a1d986b7c997d48e6c99c9ba74`. Генерация API и сверка 35 RPC прошли. В коротком прогоне Go с детектором гонок прошли 2 035 тестов и 9 548 вложенных проверок. В этом прогоне пропущены 133 теста и три вложенных проверки. Отдельно прошли 134 теста с PostgreSQL, включая отказ при неверной подписи Effect и сигнал после подтверждения WAL. Проверить новое чтение Config через Pod admin на этой ревизии не удалось. Выпуск не подписан.

### Чистый Kind с пакетом `e8c32fcc`

17 декабря 2026 года проверена ревизия `e8c32fcc11676ea8c57cbce5ac5d07a19256b799`, дерево `4f09ba795da314eb158d6bacea63deaf3a9c49b0`. Инструкция с 43 командами и закреплёнными образами опубликована в локальной ветке Iori коммитом `ae3e8033614deffa44ee81cb9f4cd6f6390d6634` перед созданием Kind. В двух сборках пакета v58 совпали 491 запись контрольных сумм, архив и 20 документов SPDX 2.3. Подписи выпуска отсутствуют.

| Файл | SHA-256 |
|---|---|
| `iori-components-linux-amd64-e8c32fcc.tar.gz` | `405364715f9429fc6d2fb84ebd7fe81cf9bd8ab467aa9c6e6029cc5aa6fd94ce` |
| `SHA256SUMS` | `155bfe85d09dad4d6ddd61eb9d38a08b83e292b53e2abf88a933c5cd8693cdae` |
| `release.json` | `82cf0c2736c3e596c1b7894aa62bbde5cb92d2256b68cc58c619662a3900740b` |

Все 43 релиза установлены с первой ревизией. Готовы 21 Deployment, четыре StatefulSet и два DaemonSet платформы. В манифестах и хуках Helm тела Secret отсутствуют. У Iori один Cluster с двумя готовыми экземплярами PostgreSQL, синхронной репликацией и активным WALAdmission. В обоих Pod API запустился мигратор. Подтверждены JWKS Kaname, два Gateway, приём и чтение синтетической метрики и строки журнала в Victoria, 59 сертификатов и 59 Issuer. [Проверка TLS](kind-certificates.md) сверила 17 подключений к API и proxy.

Прошли 8 из 8 тестов Helm. Пять тестов Kyverno исходные. [Сверка архивов](../../scripts/build-kind-hook-charts.py) допускает замену только трёх тестовых Pod в копиях OpenBao и Zot. OpenBao подтвердил инициализацию и снятие блокировки через TLS. Zot отказал в анонимном чтении и вернул нужный манифест по digest учётной записи теста. У каждого из трёх Pod проверены фактически запущенный образ и успешное завершение.

Через Pod admin прошли worker, web и promote. В worker оба чтения закреплённых версий прошли, после отзыва двух прав готова ревизия 3 без привязок. Проверены приватный HTTP-ответ и две выкладки в разных окружениях. Сценарий catalog остановился на чтении текущей версии Config после обновления. В [разборе](../product/production/reviews.md#каталог-config-и-доставки-worker-на-e8c32fcc) указаны границы диагноза и изменение уведомлений.

Короткий прогон Go с детектором гонок подтвердил 2 031 тест и 9 533 вложенные проверки. 133 теста и три вложенные проверки потребовали дополнительных условий. Пройдены 431 проверка Python в основном прогоне, 159 в дополнительном, три отдельных теста с etcd и Vault Community, а также проверки генерации protobuf и OpenAPI. Из 134 дополнительных тестов с PostgreSQL прошли 133, в проверке чужой подписи Effect не хватило полномочий отправителя в тестовой модели. Успех исправленной модели в другой сборке не засчитан этой ревизии. Приёмка не пройдена.

### Чистый Kind с пакетом `649c141f`

17 декабря 2026 года на одноузловом Kind 1.36.1 проверена ревизия `649c141ffa280e39ec186dbcdeeffe444cfd23ca`, дерево `6dcff4753e500f6404383da08ee7e42654212ea9`. Порядок 43 команд установки, архивы, значения и digest закреплены до создания кластера в локальном коммите `209fba789b5e91000cd5b36a42b4441ba62d51c9`. Две обычные и две сборки с пустыми кешами Go совпали по 485 записям `SHA256SUMS` и архиву. Совпали 20 документов SPDX. В пакете v57 находятся 20 компонентов, 32 миграции и 19 контрактов. Генерация интерфейсов проверена на этой ревизии.

| Артефакт | SHA-256 |
|---|---|
| `iori-components-linux-amd64-649c141f.tar.gz` | `920ab0aeda2e32dbd8eb2df662d9497b60f3fe04f7bb484dc5d3a2eea02f798f` |
| `SHA256SUMS` | `087ffc5d0a349ee9ce60fc04043337339fd0f6b88391af54c2385e10ff2bb579` |
| `release.json` | `07a2227d41b323d96114c9bf57bf0057988e570589884ca76ec30e4e91633269` |

Все 43 релиза достигли `deployed` на первой ревизии. Готовы 21 Deployment, четыре StatefulSet, два DaemonSet, 59 Certificate и 59 Issuer. Для Iori проверены один Cluster CNPG с двумя готовыми экземплярами, синхронная репликация, допуск WAL и миграция в Pod API. По [описи сертификатов](kind-certificates.md) проверены получатели всех 33 ключей Iori и совпадение сертификатов на 17 слушателях API и proxy. В манифестах релизов и хуков нет Secret. Выполнены запись и чтение пробных данных VictoriaMetrics и VictoriaLogs.

Прошли пять из восьми исходных Helm-тестов. Подтверждены активное состояние OpenBao и ответ Zot `401` на анонимный запрос каталога. Тест OpenBao не смог подключиться по сети. Проверки Zot ожидали другое поведение закрытого реестра. Эти три теста остаются неуспешными для данного пакета.

Приёмка через Pod `admin` не пройдена. Веб-сценарий завершился проверкой HTTP-ответа и аудита. Сценарий promote подтвердил две готовые выкладки с одинаковым содержимым в разных окружениях, неизменность источника и аудит в обоих окружениях. В сценарии worker начальная версия работала, вторая не стала готовой за восемь минут. Два одновременных защищённых чтения исчерпали время наблюдения и подтверждения. Регистрация Secret в новом окружении, выдача права, чтение закреплённой версии и отзыв прошли. Удаление остановилось после двух HTTP 503 на стадии проверки применённых прав. Кандидат не подписан, допуск v1 не выдан.

### Чистый Kind с пакетом `e73afc40`

17 декабря 2026 года на новом одноузловом Kind установлена ревизия `e73afc4035915d1941c457cab70061e43d4e4a72`, дерево `1604da1778c16e69d1378f17e015310cdb196974`. Порядок установки, значения и digest закреплены до запуска в локальной ветке Iori редакцией `5b56c1e4ce4679be5a4766c0c24cb10327898530`. Все 43 релиза имеют статус `deployed` и ревизию 1. Проверены порядок и namespace каждого релиза. В установленных манифестах и хуках нет объектов Secret. Хуки могут ссылаться на уже выпущенные Secret.

Две сборки из этого Git-объекта и две контрольные сборки с разными пустыми кешами Go совпали по 485 записям `SHA256SUMS` и архивам. В пакете v57 находятся 20 компонентов, 32 миграции и 19 контрактов. Для двух сборок изготовлены и сверены по 20 файлов SPDX 2.3 с привязкой к компонентам.

| Артефакт | SHA-256 |
|---|---|
| Архив Linux amd64, 296843883 байта | `00bafa7f7409d08e6d7e3aff0a9d94f2c1146c8aa428706011f80c54ca58a262` |
| `release.json` | `3e98485b97bfa947d434a539fefb5c9f8650395d7520e3cbdb2d86ca5e9c269d` |
| `contracts/iori.pb` | `97eb9af29da466c4275c4bf583f1458a6a6dad2bbbf01ac954e06c95a1916504` |
| `contracts/kaname-registration.pb` | `14ddbbb3164d53b9ec709c733ec80930f5db466c269cec2895105ba2f279f8e7` |
| `contracts/openapi-v1.yaml` | `9953c6dae7c7833de853cc055bccdda77c90dd0f7365174cc1111306f8b4b798` |
| `contracts/image-import-openapi.yaml` | `0863db17243edd0df8fd13d3af08481dd13c4aec5ad16d4b49a500642b599038` |

Сверены 35 RPC из строк V03–V37, из них 30 с публичным HTTP и пять внутренних. Проверены 17 ответов операций изменения, а также пять отдельных HTTP-операций метрик и журналов. Прошли повторная генерация API, go vet и тесты 103 пакетов Go в двух режимах, включая `-race -short`. В основных проверках Helm и поставки выполнено 426 тестов Python, дополнительно 132 теста приёмки и конфигурации, 8 проверок публикации и 12 проверок Kaname. Восемь браузерных тестов прошли. Проверены правила Vector 0.63.0 в изолированной сети, две сборки Kaname и соответствие их файлов повторной сборке из закреплённого дерева.

Локально прошли 59 тестов CLI и API с контролем пропусков, тест установленного исполняемого файла API и тест запуска контроллера. Пять интеграционных проверок PostgreSQL 18.6 и OpenBao дополнены независимым тестом объединённого чтения допуска и намерения. Отказ подтверждения WAL не возвращает данные ни для найденной записи, ни при отсутствии допуска или намерения. Этот дополнительный тест подключён в режиме `go test -overlay` только в проверочной сборке.

| Область | Наблюдение |
|---|---|
| [Сертификаты и их получатели](kind-certificates.md) | 59 из 59 Certificate и 59 из 59 Issuer готовы. В Iori 33 пары с совпадающими именами Certificate и Secret. Все 17 соединений с API и proxy подтвердили серверный сертификат и TLS 1.3. |
| PostgreSQL | Один Cluster Iori, два готовых экземпляра, одна синхронная физическая реплика. Активен WALAdmission. В обоих Pod API работает init-контейнер `iori-migrate`. |
| OpenBao и Kaname | Сервер активен и распечатан. Kaname отдаёт JWKS по HTTPS. Agent использует выделенную аудиторию и сокет в памяти. |
| Gateway и Victoria | Оба Gateway запрограммированы. Вебхук Victoria проверен на 27 правилах. Тестовые метрика и запись журнала прочитаны после записи. |
| Kyverno и Zot | У двух вебхуков Kyverno проверены 10 привязок CA. Подписанный OCI-образ опубликован в Zot и запущен. На запрос готовности получен HTTP 200, на анонимные запросы к `/v2/` и `/v2/_catalog` получены HTTP 401 и требование Bearer. |
| Worker | Новый пользователь прошёл регистрацию, почту, TOTP, авторизацию в трёх порталах с PKCE, подтверждение адреса приложения и назначение среды. На второй ревизии приложение получило версии 1 Secret и Config при наличии версий 2. Оба init-контейнера завершились без повторов. Отзыв обеих выдач, откат на третью ревизию и проверка аудита прошли. |
| Время Guard | Два наблюдения заняли 13,77 и 14,01 с из 15. От выдачи одноразового идентификатора до ответа прошло 173 и 62 мс из 3 с. Это два измерения, без оценки процентилей. |
| Web | Приложение второго пользователя ответило HTTP 200 с ожидаемым телом на закрытом порту 8080. Публичный маршрут этим не проверяется. |
| Перенос | Третий пользователь через Pod admin проверил ревизию и историю, дождался готовности исходного приложения и перенёс его в другую среду. В двух окружениях подтвердились готовность и тот же digest. Ревизия источника сохранилась. В каждом из двух окружений `iori-delivery` перезапустился один раз. Дважды исчерпан внутренний срок 15 с. При заключительной сверке назначения у запроса оставалось 18,85 с, при заключительной сверке проекции оставалось 28,55 с. |
| Повторный запуск | По очереди заменены Pod OpenBao, Kaname, обеих реплик API и Envoy Gateway. Сервер OpenBao снял блокировку автоматически. Сохранились PVC, объект Secret с долями Shamir и десять неизменяемых объектов первого запуска, включая этот Secret. Совпали открытые ключи JWKS Kaname, идентификаторы, ревизии и открытые цепочки всех 59 сертификатов. Допуск WALAdmission активен. В системных пространствах имён готовы 21 Deployment, 4 StatefulSet и 2 DaemonSet. Все 43 релиза остались на первой ревизии. |

**Дополнительный сценарий каталога.** После прохождения трёх сценариев пакета четвёртый пользователь создал worker и получил квитанцию создания Secret. На шаге `secret confirm-registration` консоль не вернула ожидаемый JSON. В этот период журнал API содержит истечение срока на стадии `api_registration`. По этой записи нельзя установить точный ответ CLI. После повторного запуска пятый пользователь также получил квитанцию создания Secret, но подтверждение регистрации снова не вернуло ожидаемый JSON. При явном ответе `503 DEPENDENCY_UNAVAILABLE` проверка могла повторить подтверждение той же операции создания. Такой ответ на этом шаге не был распознан. Оба прогона сохранены как неуспешные.

При запуске worker в пятом проекте контейнер `iori-delivery` достиг готовности после трёх повторов. Во всех трёх попытках истёк внутренний срок 15 с. Один раз это произошло на заключительной проверке проекции, дважды на проверке назначения. После этого на стенде было шесть готовых Deployment в пяти пользовательских пространствах имён. Выборка не устанавливает причину роста времени проверки.

В отдельной проверке каталога до первой выкладки шестой пользователь получил HTTP 500 на регистрации приложения. Повтор с тем же журналом резервирования также завершился HTTP 500. На момент каждого из двух отказов подтверждения Secret и двух отказов регистрации приложения PostgreSQL Kaname записал SQLSTATE `42501` в `kaname._authority_child_grant_hold_v1` с сообщением `child Grant carrier and subject census omitted`. Время событий в UTC — 04:36:12, 04:47:50, 04:49:26 и 04:49:29. Сообщение соответствует строке 61662 миграции `20261130153500_registry_delivery.sql` в исходном дереве Kaname. Функция требует проверить владельца и получателей каждой привязки из полного списка связей объекта. Эти четыре отказа не дают принять кандидат.

**Штатные тесты чартов прошли частично.** У Kyverno успешны пять из пяти тестов. В тесте OpenBao за три минуты истёк срок соединения. Pod не имеет метки, разрешённой в `openbao-iori-ingress`. Штатный тест наследует серверные подключения томов, в том числе `openbao-tls`, и не задаёт отдельное доверие к рабочему CA. Оба теста Zot завершились ошибкой. При пустом `authHeader` каждый ожидает успеха анонимного запроса каталога. В [профиле с Kubernetes JWT](../../deploy/kind-mvp/prerequisites/zot-workload-identity.yaml) установлен `disableAnonymousCatalog: true`. Открывать каталог и закладывать Basic в Helm нельзя. Эти три отказа остаются в результате приёмки.

В ходе обновления данных видны временные отказы сверки ACL с последующим повтором. Сценарий завершился с подтверждением записи и чтением закреплённых версий. Совпадение причин HTTP 500 на `89abbab7` и на этом кандидате не установлено.

Независимая [проверка открытых сертификатов и HTTPS](../../scripts/verify-kind-pki.py) поставляется с протоколом этой ревизии. Из корня протокола или ветки отчёта при выбранном контексте Kind запустите её с Python 3.11+ и `cryptography` 46.0.5. Она читает только публичные Certificate, Issuer, CertificateRequest и ConfigMap с CA, открывает временные локальные соединения с двумя сервисами и проверяет ответы. На копиях публичных записей подтверждён отказ для шести искажений, включая смену получателя, роли, URI, DNS, CN и дублирование текущего запроса.

```sh
python3 -IB scripts/verify-kind-pki.py --context kind-iori-bao36-01a27eab
```

**Уточнение к README внутри зафиксированного пакета.** Для WAL в этом профиле используется `tls-iori-proxy-server` и доверие `proxy-client.ca.crt`. Упомянутый ранее `tls-wal-owner` не выпускается. Четыре имени клиентов PostgreSQL в README Kaname обозначают выходные Secret. Точные имена Certificate и их назначения приведены в таблице получателей. В этом профиле оба сервиса доставки используют `tls-iori-proxy-server`. Прокси получает отдельный ключ подписи из `tls-iori-proxy-delivery-signer`. Материалы TLS и закрытые ключи в values не передаются. В редакции отчёта уточнены [инструкция Iori](../../deploy/iori/README.md#нативная-доставка-значений-в-pod) и [инструкция Kaname](../../deploy/kind-mvp/prerequisites/kaname/README.md#postgresql-в-kind).

До production остаются [приёмка пользовательских маршрутов и интеграций](../product/production/implementation.md#7-целевая-поставка-iori), проверка отказоустойчивости и [план качества](../product/production/quality.md). Для [проверки подписи выпуска](platform.md#проверить-подписанные-материалы-выпуска) требуются утверждённая политика, 20 аттестаций сборщика и отдельно подписанный индекс владельца релиза. В протоколе нет такого утверждения.

### Чистый Kind с пакетом `89abbab7`

17 декабря 2026 года установлен пакет `89abbab729a2b6531a94b9f36323ce81f59b96fe` из дерева `ef213a04371e1058ca074af405027315b00c9dce`. Последовательность установок сохранена до запуска в редакции `4c06e57456fe2388aaed7f04a969b6d77a5d5428`. Два архива из одного дерева совпали, SHA-256 равен `1cdcf725664bbbb7f136d83695552c6e3338986f56ee9157f1321f7a4597a0b0`. Совпали 485 файлов и два набора из 20 описаний SPDX. В манифестах и хуках всех 43 релизов нет объектов Secret. Все релизы получили статус deployed с первой ревизией. Подтверждены 60 Certificate и 60 Issuer, включая 33 сертификата Iori и 17 соединений TLS с API и proxy.

**Пользовательская приёмка прервалась.** После успешного запуска worker и обновления Secret запрос обновления Config до версии 2 исчерпал шесть попыток с HTTP 503. В журнале есть отказы проверки ACL и истечение общего срока при повторной проверке проекции. Приватное приложение web отдельно ответило HTTP 200, проверка аудита прошла. При переносе worker в другое окружение проверка статуса исчерпала восемь минут. Были отменены заключительные проверки проекции и назначения. В дополнительной попытке проверки каталога новый пользователь получил HTTP 500 при регистрации приложения в Kaname. Причина 500 по имеющимся данным не установлена. Эти результаты не дают основания принять стенд.

В следующем кандидате участники обмена сохраняют раздельные права. Чтение области пользователя и исходного намерения объединено в одной транзакции под контролем WAL. Перед подписью владелец повторно сверяет права и подтверждает прежнюю ревизию и дайджест политики. В одной проверке приложения выбранное окружение и остальные окружения проверяются параллельно. Пользовательский запрос ограничен прежними тремя секундами.

### Чистый Kind с пакетом `0a8926d0`

17 декабря 2026 года две сборки из дерева `968cb2e6d83277ea55a7547386e44f16127e5ec4` совпали по всем 485 файлам. Упаковка по правилам CI дала два побайтно одинаковых архива v57. В каждом 20 компонентов, 19 контрактов и 32 SQL-миграции. Для каждого компонента дважды сформирован одинаковый SPDX 2.3. Имена и хеши описанных компонентов проверены по `release.json`.

| Артефакт | SHA-256 |
|---|---|
| Архив компонентов Linux amd64 | `99301ba0f2d2b34c1529249cfc6847ff97dbb5b594c5ca00125c28e3442d11bf` |
| `release.json` | `d7832138d923664d3e811d7512e01a0f7894c827e20b2b58a6b857688c818642` |
| `contracts/iori.pb` | `97eb9af29da466c4275c4bf583f1458a6a6dad2bbbf01ac954e06c95a1916504` |
| `contracts/kaname-registration.pb` | `14ddbbb3164d53b9ec709c733ec80930f5db466c269cec2895105ba2f279f8e7` |
| `contracts/openapi-v1.yaml` | `9953c6dae7c7833de853cc055bccdda77c90dd0f7365174cc1111306f8b4b798` |
| `contracts/image-import-openapi.yaml` | `0863db17243edd0df8fd13d3af08481dd13c4aec5ad16d4b49a500642b599038` |

В дескрипторе Iori сверены 30 публичных привязок HTTP и пять приватных RPC с разрешениями Kaname и строками V03–V37. Проверены 17 ответов операций изменения. Пять HTTP-запросов метрик и журналов описаны отдельно от RPC. Проверка контракта не подтверждает включение конкретного источника на площадке.

| Проверка | Результат на этом пакете |
|---|---|
| Установка | 43 из 43 релизов в состоянии `deployed`. В манифестах и хуках Helm нет объектов Secret. |
| [Сертификаты](iori-0a8926d0-certificates.md) | 60 готовых Certificate и 60 Issuer. Проверены фактические назначения по подписанным сертификатам, цепочки доверия и 17 соединений TLS 1.3 с API и proxy. В `prt-iori` 33 сертификата, у всех есть потребители. |
| Данные | Один Cluster Iori, два экземпляра, одна синхронная физическая реплика, активный WALAdmission. В обоих Pod API миграция выполняется в init-контейнере. CNPG принимает удостоверения приложений по сертификату. |
| Интеграции | Публичный и внутренний Gateway запрограммированы. Проверен TLS служб OpenBao, Zot и webhook CNPG, Kyverno и Victoria. У Victoria сверены 27 правил допуска. Прочитаны записанные тестовые метрика и событие лога. |
| Пользователь | Успешно выполнен упакованный `accept_openbao_kind.py`. Синтетический пользователь через `iori-admin-0` прошёл регистрацию, почту, TOTP и три OAuth-входа с PKCE. Он получил свой Project, выдал права, создал приложение и окружение, зарегистрировал их в Kaname и выполнил назначение. |
| Выкладка | Подписанный импорт Alpine из реестра в Zot. Kyverno принял образ. Первая ревизия worker стала готовой. Вторая получила из OpenBao версию 1 Secret и Config при наличии версий 2. Оба процесса init завершились без перезапусков, прикладной контейнер подтвердил получение закреплённых версий. После отзыва двух выдач откат создал готовую ревизию 3 без привязок и без дополнительных чтений. |
| Время чтения | Два независимых наблюдения Guard заняли 11,95 и 11,81 с. От выдачи одноразового идентификатора до ответа прошли 101 и 91 мс соответственно при лимите 3 с. Это два измерения одного прогона. |
| Повторный запуск | После замены Pod OpenBao, Kaname, обеих реплик API и Envoy сохранились исходный том, объект с долями Shamir, CA, квитанции начальной настройки и набор открытых ключей Kaname. |
| Регрессия | Прошли тесты 103 Go-пакетов, проверка 23 пакетов с детектором гонок, 431 основная и 88 дополнительных проверок Python, восемь тестов JavaScript. Отдельно выполнены пять проверок с PostgreSQL и OpenBao и 59 проверок CLI, API и хранилища. Наборы пересекаются. |

**Дополнительные прогоны на том же стенде после перезапуска.** Через Pod admin выполнены два самостоятельных сценария с новыми пользователями. Для `web` проверены готовность Pod и HTTP 200 с ожидаемым телом по закрытому порту 8080 через loopback. Публичный маршрут приложения в этом сценарии отсутствует. Для второго окружения проверены квитанция резерва, каталог приложения и двух окружений, история, отпечаток компонента и `status --watch`. Команда `promote` перенесла готовую ревизию worker. Обе выкладки стали готовы, дайджесты спецификаций совпали, исходная ревизия сохранилась. Эти дополнительные проверки выполнены отдельно от сценария в архиве.

В двух более ранних дополнительных прогонах команда регистрации не вернула ожидаемую квитанцию. В одном случае получен явный ответ CLI о неизвестном исходе операции. В успешном прогоне обе регистрации подтвердились при первом вызове `resume` для каждого резерва. Восстановление такой операции после потери ответа в живом стенде требует отдельной проверки.

**Граница результата.** Тест прошёл на одноузловом Kind. Сборка из Git, внешний маршрут для приложения, прикладной PostgreSQL, запуск Job, пользовательские журналы, отказоустойчивость и 24-часовая выдержка на HA-площадке требуют отдельных подтверждений. Дайджесты исходных образов Kaname, контроллера Envoy и инструментов публикации заданы выше. Эти образы доставляются через начальный TLS-реестр отдельно от 20 компонентов Iori. Подпись образа приложения не удостоверяет архив компонентов. Для выпуска нужен [проверенный комплект свидетельств](platform.md) от утверждённого сборщика и владельца выпуска.

### Предыдущие попытки

Пакет `7de359cd` воспроизвёлся дважды по 485 файлам. SHA-256 списка `SHA256SUMS` равен `968f3ef6719fd620feb89fbb8c73178925852c19eda14be64f598d1a3a7fa9c5`. Чистый Kind принял все 43 релиза. В манифестах релизов и хуках нет Secret. В девяти пространствах имён проверены 60 готовых сертификатов и соответствие имён фактическим назначениям X.509. В `prt-iori` осталось 33 сертификата из исходных 74. Для 17 слушателей API и proxy проверены TLS 1.3, предъявленные сертификаты и идентичность служб. Проверены 27 правил webhook Victoria, доступность CNPG и WALAdmission, запись и чтение метрик и логов. После перезапуска OpenBao, Kaname, обеих реплик API и Envoy сохранились хранилище, доли Shamir, CA, публичные ключи Kaname и подтверждения первого запуска.

**Приёмка `7de359cd` не пройдена.** Из Pod `admin` пользователь прошёл регистрацию, проверку почты, TOTP, три входа PKCE и запуск первой ревизии worker с подписанным образом. Проверены выдача доступа к Secret и Config, запись версий 2 и принятие декларации с закреплёнными версиями 1. Во второй ревизии проверка Guard не уложилась в срок подписи чтения. При повторном запуске init Kaname отклонил уже использованное удостоверение Pod. Через восемь минут приёмка завершилась без подтверждения доставки, отзыва и отката. Следующая ревизия разделяет [подписи наблюдения и чтения](platform.md#защищённая-доставка-значений-в-workload).

Пакет `7a5484ec` воспроизвёлся дважды по всем 485 файлам. SHA-256 списка `SHA256SUMS` равен `c93ce52dfbb628e767e42b1bef04206e1027a650fef1e58e6a2658b2ad34369b`. В чистом Kind установились 43 релиза. В манифестах и хуках нет Secret. Проверены синхронная репликация Iori с WALAdmission, миграция обеих реплик API, работа OpenBao, Kaname, Envoy, Zot, Kyverno и запись с чтением в VictoriaMetrics и VictoriaLogs. При замене Pod OpenBao, Kaname, обеих реплик API и Envoy сохранились исходные объект Shamir, PVC, CA, записи первичной выдачи и открытый ключ Kaname. В `prt-iori` готовы 33 сертификата. Ссылки на все 33 и предъявленные сертификаты 17 адресов проверены по живому стенду.

**Приёмка `7a5484ec` не пройдена.** Из Pod admin пользователь прошёл регистрацию, почту, TOTP и три входа с PKCE, опубликовал подписанный образ и получил Ready первой ревизии. Подтверждены обе выдачи доступа, обновление Secret и Config до версии 2, проверка спецификации с обеими версиями 1. Второй `deploy` получил HTTP 503 на `ReplaceSpec`. Сценарий остановился до проверки доставки и отката. Дополнительная диагностика на отдельном пользователе после перезапуска остановилась при создании секрета после шести HTTP 503.

На `f83fc8f9` две сборки совпали по 484 файлам, SHA-256 файла `SHA256SUMS` равен `9bf6685dc835372df705abb61f76d9e6510f06bb5a101cc86001ac00f9c052fb`. На чистом Kind установились все 43 релиза. Проверены синхронная репликация CNPG, WALAdmission, миграция внутри двух Pod API, 117 готовых сертификатов и 117 Issuer, TLS шести сервисов, запись и чтение метрик и логов Victoria. После перезапуска OpenBao, Kaname, API и Envoy повторно использованы начальные ключи и тот же корень, содержимое JWKS совпало.

Из Pod admin пользователь зарегистрировался, подтвердил почту, настроил TOTP, выполнил три входа с PKCE, создал проект, приложение и окружение. Worker первой ревизии с подписанным образом перешёл в Ready. После создания секрета и регистрации в Kaname назначение осталось ACTIVE без `materializedAt`. PostgreSQL сообщил `42501` при чтении `kaname_binding_stage`. Приёмка остановилась до доставки и отзыва секрета. Сборка отклонена. Для следующего испытания исправлены права чтения двух столбцов временной таблицы у проверенного владельца функции материализации.

На `358df737` две сборки совпали по всем 484 файлам. SHA-256 списка контрольных сумм равен `2e2733f16eff4f1a41e4bebec150eb4f11de2ded428360cded64117dffcc7ec5`. В новом Kind установлены все 43 релиза. В отрендеренных манифестах и хуках нет Secret. Готовы 117 Certificate и 117 Issuer. Для 115 сертификатов проверены цепочки через 37 промежуточных CA до одного корня OpenBao. Два используются при начальной загрузке. На стенде подтверждены репликация одного Cluster Iori, допуск WAL, миграция в Pod API, прохождение метрики и записи журнала через Victoria. Из дополнительных проверок Helm прошли 87 из 88. В фикстуре одной проверки CNPG оставался устаревший пин.

**Приёмка `358df737` не пройдена.** Через Pod `admin` пользователь зарегистрировался, подтвердил почту, подключил TOTP, прошёл три входа, опубликовал образ, получил готовую первую ревизию и создал секрет. При выдаче права приложению клиент за минуту не получил ожидаемый ответ. В журнале Kaname повторялись отказы PostgreSQL `42501` при создании временных таблиц. В отдельном диагностическом прогоне второй пользователь получил готовую первую ревизию из того же образа. Шесть попыток создания секрета вернули `503`. В двух из них владелец проекции уже отклонил запрос по времени, хотя у проверяющей стороны ещё оставались 74 и 285 мс. Причина остальных отказов не подтверждена. Доставка секрета, отзыв и откат на этой ревизии не доказаны.

На `3288abe1` две сборки совпали по 492 файлам. SHA-256 списка контрольных сумм равен `33a809f46bbc3a121a14c423db13f7c825957adcf4aa60c98b616e2a1cc93cab`. В новом Kind готовы все 43 релиза, 106 Certificate и 106 Issuer. Манифесты и хуки не содержали Secret. У Iori подтверждены один CNPG Cluster с двумя экземплярами, синхронная репликация, допуск WAL, запуск мигратора внутри Pod API и подключение клиентов по сертификатам. Проверены HTTPS-службы, запись и чтение метрик и журналов.

**Приёмка `3288abe1` не пройдена.** Первый пользователь через Pod `admin` зарегистрировался и получил готовую первую ревизию приложения. При создании секрета клиент исчерпал повторы до подтверждения прав. В отдельном диагностическом запуске второй пользователь импортировал тот же образ в свой репозиторий. Kubernetes сообщил о готовности Pod, но за восемь минут Iori её не подтвердил. Для обоих Pod совпали digest manifest и конфигурации. В `imageID` второго Pod containerd указал первый репозиторий. Эта проверка не дошла до выдачи привязок или второй ревизии.

На `b82f4431` две сборки из одного исходника совпали по всем 499 файлам. SHA-256 списка контрольных сумм равен `691492b08d2a76d21e430ca9042d264ba5635e5a295e6c2142927861c41c8e4b`. На чистом Kind завершились 43 установки. В манифестах и хуках этих релизов нет объектов Secret. Проверены 106 сертификатов, из них 104 через 32 промежуточных CA до единого корня OpenBao и два для начальной загрузки. Один Cluster Iori имеет два готовых экземпляра PostgreSQL, один из которых синхронный резервный. У обеих реплик API успешен мигратор в том же Pod. После перезапуска OpenBao и Kaname сохранились квитанции, JWKS, вход с зарегистрированным ранее TOTP и доступ к проекту. После замены обеих реплик API сохранялся допуск WAL. При замене Envoy сохранились версия HMAC и готовность обоих Gateway.

**Приёмка `b82f4431` не пройдена.** В отдельных прогонах через Pod `admin` получены готовая первая ревизия worker и подтверждение создания секрета после восстановления исходного намерения. Выдача права приложению не завершилась, API возвращал `503`, позже контроллер ACL потерял готовность. Не подтверждены доставка во вторую ревизию, отзыв и откат. Подписи выпуска у этого пакета нет.

[Поставка `643f1f7a`](https://github.com/PRO-Robotech/iori/blob/5257ff3fef46ec6908ad97944813c72d8be9a85b/docs/deployment/openbao-kind.md) дважды собралась с совпадением 501 файла. В чистом Kind установлены 43 релиза. Манифесты и хуки Helm не создали ни одного Secret. Из 106 сертификатов для 104 проверены подписи через 32 промежуточных CA до общего корня OpenBao. Два сертификата нужны для первичного TLS OpenBao. После замены Pod OpenBao и Kaname прежний фактор TOTP подтвердил вход с чистой сессией во все три портала. После поочерёдной замены обеих реплик API и Envoy сохранились квитанции ключей, допуск WAL и готовность обоих шлюзов.

**Эта ревизия не прошла приёмку.** Из Pod `admin` прошли регистрация, подтверждение почты, TOTP, вход, назначение прав, публикация подписанного образа и запуск первой ревизии. Оба init-контейнера завершились успешно, рабочий Pod вышел в Ready. За восемь минут Iori не подтвердил ревизию. В поле `image` kubelet вернул digest конфигурации, а в `imageID` именно закреплённую ссылку на манифест. Следующая сборка отдельно проверяет обе величины и даёт наблюдателю время получить событие Kubernetes. Доставка значений в следующую ревизию, отзыв и откат на этом стенде не проверены.

[Поставка `2bdeed2b`](https://github.com/PRO-Robotech/iori/blob/c530bbf6dda6dacafc5cd16fbd1e7433b820724d/docs/deployment/openbao-kind.md) дважды собралась с одинаковым содержимым всех 501 файлов. В чистом Kind завершились 42 установки. В обоих кластерах PostgreSQL проверены готовность, отсутствие пароля в метаданных владельца и требование клиентского сертификата для прикладных ролей. После замены OpenBao и Kaname прежние том, доли Shamir и квитанции загрузки сохранились. Agent подписи работал в новом Pod, а публичный JWKS по TLS вернул тот же отпечаток.

**Шаг 43 на `2bdeed2b` завершился отказом.** Проверка в Iori приняла постоянный Agent подписи за незавершённый этап публикации. Пользовательские проверки Iori на этом стенде не начинались. Текущая версия различает одноразовый Agent, постоянный Agent для Unix-сокета и мигратор. Остальные стадии публикации должны завершаться. Тест установки Iori читает Deployment из закреплённого чарта Kaname и проверяет отказы при нарушении порядка и параметров запуска.

На чистом Kind из [поставки `ad504e01`](https://github.com/PRO-Robotech/iori/blob/e8e46d393c90b6117ecc7c02c707c6e17c4524b6/docs/deployment/openbao-kind.md) прошли все 43 установки. Две сборки совпали по 498 файлам. Среди манифестов и хуков Helm отсутствовали объявления Secret. Из 106 готовых сертификатов 104 связаны с общим корнем OpenBao через 32 промежуточных CA, два обеспечивают первоначальный запуск. Подтверждены чтение записанных меток VictoriaMetrics и VictoriaLogs, программирование обоих шлюзов, доверие Kyverno, повторное снятие печати OpenBao, неизменный публичный JWKS Kaname и возврат обеих реплик API с активным WALAdmission после последовательной замены Pod.

**Приёмка `ad504e01` остановилась на первой ревизии.** Из Pod `admin` прошли регистрация, подтверждение почты, TOTP, три входа с PKCE, назначение прав, создание приложения, окружения и идентичности, подписанный импорт и запрос запуска. Kubernetes создал реплику, первый init-контейнер завершился с кодом 0. Следующий контейнер `iori-delivery` раз за разом исчерпывал 15 секунд подготовки. За восемь минут ревизия не стала готовой. Чтение прикладных значений, отзыв прав и откат в этом прогоне не проверены. В текущей поставке на весь запрос подготовки Deployment выделено до 45 секунд. На одно наблюдение по-прежнему приходится до 15 секунд, на подписанное чтение до трёх секунд. Более раннее истечение полномочий завершает операцию.

На чистом Kind из [поставки `50342484`](https://github.com/PRO-Robotech/iori/blob/c5e3dae9fd569fa5023c323ef6f4f02812c2a024/docs/deployment/openbao-kind.md) установились все 43 релиза. Две раздельные сборки совпали по всем 498 файлам. SHA-256 описи `5964d46721283e1106103c00749eca7301741a046b1a77d91949f95ea8a90839`. В сохранённых манифестах и хуках Helm не найдено ни одного Secret. Все 106 Certificate и 106 Issuer готовы. Для 104 рабочих сертификатов проверены запросы, открытые ключи и цепочки через 32 промежуточных CA до одного корня OpenBao. Две начальные пары учитываются отдельно. Подтверждены одна синхронная реплика Iori, активный WALAdmission, миграция в обеих репликах API, TLS шести служебных входов и контрольная запись и чтение в VictoriaMetrics и VictoriaLogs.

Повторная приёмка после замены Pod подтвердила автоматическое снятие печати OpenBao с прежним томом и неизменившейся версией долей Shamir. После замены Kaname публичный JWKS совпал побайтно. У Kaname и обеих реплик API повторно завершился Agent, квитанции инициализации, публикации модели и регистрации OAuth сохранились. После замены контроллера Envoy Agent прочитал материал, квитанция осталась прежней, оба Gateway получили Programmed. Ошибок HMAC в журнале нового процесса не было. Проверка не извлекает приватные значения.

Регистрация, подтверждение почты, MFA, три входа с PKCE, выдача прав, создание приложения и окружения, назначение, подписанный импорт и запрос первой ревизии через Pod `admin` прошли. После ожидания проекции ACL появился ConfigMap доставки. Команда запуска вернула ошибку получения подтверждения, восстановление не установило её исход. В метриках Kubernetes API зафиксированы только две успешные операции PATCH для Deployment. Через восемь минут у Deployment по-прежнему было ноль реплик. Стенд не принят. Применение пользовательских значений, отзыв и откат не проверены. Для следующего прогона раздельно ограничены сроки полной локальной операции и отдельных вызовов. Запрет второй отправки уже зарезервированной команды сохранён.

В [поставке `eed1c008`](https://github.com/PRO-Robotech/iori/blob/95032145a96d937ee8f433fce956b81e95e5abd5/docs/deployment/openbao-kind.md) на чистом Kind установились 43 из 43 релизов. Две раздельные сборки дали одинаковые 498 файлов из описи. SHA-256 описи `f68d99c1facc558ef16a22493063adffd88fd981b8d9bbad2ca2b7065bec89a8`. В сохранённых манифестах и хуках всех релизов нет объектов Secret. Проверены 106 готовых Certificate и 106 готовых Issuer. У 104 рабочих сертификатов проверены подпись запроса, соответствие открытого ключа и цепочка через 32 промежуточных CA до общего корня установки. Два начальных сертификата OpenBao учитываются отдельно.

Оба Gateway получили статус Programmed. Проверены TLS и имя сервера OpenBao, Zot, CNPG, Victoria и обеих служб Kyverno, соответствие CA в восьми вебхуках допуска и двух вебхуках очистки. В VictoriaMetrics и VictoriaLogs отдельно записаны и прочитаны контрольные данные. Доставка телеметрии пользовательского приложения через Iori остаётся отдельной проверкой. В единственном Cluster Iori наблюдались один primary и одна синхронная реплика в режиме streaming. В обоих Pod API Agent завершился с кодом 0, а SQL-миграция прошла в init-контейнере.

После замены Pod OpenBao автоматически распечатался. Том, идентификатор и версия Secret с долями Shamir, а также открытая цепочка доверия сохранились. После замены Kaname и поочерёдной замены обеих реплик API остались прежними открытый ключ проверки JWT, квитанции инициализации, публикации модели и регистрации OAuth. Допуск WAL оставался активен при итоговой проверке. Совпадение квитанций само по себе не доказывает успешную ротацию или чтение пользовательских значений.

Из `admin` прошли регистрация с проверкой почты, TOTP, три входа с PKCE, выдача прав, создание приложения, окружения и рабочей идентичности, назначение, импорт образа с подписью, проверка спецификации и запрос развёртывания. Deployment первой ревизии остался с нулём реплик. Контроллер не получил подтверждение ACL. Повторное чтение статуса также показало временную недоступность проверки WAL. Стенд не принят. Доставка значений, отзыв и откат на нём не подтверждены.

На [ревизии `ff8795f8`](https://github.com/PRO-Robotech/iori/blob/bcde0c8d6544ce57118eeca7cf98a6940324efc5/docs/deployment/openbao-kind.md) установились 28 релизов. Загрузка последнего образа закончилась за шесть секунд до истечения ожидания Kyverno. Helm завершился с ошибкой. Контроллер допуска стал доступен через 301 секунду после создания Deployment. Все четыре контроллера перешли в Ready без вмешательства. Для следующей чистой установки у шага 29 предусмотрено 15 минут. Продолжать установку после ошибки нельзя.

На том же стенде подтверждены TLS 1.3, имена серверов и общая цепочка OpenBao, CNPG, оператора Victoria, Zot и двух служб Kyverno. У двух запросов Kyverno в поле сертификата было по одному PEM. В семи настройках допуска и двух настройках очистки `caBundle` совпал с соответствующим промежуточным CA, подписанным корнем OpenBao. В Envoy завершились обе инициализации HMAC и шлюз получил `Programmed=True`. VictoriaMetrics ответила на `vector(1)`, VictoriaLogs вернула счётчик записей. Проверка прав пользователя на метрики и журналы остаётся отдельным условием.

В [более раннем прогоне](https://github.com/PRO-Robotech/iori/blob/2407c6169f5bb856120cde58d39f775cfb9c855b/docs/deployment/openbao-kind.md) на `ae2a6f2b` прошли первые 28 установок. На шаге 29 контроллер допуска Kyverno 1.20.0 вернул HTTP 500 на проверке готовности. В открытом ответе CertificateRequest оказались два сертификата. С ревизии `ff8795f8` для двух вебхуков приёмка подписи требует ровно один лист. Издатель в OpenBao использует тот же закрытый ключ, Subject и идентификатор ключа. Доверенный промежуточный CA по-прежнему подписан общим корнем. [Подробности проверки](../product/production/openbao-platform.md#сертификаты-kyverno)

Чарт Victoria 0.69.0 выполняет вспомогательный шаблон собственной генерации TLS даже при включённом cert-manager. Три открытых маркера `unused-with-cert-manager` исключают генерацию пары. Тест проверяет отсутствие маркеров и Secret в результате. Сам вебхук использует Certificate с отдельным Issuer OpenBao.

На шаге 5 проверяется выдача и фактическое переключение OpenBao на рабочий сертификат. Шаг 6 запускает контроллер, который может создать шесть строго ограниченных ролей для первого старта и чтения. CNPG получает вебхук от OpenBao, поэтому ставится после него. На шаге 18 запускается инициализатор HMAC для первого Pod Envoy. Шаги 40 и 41 разделяют издателей служебного и прикладного образов. Сервис импорта ожидает решение Kaname для конкретного пользователя и приложения. [Контракт импорта](../product/production/image-import.md) · [Приёмка из Pod admin](cli.md#работа-через-iori-admin-0)

За пределами Helm сертификаты сохраняются в TLS Secret. У cert-manager есть служебный CA вебхука. В каждом namespace базы контроллер профиля создаёт открытый CA и запись владельца CNPG с пустым полем пароля. Проверка их структуры не доказывает отсутствие сохранённого пароля внутри PostgreSQL. Для служебного OIDC Zot в этом изолированном Kind доступ к открытым документам обнаружения Kubernetes предоставлен анонимному субъекту через стандартную роль `system:service-account-issuer-discovery`. Это отдельное решение для стенда.

Контейнерный `postStart` OpenBao создаёт `prt-openbao/openbao-shamir`. Любой читатель одного этого объекта получает все пять долей при пороге три. Схема предназначена только для Kind. Для production требуется независимая защита материалов восстановления. Первоначальный Issuer сохраняется только в контуре запуска и продления самого OpenBao. Рабочую пару выдаёт PKI OpenBao. Эту схему требуется отдельно проверить при истечении сертификатов.

[Предыдущая ревизия с 40 установками и остановкой на первом worker](https://github.com/PRO-Robotech/iori/blob/ae57156ba843180f6aaebf308d9016f254038fb4/docs/deployment/openbao-kind.md) · [Разделение ответственности](../product/production/openbao-platform.md) · [Развёртывание платформы](platform.md)
