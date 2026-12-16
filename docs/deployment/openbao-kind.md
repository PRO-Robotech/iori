# Iori и OpenBao на чистом Kind

## Статус ревизии `ad504e01`

Исходники стенда закреплены на `ad504e011c4d335caac25b852f627e3748ceee75`. Состав пакета проверен. Ниже опубликованы 43 команды установки для нового чистого Kind. **Приёмка ещё не завершена.** После последней команды установки разрешены только приёмочные проверки.

## Входы установки

* Для этого пакета SHA-256 файла `SHA256SUMS` равен `cf8fe5a45be9909a18074275bd59fc16c94d4b75ad0dad7ca7aee2bbbe432816`. Это контрольная сумма для идентификации среза. Подпись production v1 ещё не проверена.

<!-- package:inputs -->
* Kind 0.32.0, Helm 4.2.4, один узел `kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5`. Используйте [профиль создания Kind](../../deploy/kind-mvp/prerequisites/kind-openbao.yaml) из **собранного пакета**. Он включает каталог `node` с настройкой kubelet для этого digest служебного образа, каталог `admission` для API-сервера и исполняемые файлы из `bin`. Системные DNS, CNI и StorageClass предоставляет Kind. Service CIDR равен `10.96.0.0/16`, адрес `10.96.0.50` выделен Zot.
* [Опись чартов](../../deploy/kind-mvp/prerequisites/artifacts.tsv) фиксирует источники, версии и SHA-256. Зафиксированы cert-manager 1.21.3, CNPG 0.30.0 с оператором 1.31.0, OpenBao 0.30.8 с сервером 2.7.3, Zot 0.1.124 с образом 2.1.24, Envoy Gateway 1.10.1, Victoria Metrics Operator 0.69.0 и Kyverno 3.10.0. У Zot поле appVersion в архиве отличается от запускаемого образа. Образ закреплён в values.
* Штатный чарт Envoy Gateway 1.10.1 запускает [контроллер с файловым входом HMAC](../../deploy/kind-mvp/prerequisites/envoy/patches/oidc-hmac-from-openbao-agent.patch). [Сборщик образа](../../scripts/build-kind-envoy-oci.py) использует Go 1.27.5, [исходники](https://github.com/envoyproxy/gateway/tree/e2c83b25ec870dfaec99f116ef971ddc08c8b075) из [архива Go](https://proxy.golang.org/github.com/envoyproxy/gateway/@v/v1.10.1.zip) с SHA-256 `08a35f38d247f2d0b16f36590cbb5ca5a650a2c951bbedac44a421472cc73c7a` и патч с SHA-256 `d21a613d4323197386c709ba1d12bf0b531584ac3952b7864b0e65818a0732dd`. Две независимые сборки дали побайтно одинаковые каталоги OCI. В обе команды с образом Envoy подставляется одна и та же ссылка. Внешний прокси остаётся штатным.
* Kaname закреплён на `f564026b1a9776b19a08a781a6ddbbd8fe239764`. Чарт `kaname-installation-0.1.13.tgz` имеет SHA-256 `4d5b2d3d94ce4fb10a4e84decb968dca732ef1179b5b66b0880970a88ddf1965`. Две сборки чарта и две сборки образа совпали побайтно. На исходный Git-объект [сборщик](../../scripts/build-kind-kaname-oci.py) накладывает [патч хранения ключей подписи](../../deploy/kind-mvp/prerequisites/kaname-runtime/patches/openbao-private-material.patch) с SHA-256 `1f9deee699727f8a16d39bc3aab38ead42fc48b50420ce56d146a51b1716f58a`. Его digest входит в метки образа. Публикацию модели выполняют команды адаптера и штатный мигратор Kaname. У процесса Kaname есть отдельный Unix-сокет OpenBao Agent. В PostgreSQL для закрытой части ключа подписи хранится ссылка. Материал TOTP для этого образа пока хранится в PostgreSQL под обёрткой.
* Образы поставки должны быть доступны до запуска внутрикластерного Zot через отдельный TLS-реестр. Проверенный адрес тестового реестра в этой сети Docker — `172.18.0.2:30555`. В `IORI_BOOTSTRAP_REGISTRY` укажите адрес реестра в формате `IPv4:порт`. В `IORI_BOOTSTRAP_REGISTRY_IP` укажите его IP, в `IORI_BOOTSTRAP_REGISTRY_CA` путь к открытому сертификату его CA. Каталог `certs.d` рядом с распакованным пакетом содержит настройки публичного доверия узла к этому реестру. Ссылки в таблице дополните префиксом реестра и косой чертой. Ключи, пароли и пользовательские токены в параметры Helm не передаются.

| Переменная | Репозиторий и digest linux/amd64 |
|---|---|
| `IORI_ENVOY_GATEWAY_IMAGE` | `iori/iori-envoy-gateway@sha256:002f05b7b626289908cdeeac46229dd9070d0247bb5274031af0200da238b632` |
| `IORI_ADAPTER_IMAGE` | `iori/iori-adapter@sha256:a5a3b4f94fecb2a1fe67ac6196980b8ecb659c10d7e7bf1b76c5be616ca54700` |
| `IORI_ADMIN_IMAGE` | `iori/iori-admin@sha256:e80be59beea0080a6e9d24ec21233ad15c3314cff2c53b03a760c18545e60a73` |
| `IORI_CONTROLLER_IMAGE` | `iori/iori-controller@sha256:681a0fdc4adde91eb84e9c48c40be9997cce3a29197ce444b8e719f356ed2586` |
| `IORI_API_IMAGE` | `iori/iori-api@sha256:283c0e076363f26943692ada2058da237db947f8b4247e3be9a1f66c1621f12d` |
| `IORI_PROJECTION_IMAGE` | `iori/iori-vault-projection-owner@sha256:87fb1e9e64802da484fb7076d906c6370773dba569e82e6a686f972799ac57a6` |
| `IORI_CARRIER_IMAGE` | `iori/iori-launch-init@sha256:95c3c2557fa9cfeb69582a63ee8e13ec3a1570b00c4ccb8cb423e4b58f9e491c` |
| `IORI_WAL_IMAGE` | `iori/iori-wal-owner@sha256:8ff86b2bb7395fa9f59e8ed915800431f0e936fc254a2ee9733ba46a15f7e217` |
| `IORI_PUBLISHER_TOOLING_IMAGE` | `iori/iori-launch-init-publisher-tools@sha256:9175dca89d06299c41885ba7d1c20d6e7038acb91258e98ad6153a341cb38545` |
| `KANAME_IMAGE` | `iori/kaname@sha256:88ca39f30967694ce583acb9f465b6e05b7131b7f205b5d7d16da3df45d4502c` |

Для проверки пользовательского импорта в тестовом реестре подготовлен одноархитектурный образ `iori/imports/alpine@sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395`. К ссылке добавляется тот же адрес реестра. Для запуска системных служб этот тестовый образ не требуется.

## Последовательность установки

Рабочий каталог — `deploy/kind-mvp/prerequisites` распакованного пакета. Для создания чистого Kind используйте команду `kind create cluster --config kind-openbao.yaml --name iori-bao24-01a27eab --wait 180s` с отдельным kubeconfig. Сверьте контекст с именем нового кластера. Дальнейшее развёртывание состоит исключительно из установок Helm. Дождитесь успешного завершения каждой команды. В профилях Envoy, Kaname и Iori задание `bao-agent-keys` начинает работу при появлении первой реплики. Следующий релиз устанавливается после возврата `helm install --wait` без отдельного ожидания Job.

```sh
helm install --create-namespace --wait --timeout 5m cert-manager helm/cert-manager-v1.21.3.tgz -f cert-manager.yaml -n prt-cert-manager
helm install --create-namespace --wait --timeout 5m iori-kind-certificates helm/kind-certificates -n prt-openbao --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m openbao-materials helm/provider-materials --set profile=openbao -n prt-openbao
helm install --create-namespace --wait --timeout 5m openbao helm/openbao-0.30.8.tgz -f openbao.yaml -f openbao-kind.yaml --set-string ioriAdapterImage="$IORI_ADAPTER_IMAGE" -n prt-openbao
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-openbao --set kindAdmission=true --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m openbao-platform-controller helm/bao-platform-controller -n prt-openbao --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-cnpg --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m cnpg helm/cloudnative-pg-0.30.0.tgz -f cloudnative-pg.yaml -n prt-cnpg
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-zot --set kindZotTrust=true --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-oci-publish --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m zot-ca helm/provider-materials -n prt-zot --set profile=zot-public
helm install --create-namespace --wait --timeout 5m zot helm/zot-0.1.124.tgz -n prt-zot -f zot-workload-identity.yaml
helm install --create-namespace --wait --timeout 5m gateway-api-crds helm/gateway-api-crds-1.6.1.tgz -n prt-envoy
helm install --create-namespace --wait --timeout 5m envoy-crds helm/envoy-crds-1.10.1.tgz -n prt-envoy
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-envoy --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-envoy --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string envoyGatewayImage="$IORI_ENVOY_GATEWAY_IMAGE"
helm install --create-namespace --wait --timeout 5m envoy helm/gateway-helm-v1.10.1.tgz -n prt-envoy --no-hooks -f envoy-gateway.yaml --set topologyInjector.enabled=false,config.envoyGateway.provider.kubernetes.proxyTopologyInjector.disabled=true --set-string global.images.envoyGateway.image="$IORI_ENVOY_GATEWAY_IMAGE"
helm install --create-namespace --wait --timeout 5m envoy-class helm/envoy-class -n prt-envoy
helm install --create-namespace --wait --timeout 5m public-gw helm/public-gateway -n prt-envoy --set kindMaterials=true
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-observability --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m iori-victoria-operator helm/victoria-metrics-operator-0.69.0.tgz -n prt-observability -f victoria-operator.yaml
helm install --create-namespace --wait --timeout 5m iori-observability ../../observability -n prt-observability -f observability.yaml --set-string clusterId=iori-kind
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-kyverno --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-kyverno-profile helm/bao-kyverno-profile -n prt-kyverno --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m iori-kyverno-rbac helm/kyverno-admission-rbac -n prt-kyverno
helm install --create-namespace --wait --timeout 5m iori-kyverno-zot-materials helm/provider-materials -n prt-kyverno --set profile=kyverno,kyvernoWorkloadIdentity=true
helm install --create-namespace --wait --timeout 15m iori-kyverno helm/kyverno-3.10.0.tgz -n prt-kyverno -f kyverno.yaml -f kyverno-zot-workload-identity.yaml --set crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false --set-string "admissionController.extraInitContainers[0].image=$IORI_ADMIN_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-cnpg-profile helm/bao-cnpg-profile -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-cnpg-profile helm/bao-cnpg-profile -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m iori-wal-record ../../iori -n prt-iori --set postgresql.enabled=false --set-string walAdmission.profile=kind-single-node,walAdmission.ownerWorkload=iori-proxy
helm install --create-namespace --wait --timeout 5m iori-postgres ../../iori -n prt-iori --skip-crds -f iori-postgres.yaml --set databaseOrder.bootstrap=true,postgresql.vaultWorkloadGuardCredentials=true --set-string walAdmission.ownerWorkload=iori-proxy --set-file postgresql.walObservationSQL=../../postgresql/wal-observation-functions.sql --set-file postgresql.walGenesisSQL=../../postgresql/wal-genesis.sql --set-file postgresql.vaultRouteAttemptSQL=../../../contracts/vault-route-attempts.sql --set-file postgresql.vaultProjectionJournalSQL=../../../contracts/vault-projection-journal.sql --set-file postgresql.workloadFenceSQL=../../../contracts/workload-fence.sql --set-file postgresql.workloadPlansSQL=../../../contracts/workload-plans.sql --set-file postgresql.workloadReadbackSQL=../../../contracts/workload-readback.sql
helm install --create-namespace --wait --timeout 5m kaname-mailbox helm/kaname-test-mailbox -n prt-kaname --set enabled=true
helm install --create-namespace --wait --timeout 5m openbao-jwt-authority helm/openbao-jwt-bootstrap -n prt-openbao --set baoCertificates=true --set-string installationId=iori-mvp
helm install --create-namespace --wait --timeout 5m iori-kind-identity helm/kind-identity -n prt-kaname --set-string image="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 12m kaname helm/kaname-installation-0.1.13.tgz -n prt-kaname -f kind-kaname.yaml -f helm/kind-identity/kaname-publication.yaml --set-string kaname.image="$KANAME_IMAGE" --set-string publication.adapterImage="$IORI_ADAPTER_IMAGE" --set-file "publication.manifests.iori\.iam\.yaml=../../../contracts/kaname-catalog.iam.yaml" --set-file "publication.manifests.iori-installation\.iam\.yaml=../../../contracts/kaname-installation.iam.yaml"
helm install --create-namespace --wait --timeout 5m kaname-auth-edge helm/kaname-auth-edge -n prt-kaname --set enabled=true,catalogReadsEnabled=true,childRegistrationEnabled=true,membership.enabled=true,projectGrants.enabled=true --set-string membership.audience=https://kaname.prt-kaname.svc.cluster.local:9096,membership.requiredAcr=2 --set-string projectGrants.audience=https://kaname.prt-kaname.svc.cluster.local:9096,projectGrants.requiredAcr=2
helm install --create-namespace --wait --timeout 10m iori-launch-publisher helm/launch-publisher -n prt-zot --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.image="$IORI_CARRIER_IMAGE" --set-string source.ip="$IORI_BOOTSTRAP_REGISTRY_IP" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
helm install --create-namespace --wait --timeout 5m application-publisher helm/application-publisher -n prt-oci-publish --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.registry="$IORI_BOOTSTRAP_REGISTRY" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 12m iori ../../iori -n prt-iori --skip-crds -f iori-openbao.yaml --set-string kindApplication.sourceRevision=ad504e011c4d335caac25b852f627e3748ceee75 --set-string kindApplication.images.api="$IORI_API_IMAGE" --set-string kindApplication.images.controller="$IORI_CONTROLLER_IMAGE" --set-string kindApplication.images.adapter="$IORI_ADAPTER_IMAGE" --set-string kindApplication.images.admin="$IORI_ADMIN_IMAGE" --set-string kindApplication.images.projection="$IORI_PROJECTION_IMAGE" --set-string kindApplication.images.carrier="$IORI_CARRIER_IMAGE" --set-string kindApplication.images.wal="$IORI_WAL_IMAGE" --set-string kindApplication.kanameImage="$KANAME_IMAGE"
```

У Envoy параметр `--no-hooks` отключает штатное создание закрытых ключей в Helm. Имена TLS Secret заполняет cert-manager. Для PostgreSQL и API Iori параметр `--skip-crds` позволяет использовать уже установленные CRD релиза `iori-wal-record`. Схема PostgreSQL Iori мигрирует в init-контейнере того же Pod API. Разрешение перехода к записи зависит от владельца `WALAdmission`.

## Приёмка из Pod admin

После установки сохраните текущий контекст этого Kind. `IORI_PACKAGE` указывает на корень того же распакованного пакета. Порт 48123 локального компьютера нужен для обратного вызова OAuth. Требуются Linux, Python 3.10+, Helm и kubectl. Проверка запускается без прав на изменение конфигурации стенда. Ей нужны чтение статуса релизов, публичных ConfigMap, Deployment, Pod и вывода тестового контейнера, а также перенаправление портов на loopback. Доступ к истории Helm выдавайте только оператору приёмки. Сценарий создаёт нового пользователя и тестовые ресурсы через опубликованные API. Данные остаются в изолированном кластере.

```sh
python3 -B "$IORI_PACKAGE/deploy/iori/tests/accept_openbao_kind.py" --context kind-iori-bao24-01a27eab --package "$IORI_PACKAGE" --registry "$IORI_BOOTSTRAP_REGISTRY"
```

[Сценарий](../../deploy/iori/tests/accept_openbao_kind.py) проверяет состав и статус 43 релизов до начала регистрации. Встроенный почтовый ящик разрешён только этому профилю. Тест использует TLS, TOTP и OAuth с PKCE, затем проверяет первую ревизию worker и её назначение, выдачу двух объектов, выбор закреплённой версии при наличии более новой, отзыв обеих выдач и откат. Секреты тестового пользователя и тела ответов не печатаются. Подтверждение результата требует успешного выхода теста. Публичный web, БД приложения и задания проверяются отдельно.

<!-- package:end -->

## Свидетельства и недостающие проверки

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
