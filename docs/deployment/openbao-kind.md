# Установка базовых служб Iori с OpenBao в чистый Kind

## Что воспроизведено

16 декабря 2026 года из одного пакета `7c2a5a53084d461abf68f46a99ab26c3d362c23b` установлены 32 релиза, включая семь штатных чартов, кластер PostgreSQL для Iori и почтовый стенд Kaname. Команды ниже привязаны к этому срезу. Он заканчивается перед запуском приложений. Отдельно проверяются первый старт Kaname и Iori, допуск по WAL, регистрация пользователя, доставка секрета и запуск приложения.

* Kind 0.32.0 с одним узлом `kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5`, Service CIDR `10.96.0.0/16`, системные DNS, CNI и StorageClass, Helm 4.2.4. Адрес `10.96.0.50` зарезервирован под Zot этим профилем.
* Команды выполняются из `deploy/kind-mvp/prerequisites` пакета. SHA-256 файла `SHA256SUMS` равен `5a01fc19a33c425ad633fa57d5044fc5f193f5ce0b939ba5ebeecaa43c3a0fb5`. Подпись production v1 ещё не проверена.
* [Опись чартов](../../deploy/kind-mvp/prerequisites/artifacts.tsv) фиксирует источники, версии и SHA-256. Установлены cert-manager 1.21.3, CNPG 0.30.0 с оператором 1.31.0, OpenBao 0.30.8 с сервером 2.7.3, Zot 0.1.124 с образом 2.1.24, Envoy Gateway 1.10.1, Victoria Metrics Operator 0.69.0 и Kyverno 3.10.0. У Zot поле appVersion в архиве отличается от запускаемого образа. Образ закреплён в values.
* До создания Kind узлу нужен доступ по TLS к образам из пакета. В этом прогоне использовали отдельный тестовый реестр с публичным CA, заданным в конфигурации узла. Внутрикластерный Zot ещё недоступен при первом запуске. `IORI_ADAPTER_IMAGE` заканчивается на `@sha256:bac844f4e3c1d2fdca14223c1308ca8df45c9edda6dd9077a85c1ffb149434ad`, `IORI_ADMIN_IMAGE` на `@sha256:2be8424a8ca4f29298cb22eeaec64bc1d16571f2546b20bf3fb74e1a0559fd8e`. Обе ссылки содержат полный путь образа в реестре.
* Контекст Helm указывает на выделенный чистый Kind. Нужны права на CRD, RBAC, политики допуска и чтение публичных объектов ранее установленных релизов. Секретные значения, токены и пароли в параметры Helm не передаются.

## Последовательность для ревизии `7c2a5a53`

Каждая команда должна успешно завершиться перед следующей. При дефекте исправление проверяют на новом чистом кластере. В этой ревизии три релиза `bao-agent-keys` выполняют начальную запись до старта потребителей. Для проверки первого запуска приложения используется новая последовательность, описанная ниже.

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
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-zot --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m zot-ca helm/provider-materials -n prt-zot --set profile=zot-public
helm install --create-namespace --wait --timeout 5m zot helm/zot-0.1.124.tgz -n prt-zot -f zot-workload-identity.yaml
helm install --create-namespace --wait --timeout 5m gateway-api-crds helm/gateway-api-crds-1.6.1.tgz -n prt-envoy
helm install --create-namespace --wait --timeout 5m envoy-crds helm/envoy-crds-1.10.1.tgz -n prt-envoy
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-envoy --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m envoy helm/gateway-helm-v1.10.1.tgz -n prt-envoy --no-hooks -f envoy-gateway.yaml --set topologyInjector.enabled=false,config.envoyGateway.provider.kubernetes.proxyTopologyInjector.disabled=true
helm install --create-namespace --wait --timeout 5m envoy-class helm/envoy-class -n prt-envoy
helm install --create-namespace --wait --timeout 5m public-gw helm/public-gateway -n prt-envoy --set kindMaterials=true
helm install --create-namespace --wait --timeout 5m iori-victoria-operator helm/victoria-metrics-operator-0.69.0.tgz -n prt-observability -f victoria-operator.yaml
helm install --create-namespace --wait --timeout 5m iori-observability ../../observability -n prt-observability -f observability.yaml --set-string clusterId=iori-kind
helm install --create-namespace --wait --timeout 5m iori-kyverno-rbac helm/kyverno-admission-rbac -n prt-kyverno
helm install --create-namespace --wait --timeout 5m iori-kyverno-zot-materials helm/provider-materials -n prt-kyverno --set profile=kyverno,kyvernoWorkloadIdentity=true
helm install --create-namespace --wait --timeout 5m iori-kyverno helm/kyverno-3.10.0.tgz -n prt-kyverno -f kyverno.yaml -f kyverno-zot-workload-identity.yaml --set crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false --set-string "admissionController.extraInitContainers[0].image=$IORI_ADMIN_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-cnpg-profile helm/bao-cnpg-profile -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-cnpg-profile helm/bao-cnpg-profile -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m iori-wal-record ../../iori -n prt-iori --set postgresql.enabled=false --set-string walAdmission.profile=kind-single-node,walAdmission.ownerWorkload=iori-proxy
helm install --create-namespace --wait --timeout 5m iori-postgres ../../iori -n prt-iori --skip-crds -f iori-postgres.yaml --set databaseOrder.bootstrap=true,postgresql.vaultWorkloadGuardCredentials=true --set-string walAdmission.ownerWorkload=iori-proxy --set-file postgresql.walObservationSQL=../../postgresql/wal-observation-functions.sql --set-file postgresql.walGenesisSQL=../../postgresql/wal-genesis.sql --set-file postgresql.vaultRouteAttemptSQL=../../../contracts/vault-route-attempts.sql --set-file postgresql.vaultProjectionJournalSQL=../../../contracts/vault-projection-journal.sql --set-file postgresql.workloadFenceSQL=../../../contracts/workload-fence.sql --set-file postgresql.workloadPlansSQL=../../../contracts/workload-plans.sql --set-file postgresql.workloadReadbackSQL=../../../contracts/workload-readback.sql
helm install --create-namespace --wait --timeout 5m kaname-mailbox helm/kaname-test-mailbox -n prt-kaname --set enabled=true
```

У Envoy параметр `--no-hooks` отключает штатный генератор ключей и сертификатов. Имена TLS Secret для сервера и клиентов сохраняются, их заполняет cert-manager по запросам к PKI OpenBao. Оператор Envoy программирует Gateway. Выдача HMAC потребителю OIDC отдельно требует проверки. У `iori-postgres` параметр `--skip-crds` позволяет использовать ранее установленные CRD релиза `iori-wal-record`.

## Проверки на этой ревизии

| Проверка | Результат |
|---|---|
| Helm | 32 из 32 релизов в состоянии `deployed`. В сохранённых манифестах и хуках отсутствуют объекты `Secret`. Параметры и манифесты проверены на маркеры закрытых ключей и начального root-токена |
| cert-manager | 55 из 55 `Certificate` и 53 из 53 `Issuer` готовы. OpenBao подписал 45 конечных сертификатов, включая раздельные удостоверения PostgreSQL для Iori и Kaname. Первичные CNPG и OpenBao, вебхуки Victoria и Kyverno пока используют локальный выпуск cert-manager |
| OpenBao | После замены Pod сервер снял печать. Сохранился UID PVC, а также UID и resourceVersion у долей Shamir и открытых материалов PKI. Контроллер платформы снова доступен |
| Ключи платформы | Три неизменяемых публичных маркера готовности. Два последовательных Pod для каждой группы проверили первую версию пяти ключей Iori, двух ключей Kaname и одного ключа Envoy |
| PostgreSQL Iori | Один Cluster `iori-postgres` с двумя здоровыми экземплярами. У primary метрики `cnpg_collector_sync_replicas` с метками expected и observed обе равны 1. Одна потоковая реплика `iori-postgres-2` подключена как `streaming_replica`, активен физический слот |
| Маршрутизация и хранилища | `public-gw` получил `Programmed=True`, работают оба контейнера Envoy, Zot, VMSingle и VLSingle. Готовы четыре контроллера Kyverno и тестовая почта |
| Допуск | Создана запись `WALAdmission/iori-mvp`. Работа владельца допуска и приём запросов Iori через этот барьер пока не проверены |

За пределами Helm сертификаты сохраняются в TLS Secret. У cert-manager есть служебный CA вебхука. В каждом namespace базы контроллер профиля создаёт открытый CA и запись владельца CNPG с пустым полем пароля. Проверка их структуры не доказывает отсутствие сохранённого пароля внутри PostgreSQL. Для служебного OIDC Zot в этом изолированном Kind доступ к открытым документам обнаружения Kubernetes предоставлен анонимному субъекту через стандартную роль `system:service-account-issuer-discovery`. Это отдельное решение для стенда.

Контейнерный `postStart` OpenBao создаёт `prt-openbao/openbao-shamir`. Любой читатель одного этого объекта получает все пять долей при пороге три. Схема предназначена только для Kind. Для production требуется независимая защита материалов восстановления. Слушатель OpenBao пока использует сертификат запуска. Переключение на выпущенный `tls-openbao-server` ещё предстоит проверить.

## Переход к первому запуску приложений

В последующей ревизии `5ec34de29b78f66453da646828f446db001c872b` первоначальную запись разрешает появление реплики текущего поколения Deployment. Установку `bao-agent-keys` для Envoy переносят сразу за штатный Envoy, а для Kaname и Iori ставят непосредственно перед релизом соответствующего приложения. У каждого отдельная учётная запись и собственная политика. До завершения проверки всего набора ключей Pod приложения не может смонтировать обязательное поле `phase`. [Первый запуск](../../deploy/kind-mvp/prerequisites/helm/bao-agent-keys/README.md) · [Публикация Kaname](../../deploy/kind-mvp/prerequisites/helm/kind-identity/README.md)

Для этой сборки Kaname закреплена ревизия `f564026b1a9776b19a08a781a6ddbbd8fe239764`, чарт `kaname-installation-0.1.11.tgz` с SHA-256 `a1b9edf07530fb4f41133253bc5c04d0e8e1533a2350199740b0b2a820d2282a` и OCI-образ linux/amd64 `sha256:b41b56829cc204f914df7cf03f3171129ee6ce223aeeb1ced2b53c1b4a51a90b`. Три независимые сборки из архивов одного Git-объекта совпали побайтово, в том числе сборка с чистым кешем Go. Параметры проверяются [сборщиком](../../scripts/build-kind-kaname-oci.py) и [проверками содержимого](../../scripts/test-kind-kaname-oci.py).

[Разделение ответственности и условия допуска](../product/production/openbao-platform.md) · [Развёртывание платформы](platform.md)
