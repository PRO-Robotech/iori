# Iori и OpenBao на чистом Kind

## Статус ревизии `ae2a6f2b`

Исходники стенда закреплены на `ae2a6f2b5fabfb1bb0d440c1080cff37d64f6405`. Проверен состав пакета, запущена установка 43 релизов на пустом Kind. **Приёмка ещё не завершена.** После последней команды установки разрешены только приёмочные проверки.

## Входы установки

* Для этого пакета SHA-256 файла `SHA256SUMS` равен `3869a8ac39aaa3ee4426f611385579e3aa03629724b59e00534e8df7f83959a8`. Это контрольная сумма для идентификации среза. Подпись production v1 ещё не проверена.
* Kind 0.32.0, Helm 4.2.4, один узел `kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5`. Используйте [профиль создания Kind](../../deploy/kind-mvp/prerequisites/kind-openbao.yaml) из **собранного пакета**. Он включает каталог `node` с настройкой kubelet для этого digest служебного образа, каталог `admission` для API-сервера и исполняемые файлы из `bin`. Системные DNS, CNI и StorageClass предоставляет Kind. Service CIDR равен `10.96.0.0/16`, адрес `10.96.0.50` выделен Zot.
* [Опись чартов](../../deploy/kind-mvp/prerequisites/artifacts.tsv) фиксирует источники, версии и SHA-256. Зафиксированы cert-manager 1.21.3, CNPG 0.30.0 с оператором 1.31.0, OpenBao 0.30.8 с сервером 2.7.3, Zot 0.1.124 с образом 2.1.24, Envoy Gateway 1.10.1, Victoria Metrics Operator 0.69.0 и Kyverno 3.10.0. У Zot поле appVersion в архиве отличается от запускаемого образа. Образ закреплён в values.
* Штатный чарт Envoy Gateway 1.10.1 запускает [контроллер с файловым входом HMAC](../../deploy/kind-mvp/prerequisites/envoy/patches/oidc-hmac-from-openbao-agent.patch). [Сборщик образа](../../scripts/build-kind-envoy-oci.py) использует Go 1.27.5, [исходники](https://github.com/envoyproxy/gateway/tree/e2c83b25ec870dfaec99f116ef971ddc08c8b075) из [архива Go](https://proxy.golang.org/github.com/envoyproxy/gateway/@v/v1.10.1.zip) с SHA-256 `08a35f38d247f2d0b16f36590cbb5ca5a650a2c951bbedac44a421472cc73c7a` и патч с SHA-256 `d21a613d4323197386c709ba1d12bf0b531584ac3952b7864b0e65818a0732dd`. Две независимые сборки дали побайтно одинаковые каталоги OCI. В обе команды с образом Envoy подставляется одна и та же ссылка. Внешний прокси остаётся штатным.
* Kaname закреплён на `f564026b1a9776b19a08a781a6ddbbd8fe239764`. Чарт `kaname-installation-0.1.12.tgz` имеет SHA-256 `d9fb71f25665be5cf3d5fb2b1122d571a3906efdbde355553b0d183810506541`. Сборка этого чарта из исходников повторена побайтово. Публикацию модели выполняют типизированные команды адаптера и штатный мигратор Kaname.
* Образы поставки должны быть доступны до запуска внутрикластерного Zot через отдельный TLS-реестр. Проверенный адрес тестового реестра в этой сети Docker — `172.18.0.2:30555`. В `IORI_BOOTSTRAP_REGISTRY` укажите адрес реестра в формате `IPv4:порт`. В `IORI_BOOTSTRAP_REGISTRY_IP` укажите его IP, в `IORI_BOOTSTRAP_REGISTRY_CA` путь к открытому сертификату его CA. Каталог `certs.d` рядом с распакованным пакетом содержит настройки публичного доверия узла к этому реестру. Ссылки в таблице дополните префиксом реестра и косой чертой. Ключи, пароли и пользовательские токены в параметры Helm не передаются.

| Переменная | Репозиторий и digest linux/amd64 |
|---|---|
| `IORI_ENVOY_GATEWAY_IMAGE` | `iori/iori-envoy-gateway@sha256:002f05b7b626289908cdeeac46229dd9070d0247bb5274031af0200da238b632` |
| `IORI_ADAPTER_IMAGE` | `iori/iori-adapter@sha256:54e2b79c53680a3420f3efe4691ad3268b9acbe735ed27911ae4232868f8fc0d` |
| `IORI_ADMIN_IMAGE` | `iori/iori-admin@sha256:8ccdabf19b38e64e90b7906edf5c628ffb951a8b65bedfd232c0155995250e6e` |
| `IORI_CONTROLLER_IMAGE` | `iori/iori-controller@sha256:838a6a9a19985d91d37ec009c267b9d26225d0ba0cc02d25ad18b50cb305ee6a` |
| `IORI_API_IMAGE` | `iori/iori-api@sha256:07e4d0f3f426fd7189ecb88cf279aa8ce7feca7af663243aafb9f38130e6117f` |
| `IORI_PROJECTION_IMAGE` | `iori/iori-vault-projection-owner@sha256:87a4b5491536e3ae070b477655eb032b76f62ae0b87f27422b73a2e4042fb7d3` |
| `IORI_CARRIER_IMAGE` | `iori/iori-launch-init@sha256:ae8f4f8c07fdbe1969b00c55389940149e6558960c5f2c4d13e45f9002fe2d34` |
| `IORI_WAL_IMAGE` | `iori/iori-wal-owner@sha256:cd093a3198c1b235f7a016233b78acadddadcf7f3cf814ba102758bef891224d` |
| `IORI_PUBLISHER_TOOLING_IMAGE` | `iori/iori-launch-init-publisher-tools@sha256:9175dca89d06299c41885ba7d1c20d6e7038acb91258e98ad6153a341cb38545` |
| `KANAME_IMAGE` | `iori/kaname@sha256:b41b56829cc204f914df7cf03f3171129ee6ce223aeeb1ced2b53c1b4a51a90b` |

Для проверки пользовательского импорта в тестовом реестре подготовлен одноархитектурный образ `iori/imports/alpine@sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395`. К ссылке добавляется тот же адрес реестра. Для запуска системных служб этот тестовый образ не требуется.

## Последовательность для ревизии `ae2a6f2b`

Рабочий каталог — `deploy/kind-mvp/prerequisites` распакованного пакета. Для создания чистого Kind в этом испытании использована команда `kind create cluster --config kind-openbao.yaml --name iori-bao19-01a27eab --wait 180s` с отдельным kubeconfig. Сверьте контекст с именем нового кластера. Дальнейшее развёртывание состоит исключительно из установок Helm. Дождитесь успешного завершения каждой команды. В профилях Envoy, Kaname и Iori задание `bao-agent-keys` начинает работу при появлении первой реплики. Следующий релиз устанавливается после возврата `helm install --wait` без отдельного ожидания Job.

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
helm install --create-namespace --wait --timeout 5m iori-kyverno helm/kyverno-3.10.0.tgz -n prt-kyverno -f kyverno.yaml -f kyverno-zot-workload-identity.yaml --set crds.migration.enabled=false,upgrade.legacyPolicyCheck.enabled=false --set-string "admissionController.extraInitContainers[0].image=$IORI_ADMIN_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-cnpg-profile helm/bao-cnpg-profile -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-cnpg-profile helm/bao-cnpg-profile -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m iori-wal-record ../../iori -n prt-iori --set postgresql.enabled=false --set-string walAdmission.profile=kind-single-node,walAdmission.ownerWorkload=iori-proxy
helm install --create-namespace --wait --timeout 5m iori-postgres ../../iori -n prt-iori --skip-crds -f iori-postgres.yaml --set databaseOrder.bootstrap=true,postgresql.vaultWorkloadGuardCredentials=true --set-string walAdmission.ownerWorkload=iori-proxy --set-file postgresql.walObservationSQL=../../postgresql/wal-observation-functions.sql --set-file postgresql.walGenesisSQL=../../postgresql/wal-genesis.sql --set-file postgresql.vaultRouteAttemptSQL=../../../contracts/vault-route-attempts.sql --set-file postgresql.vaultProjectionJournalSQL=../../../contracts/vault-projection-journal.sql --set-file postgresql.workloadFenceSQL=../../../contracts/workload-fence.sql --set-file postgresql.workloadPlansSQL=../../../contracts/workload-plans.sql --set-file postgresql.workloadReadbackSQL=../../../contracts/workload-readback.sql
helm install --create-namespace --wait --timeout 5m kaname-mailbox helm/kaname-test-mailbox -n prt-kaname --set enabled=true
helm install --create-namespace --wait --timeout 5m openbao-jwt-authority helm/openbao-jwt-bootstrap -n prt-openbao --set baoCertificates=true --set-string installationId=iori-mvp
helm install --create-namespace --wait --timeout 5m iori-kind-identity helm/kind-identity -n prt-kaname --set-string image="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 12m kaname helm/kaname-installation-0.1.12.tgz -n prt-kaname -f kind-kaname.yaml -f helm/kind-identity/kaname-publication.yaml --set-string kaname.image="$KANAME_IMAGE" --set-string publication.adapterImage="$IORI_ADAPTER_IMAGE" --set-file "publication.manifests.iori\.iam\.yaml=../../../contracts/kaname-catalog.iam.yaml" --set-file "publication.manifests.iori-installation\.iam\.yaml=../../../contracts/kaname-installation.iam.yaml"
helm install --create-namespace --wait --timeout 5m kaname-auth-edge helm/kaname-auth-edge -n prt-kaname --set enabled=true,catalogReadsEnabled=true,childRegistrationEnabled=true,membership.enabled=true,projectGrants.enabled=true --set-string membership.audience=https://kaname.prt-kaname.svc.cluster.local:9096,membership.requiredAcr=2 --set-string projectGrants.audience=https://kaname.prt-kaname.svc.cluster.local:9096,projectGrants.requiredAcr=2
helm install --create-namespace --wait --timeout 10m iori-launch-publisher helm/launch-publisher -n prt-zot --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.image="$IORI_CARRIER_IMAGE" --set-string source.ip="$IORI_BOOTSTRAP_REGISTRY_IP" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
helm install --create-namespace --wait --timeout 5m application-publisher helm/application-publisher -n prt-oci-publish --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.registry="$IORI_BOOTSTRAP_REGISTRY" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 12m iori ../../iori -n prt-iori --skip-crds -f iori-openbao.yaml --set-string kindApplication.sourceRevision=ae2a6f2b5fabfb1bb0d440c1080cff37d64f6405 --set-string kindApplication.images.api="$IORI_API_IMAGE" --set-string kindApplication.images.controller="$IORI_CONTROLLER_IMAGE" --set-string kindApplication.images.adapter="$IORI_ADAPTER_IMAGE" --set-string kindApplication.images.admin="$IORI_ADMIN_IMAGE" --set-string kindApplication.images.projection="$IORI_PROJECTION_IMAGE" --set-string kindApplication.images.carrier="$IORI_CARRIER_IMAGE" --set-string kindApplication.images.wal="$IORI_WAL_IMAGE" --set-string kindApplication.kanameImage="$KANAME_IMAGE"
```

У Envoy параметр `--no-hooks` отключает штатное создание закрытых ключей в Helm. Имена TLS Secret заполняет cert-manager. Для PostgreSQL и API Iori параметр `--skip-crds` позволяет использовать уже установленные CRD релиза `iori-wal-record`. Схема PostgreSQL Iori мигрирует в init-контейнере того же Pod API. Разрешение перехода к записи зависит от владельца `WALAdmission`.

## Свидетельства и недостающие проверки

Чарт Victoria 0.69.0 выполняет вспомогательный шаблон собственной генерации TLS даже при включённом cert-manager. Три открытых маркера `unused-with-cert-manager` исключают генерацию пары. Тест проверяет отсутствие маркеров и Secret в результате. Сам вебхук использует Certificate с отдельным Issuer OpenBao.

На шаге 5 проверяется выдача и фактическое переключение OpenBao на рабочий сертификат. Шаг 6 запускает контроллер, который может создать шесть строго ограниченных ролей для первого старта и чтения. CNPG получает вебхук от OpenBao, поэтому ставится после него. На шаге 18 запускается инициализатор HMAC для первого Pod Envoy. Шаги 40 и 41 разделяют издателей служебного и прикладного образов. Сервис импорта ожидает решение Kaname для конкретного пользователя и приложения. [Контракт импорта](../product/production/image-import.md) · [Приёмка из Pod admin](cli.md#работа-через-iori-admin-0)

За пределами Helm сертификаты сохраняются в TLS Secret. У cert-manager есть служебный CA вебхука. В каждом namespace базы контроллер профиля создаёт открытый CA и запись владельца CNPG с пустым полем пароля. Проверка их структуры не доказывает отсутствие сохранённого пароля внутри PostgreSQL. Для служебного OIDC Zot в этом изолированном Kind доступ к открытым документам обнаружения Kubernetes предоставлен анонимному субъекту через стандартную роль `system:service-account-issuer-discovery`. Это отдельное решение для стенда.

Контейнерный `postStart` OpenBao создаёт `prt-openbao/openbao-shamir`. Любой читатель одного этого объекта получает все пять долей при пороге три. Схема предназначена только для Kind. Для production требуется независимая защита материалов восстановления. Первоначальный Issuer сохраняется только в контуре запуска и продления самого OpenBao. Рабочую пару выдаёт PKI OpenBao. Эту схему требуется отдельно проверить при истечении сертификатов.

[Предыдущая ревизия с 40 установками и остановкой на первом worker](https://github.com/PRO-Robotech/iori/blob/ae57156ba843180f6aaebf308d9016f254038fb4/docs/deployment/openbao-kind.md) · [Разделение ответственности](../product/production/openbao-platform.md) · [Развёртывание платформы](platform.md)
