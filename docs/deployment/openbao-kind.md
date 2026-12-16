# Iori и OpenBao на чистом Kind

## Статус ревизии `3a4cd673`

16 декабря 2026 года проверен пакет Iori `3a4cd67306335261804f4df1b1694c8239147417`. Из 38 запланированных установок **35 завершились успешно**. На шаге 36 задание публикации служебного образа остановилось при подписи Cosign. Шаги 37 и 38 не запускались. Этот срез нельзя использовать для выпуска. При отказе остановите установку, исправьте поставку и начните с чистого кластера.

## Входы установки

* Для этого пакета SHA-256 файла `SHA256SUMS` равен `fe70b48facf2828b689d373edb2c081971cf28adb1bd977bc3516630ce660abf`. Это контрольная сумма для идентификации среза. Подпись production v1 ещё не проверена.
* Kind 0.32.0, Helm 4.2.4, один узел `kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5`. Используйте [профиль создания Kind](../../deploy/kind-mvp/prerequisites/kind-openbao.yaml) из **собранного пакета**. Он включает каталог `node` с настройкой kubelet для этого digest служебного образа, каталог `admission` для API-сервера и исполняемые файлы из `bin`. Системные DNS, CNI и StorageClass предоставляет Kind. Service CIDR равен `10.96.0.0/16`, адрес `10.96.0.50` выделен Zot.
* [Опись чартов](../../deploy/kind-mvp/prerequisites/artifacts.tsv) фиксирует источники, версии и SHA-256. Установлены cert-manager 1.21.3, CNPG 0.30.0 с оператором 1.31.0, OpenBao 0.30.8 с сервером 2.7.3, Zot 0.1.124 с образом 2.1.24, Envoy Gateway 1.10.1, Victoria Metrics Operator 0.69.0 и Kyverno 3.10.0. У Zot поле appVersion в архиве отличается от запускаемого образа. Образ закреплён в values.
* Kaname закреплён на `f564026b1a9776b19a08a781a6ddbbd8fe239764`. Чарт `kaname-installation-0.1.12.tgz` имеет SHA-256 `d9fb71f25665be5cf3d5fb2b1122d571a3906efdbde355553b0d183810506541`. Сборка этого чарта из исходников повторена побайтово. Публикацию модели выполняют типизированные команды адаптера и штатный мигратор Kaname.
* Образы поставки должны быть доступны до запуска внутрикластерного Zot через отдельный TLS-реестр. Проверенный адрес тестового реестра в этой сети Docker — `172.18.0.2:30555`. Это локальный адрес стенда. В `IORI_BOOTSTRAP_REGISTRY_IP` укажите его IP, в `IORI_BOOTSTRAP_REGISTRY_CA` путь к открытому сертификату его CA. Каталог `certs.d` рядом с распакованным пакетом содержит настройки публичного доверия узла к этому реестру. Ссылки в таблице дополните префиксом реестра и косой чертой. Ключи, пароли и пользовательские токены в параметры Helm не передаются.

| Переменная | Репозиторий и digest linux/amd64 |
|---|---|
| `IORI_ADAPTER_IMAGE` | `iori/iori-adapter@sha256:5c8482a5f4804123450cf9b3c5454a16548ee9da9ecb8e17feedee79290e1dcf` |
| `IORI_ADMIN_IMAGE` | `iori/iori-admin@sha256:c6a3eba359a55e67fd580f77b2b5493bd074d056321af82b20625ce5df280608` |
| `IORI_CONTROLLER_IMAGE` | `iori/iori-controller@sha256:8cdf574c5e3a3c12ae8c2bef8b37a83fd0480a616abb9e64ec3b12fc16c2c23b` |
| `IORI_API_IMAGE` | `iori/iori-api@sha256:b5ca7c360d4aa9778de8689c9e5d249d0dfc5623bd7c4c2bdd3de80d39c80f4b` |
| `IORI_PROJECTION_IMAGE` | `iori/iori-vault-projection-owner@sha256:eb04e182c74e4fd6e21cb748e255cacdf7a074e0ff5cd0fe25d1d5b96dc1ce2f` |
| `IORI_CARRIER_IMAGE` | `iori/iori-launch-init@sha256:cfad1a86fdc9585bff0e4628f7d5c0b7285e3a49b1596cbb3364651c391df9d3` |
| `IORI_WAL_IMAGE` | `iori/iori-wal-owner@sha256:2f5cdde2f18fa74cf8afda3c2be10bc3a64170a4b4f00d8f26ebf9d6d7375079` |
| `IORI_PUBLISHER_TOOLING_IMAGE` | `iori/iori-launch-init-publisher-tools@sha256:9175dca89d06299c41885ba7d1c20d6e7038acb91258e98ad6153a341cb38545` |
| `KANAME_IMAGE` | `iori/kaname@sha256:b41b56829cc204f914df7cf03f3171129ee6ce223aeeb1ced2b53c1b4a51a90b` |

## Последовательность для ревизии `3a4cd673`

Рабочий каталог — `deploy/kind-mvp/prerequisites` распакованного пакета. Для создания чистого Kind в этом испытании использована команда `kind create cluster --config kind-openbao.yaml --name iori-bao16-01a27eab --wait 180s` с отдельным kubeconfig. Сверьте контекст с именем нового кластера. Дальнейшее развёртывание состоит исключительно из установок Helm. Дождитесь успешного завершения каждой команды. В профилях Kaname и Iori задание `bao-agent-keys` начинает работу при появлении первой реплики. Следующий релиз устанавливается после возврата `helm install --wait` без отдельного ожидания Job.

### Успешные шаги 1–35

```sh
helm install --create-namespace --wait --timeout 5m cert-manager helm/cert-manager-v1.21.3.tgz -f cert-manager.yaml -n prt-cert-manager
helm install --create-namespace --wait --timeout 5m iori-kind-certificates helm/kind-certificates -n prt-cnpg --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m cnpg helm/cloudnative-pg-0.30.0.tgz -f cloudnative-pg.yaml -n prt-cnpg
helm install --create-namespace --wait --timeout 5m iori-kind-certificates helm/kind-certificates -n prt-openbao --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m openbao-materials helm/provider-materials --set profile=openbao -n prt-openbao
helm install --create-namespace --wait --timeout 5m openbao helm/openbao-0.30.8.tgz -f openbao.yaml -f openbao-kind.yaml --set-string ioriAdapterImage="$IORI_ADAPTER_IMAGE" -n prt-openbao
helm install --create-namespace --wait --timeout 5m openbao-platform-controller helm/bao-platform-controller -n prt-openbao --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-openbao --set kindAdmission=true --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-zot --set kindZotTrust=true --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m zot-ca helm/provider-materials -n prt-zot --set profile=zot-public
helm install --create-namespace --wait --timeout 5m zot helm/zot-0.1.124.tgz -n prt-zot -f zot-workload-identity.yaml
helm install --create-namespace --wait --timeout 5m gateway-api-crds helm/gateway-api-crds-1.6.1.tgz -n prt-envoy
helm install --create-namespace --wait --timeout 5m envoy-crds helm/envoy-crds-1.10.1.tgz -n prt-envoy
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-envoy --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m envoy helm/gateway-helm-v1.10.1.tgz -n prt-envoy --no-hooks -f envoy-gateway.yaml --set topologyInjector.enabled=false,config.envoyGateway.provider.kubernetes.proxyTopologyInjector.disabled=true
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-envoy --set-string adapterImage="$IORI_ADAPTER_IMAGE"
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
helm install --create-namespace --wait --timeout 5m openbao-jwt-authority helm/openbao-jwt-bootstrap -n prt-openbao --set baoCertificates=true --set-string installationId=iori-mvp
helm install --create-namespace --wait --timeout 5m iori-kind-identity helm/kind-identity -n prt-kaname --set-string image="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-kaname --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 12m kaname helm/kaname-installation-0.1.12.tgz -n prt-kaname -f kind-kaname.yaml -f helm/kind-identity/kaname-publication.yaml --set-string kaname.image="$KANAME_IMAGE" --set-string publication.adapterImage="$IORI_ADAPTER_IMAGE" --set-file "publication.manifests.iori\.iam\.yaml=../../../contracts/kaname-catalog.iam.yaml" --set-file "publication.manifests.iori-installation\.iam\.yaml=../../../contracts/kaname-installation.iam.yaml"
helm install --create-namespace --wait --timeout 5m kaname-auth-edge helm/kaname-auth-edge -n prt-kaname --set enabled=true,catalogReadsEnabled=true,childRegistrationEnabled=true,membership.enabled=true,projectGrants.enabled=true --set-string membership.audience=https://kaname.prt-kaname.svc.cluster.local:9096,membership.requiredAcr=2 --set-string projectGrants.audience=https://kaname.prt-kaname.svc.cluster.local:9096,projectGrants.requiredAcr=2
```

### Шаг 36 с ошибкой подписи

```sh
helm install --create-namespace --wait --timeout 10m iori-launch-publisher helm/launch-publisher -n prt-zot --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.image="$IORI_CARRIER_IMAGE" --set-string source.ip="$IORI_BOOTSTRAP_REGISTRY_IP" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
```

### Завершение последовательности после успешной подписи

Эти команды фиксируют оставшиеся зависимости. На данной ревизии их запуск после неуспешного шага 36 запрещён.

```sh
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 12m iori ../../iori -n prt-iori --skip-crds -f iori-openbao.yaml --set-string kindApplication.sourceRevision=3a4cd67306335261804f4df1b1694c8239147417 --set-string kindApplication.images.api="$IORI_API_IMAGE" --set-string kindApplication.images.controller="$IORI_CONTROLLER_IMAGE" --set-string kindApplication.images.adapter="$IORI_ADAPTER_IMAGE" --set-string kindApplication.images.admin="$IORI_ADMIN_IMAGE" --set-string kindApplication.images.projection="$IORI_PROJECTION_IMAGE" --set-string kindApplication.images.carrier="$IORI_CARRIER_IMAGE" --set-string kindApplication.images.wal="$IORI_WAL_IMAGE" --set-string kindApplication.kanameImage="$KANAME_IMAGE"
```

У Envoy параметр `--no-hooks` отключает штатное создание закрытых ключей в Helm. Имена TLS Secret заполняет cert-manager. Для PostgreSQL и API Iori параметр `--skip-crds` позволяет использовать уже установленные CRD релиза `iori-wal-record`. Схема PostgreSQL Iori мигрирует в init-контейнере того же Pod API. Разрешение перехода к записи зависит от владельца `WALAdmission`.

## Свидетельства и недостающие проверки

| Область | Результат на `3a4cd673` |
|---|---|
| Helm | 35 релизов `deployed`, один `failed`. По всей сохранённой истории этих 36 релизов в манифестах и хуках нет ресурсов `Secret`. В сохранённых параметрах и манифестах отсутствуют маркеры закрытых ключей и начального root-токена |
| Сертификаты | 107 из 107 `Certificate` и 105 из 105 `Issuer` готовы. Сертификаты приложений выпускаются через PKI OpenBao. Первичный выпуск CNPG и OpenBao, а также вебхуки Victoria и Kyverno используют собственные профили cert-manager |
| Службы платформы | Доступны два контейнера контроллера OpenBao, Zot и доставка его CA, оба контейнера прокси Envoy, VMSingle, VLSingle и четыре контроллера Kyverno. У `public-gw` выставлен `Programmed=True` |
| PostgreSQL Iori | Один Cluster, 2/2 экземпляра здоровы. На primary метрики expected и observed для синхронной реплики равны 1. Активен один физический слот, наблюдается одна потоковая реплика |
| Kaname | 2/2, Agent завершился с кодом 0. Подготовка базы, запись каталога, подтверждение в БД и публикация неизменяемой квитанции успешны. У HTTPRoute входа `Accepted=True` и `ResolvedRefs=True`. Пользовательский вход пока не проверен |
| Публикация Zot | Задание подтвердило исходный и целевой digest. Все три попытки остановлены на подписи. Успешная публикация подписанного образа не подтверждена |
| Iori | `WALAdmission/iori-mvp` создан. Работа владельца, API, миграция в его Pod, а также сквозной путь от регистрации до запуска workload не проверены |

За пределами Helm сертификаты сохраняются в TLS Secret. У cert-manager есть служебный CA вебхука. В каждом namespace базы контроллер профиля создаёт открытый CA и запись владельца CNPG с пустым полем пароля. Проверка их структуры не доказывает отсутствие сохранённого пароля внутри PostgreSQL. Для служебного OIDC Zot в этом изолированном Kind доступ к открытым документам обнаружения Kubernetes предоставлен анонимному субъекту через стандартную роль `system:service-account-issuer-discovery`. Это отдельное решение для стенда.

Контейнерный `postStart` OpenBao создаёт `prt-openbao/openbao-shamir`. Любой читатель одного этого объекта получает все пять долей при пороге три. Схема предназначена только для Kind. Для production требуется независимая защита материалов восстановления. Слушатель OpenBao пока использует сертификат запуска. Переключение на выпущенный `tls-openbao-server` ещё предстоит проверить.

[Предыдущий прогон до Kaname с проверкой перезапуска](https://github.com/PRO-Robotech/iori/blob/cbe2b0c95c509c7b72f14739c092956487527ac5/docs/deployment/openbao-kind.md) · [Разделение ответственности](../product/production/openbao-platform.md) · [Развёртывание платформы](platform.md)
