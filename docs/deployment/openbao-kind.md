# Iori и OpenBao на чистом Kind

## Статус ревизии `56120f41`

16 декабря 2026 года на `56120f41f692825d0f5f5561cab735ad156087ca` **установлены все 40 релизов** из одного проверенного пакета. Приёмка пользовательского пути остановилась на получении тестового письма. Ревизия остаётся инженерной. При дефекте установки исправьте поставку и повторите последовательность с чистого Kind.

## Входы установки

* Для этого пакета SHA-256 файла `SHA256SUMS` равен `629b0e515b3ebd28c50591ff193117459c5032c7fb59d2e6de669b6b4691b8eb`. Это контрольная сумма для идентификации среза. Подпись production v1 ещё не проверена.
* Kind 0.32.0, Helm 4.2.4, один узел `kindest/node:v1.36.1@sha256:3489c7674813ba5d8b1a9977baea8a6e553784dab7b84759d1014dbd78f7ebd5`. Используйте [профиль создания Kind](../../deploy/kind-mvp/prerequisites/kind-openbao.yaml) из **собранного пакета**. Он включает каталог `node` с настройкой kubelet для этого digest служебного образа, каталог `admission` для API-сервера и исполняемые файлы из `bin`. Системные DNS, CNI и StorageClass предоставляет Kind. Service CIDR равен `10.96.0.0/16`, адрес `10.96.0.50` выделен Zot.
* [Опись чартов](../../deploy/kind-mvp/prerequisites/artifacts.tsv) фиксирует источники, версии и SHA-256. Зафиксированы cert-manager 1.21.3, CNPG 0.30.0 с оператором 1.31.0, OpenBao 0.30.8 с сервером 2.7.3, Zot 0.1.124 с образом 2.1.24, Envoy Gateway 1.10.1, Victoria Metrics Operator 0.69.0 и Kyverno 3.10.0. У Zot поле appVersion в архиве отличается от запускаемого образа. Образ закреплён в values.
* Kaname закреплён на `f564026b1a9776b19a08a781a6ddbbd8fe239764`. Чарт `kaname-installation-0.1.12.tgz` имеет SHA-256 `d9fb71f25665be5cf3d5fb2b1122d571a3906efdbde355553b0d183810506541`. Сборка этого чарта из исходников повторена побайтово. Публикацию модели выполняют типизированные команды адаптера и штатный мигратор Kaname.
* Образы поставки должны быть доступны до запуска внутрикластерного Zot через отдельный TLS-реестр. Проверенный адрес тестового реестра в этой сети Docker — `172.18.0.2:30555`. В `IORI_BOOTSTRAP_REGISTRY` укажите адрес реестра в формате `IPv4:порт`. В `IORI_BOOTSTRAP_REGISTRY_IP` укажите его IP, в `IORI_BOOTSTRAP_REGISTRY_CA` путь к открытому сертификату его CA. Каталог `certs.d` рядом с распакованным пакетом содержит настройки публичного доверия узла к этому реестру. Ссылки в таблице дополните префиксом реестра и косой чертой. Ключи, пароли и пользовательские токены в параметры Helm не передаются.

| Переменная | Репозиторий и digest linux/amd64 |
|---|---|
| `IORI_ADAPTER_IMAGE` | `iori/iori-adapter@sha256:7a276eef304914dd5fc3ba9ee73c221f875e7eb02f65f52094b536c215eea3d5` |
| `IORI_ADMIN_IMAGE` | `iori/iori-admin@sha256:f0ab33bafd13a6e0ef2d45048d9884d75b6be485547987f8f4bfe83df1e9b1fa` |
| `IORI_CONTROLLER_IMAGE` | `iori/iori-controller@sha256:834fa9ba7d9f3c9a79d420982ebf124a1cef35df6c777bd56bc34c69b5c396db` |
| `IORI_API_IMAGE` | `iori/iori-api@sha256:6e8c5d17252ebc3128b5270027c77430439a37315a729715fa26fb8d00dc074c` |
| `IORI_PROJECTION_IMAGE` | `iori/iori-vault-projection-owner@sha256:c2a045ea03b3cb7da39a801d02b1b6c9ca2194bda9b541ada5ac2dea9d351165` |
| `IORI_CARRIER_IMAGE` | `iori/iori-launch-init@sha256:0e0a31579e3b35fb810f8e3113f4fbf0b0dc0b36b53a9f28a27c7f059f76a9dc` |
| `IORI_WAL_IMAGE` | `iori/iori-wal-owner@sha256:bb6a2d11a12b2c9b0e15acc7e0e32727190af0907106d5c8a3cd8eaf45f5fbc8` |
| `IORI_PUBLISHER_TOOLING_IMAGE` | `iori/iori-launch-init-publisher-tools@sha256:9175dca89d06299c41885ba7d1c20d6e7038acb91258e98ad6153a341cb38545` |
| `KANAME_IMAGE` | `iori/kaname@sha256:b41b56829cc204f914df7cf03f3171129ee6ce223aeeb1ced2b53c1b4a51a90b` |

Для проверки пользовательского импорта в тестовом реестре подготовлен одноархитектурный образ `iori/imports/alpine@sha256:d56c381f961d307a21b3ca004cf1e3910f106644aefb1f43e654c8a56c4fd395`. К ссылке добавляется тот же адрес реестра. Для запуска системных служб этот тестовый образ не требуется.

## Последовательность для ревизии `56120f41`

Рабочий каталог — `deploy/kind-mvp/prerequisites` распакованного пакета. Для создания чистого Kind в этом испытании использована команда `kind create cluster --config kind-openbao.yaml --name iori-bao17-01a27eab --wait 180s` с отдельным kubeconfig. Сверьте контекст с именем нового кластера. Дальнейшее развёртывание состоит исключительно из установок Helm. Дождитесь успешного завершения каждой команды. В профилях Kaname и Iori задание `bao-agent-keys` начинает работу при появлении первой реплики. Следующий релиз устанавливается после возврата `helm install --wait` без отдельного ожидания Job.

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
helm install --create-namespace --wait --timeout 5m bao-certificates helm/bao-certificates -n prt-oci-publish --set-string adapterImage="$IORI_ADAPTER_IMAGE"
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
helm install --create-namespace --wait --timeout 10m iori-launch-publisher helm/launch-publisher -n prt-zot --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.image="$IORI_CARRIER_IMAGE" --set-string source.ip="$IORI_BOOTSTRAP_REGISTRY_IP" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
helm install --create-namespace --wait --timeout 5m application-publisher helm/application-publisher -n prt-oci-publish --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.registry="$IORI_BOOTSTRAP_REGISTRY" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
helm install --create-namespace --wait --timeout 5m bao-agent-keys helm/bao-agent-keys -n prt-iori --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 12m iori ../../iori -n prt-iori --skip-crds -f iori-openbao.yaml --set-string kindApplication.sourceRevision=56120f41f692825d0f5f5561cab735ad156087ca --set-string kindApplication.images.api="$IORI_API_IMAGE" --set-string kindApplication.images.controller="$IORI_CONTROLLER_IMAGE" --set-string kindApplication.images.adapter="$IORI_ADAPTER_IMAGE" --set-string kindApplication.images.admin="$IORI_ADMIN_IMAGE" --set-string kindApplication.images.projection="$IORI_PROJECTION_IMAGE" --set-string kindApplication.images.carrier="$IORI_CARRIER_IMAGE" --set-string kindApplication.images.wal="$IORI_WAL_IMAGE" --set-string kindApplication.kanameImage="$KANAME_IMAGE"
```

У Envoy параметр `--no-hooks` отключает штатное создание закрытых ключей в Helm. Имена TLS Secret заполняет cert-manager. Для PostgreSQL и API Iori параметр `--skip-crds` позволяет использовать уже установленные CRD релиза `iori-wal-record`. Схема PostgreSQL Iori мигрирует в init-контейнере того же Pod API. Разрешение перехода к записи зависит от владельца `WALAdmission`.

## Свидетельства и недостающие проверки

Сборке предшествовали проверки 17 пакетов Go с детектором гонок и проверки чартов. Публикация и последующее чтение двух видов подписей проверены на изолированных Zot 2.1.24 и Cosign 3.1.6. Результаты самостоятельного теста не подтверждают запуск заданий внутри Kind.

| Проверка на этой ревизии | Наблюдение |
|---|---|
| Helm и готовность | Все 40 релизов имеют статус `deployed`. После проверки перезапуска готовы все 31 работающий Pod в системных пространствах `prt-*`, ещё 8 успешно завершены |
| Секреты и сертификаты | В манифестах и хуках 40 релизов отсутствуют ресурсы Secret. В них и в сохранённых входных значениях не обнаружены маркеры закрытого ключа и начального root-токена. Готовы 110 из 110 Certificate и 108 из 108 Issuer |
| PostgreSQL и допуск | В `prt-iori` один Cluster и два готовых экземпляра. У primary ожидаемое и фактическое число синхронных реплик 1. Одна потоковая реплика, один активный физический слот. У `WALAdmission/iori-mvp` установлено `spec.active=true` |
| Подпись платформенного образа | Завершён Job публикации. Он проверил digest и подпись при чтении из Zot и запечатал `ConfigMap/iori-launch-publisher` |
| Повторный запуск | После замены Pod OpenBao снял печать на прежнем PVC. Идентификаторы и версии долей Shamir и открытого доверия PKI не изменились. После замены Pod Kaname прежними остались квитанции и отпечаток JWKS по HTTPS |
| Iori | Обе реплики API заменены последовательно. В каждом новом Pod Agent завершился с кодом 0, а миграционный init-контейнер с `restartPolicy: Always` стал готов. Квитанции трёх OAuth-клиентов и создания ключей не изменились. У `iori-controller` на холодном старте было два перезапуска при недоступности хранилища планов |
| Публичный вход | Страницы регистрации, входа и OAuth discovery ответили HTTP 200 через Envoy с проверкой сертификата. Регистрация через `admin attach` дошла до запроса кода из письма. Mailpit слушает только IP Pod. Попытка открыть его интерфейс через локальный проброс порта не дошла до TLS |
| Открыто | Подтверждение адреса, MFA, три входа, пользовательские права, импорт образа, доставка значений через инжектор Iori, развёртывание и состояние ревизии. Состояние `deployed` этих результатов не подтверждает |

Шаги 37 и 38 разделяют издателей служебного и прикладного образов. Сервис импорта ожидает решение Kaname для конкретного пользователя и приложения. [Контракт импорта](../product/production/image-import.md) · [Приёмка из Pod admin](cli.md#работа-через-iori-admin-0)

За пределами Helm сертификаты сохраняются в TLS Secret. У cert-manager есть служебный CA вебхука. В каждом namespace базы контроллер профиля создаёт открытый CA и запись владельца CNPG с пустым полем пароля. Проверка их структуры не доказывает отсутствие сохранённого пароля внутри PostgreSQL. Для служебного OIDC Zot в этом изолированном Kind доступ к открытым документам обнаружения Kubernetes предоставлен анонимному субъекту через стандартную роль `system:service-account-issuer-discovery`. Это отдельное решение для стенда.

Контейнерный `postStart` OpenBao создаёт `prt-openbao/openbao-shamir`. Любой читатель одного этого объекта получает все пять долей при пороге три. Схема предназначена только для Kind. Для production требуется независимая защита материалов восстановления. Слушатель OpenBao пока использует сертификат запуска. Переключение на выпущенный `tls-openbao-server` ещё предстоит проверить.

[Предыдущая ревизия и результаты 35 успешных установок](https://github.com/PRO-Robotech/iori/blob/6ac7ca10f214cfa44e6274a1a2bf39e33db13080/docs/deployment/openbao-kind.md) · [Разделение ответственности](../product/production/openbao-platform.md) · [Развёртывание платформы](platform.md)
