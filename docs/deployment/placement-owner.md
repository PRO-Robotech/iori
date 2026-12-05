# Владелец размещения Iori

`iori-placement-owner` обслуживает два внутренних метода Iori по mTLS. `/v1/plan-assignment` возвращает полный набор защищаемых целей окружения. `/v1/resolve-read-targets` выбирает владельца для каждого наблюдения по точному селектору. Процесс читает закреплённый профиль площадки. Контроллер использует приватное API Iori и применяет изменения через владельцев эффектов. [Контракт размещения](../product/production/platform-adapters.md#d6-пакетный-read-back)

## Границы фиксированного контура

Для каждого Environment оператор площадки закрепляет полный набор целей **до первого физического эффекта**. При подключении существующего окружения этот набор подтверждается по журналам владельцев, включая выданные команды с неизвестным исходом и замещённые `pending` назначения. Все физические записи должны проходить через закреплённые владельцев и их ограждения. Список Kubernetes-объектов показывает видимые эффекты и сам по себе не подтверждает полноту ранее выданных разрешений.

В этом профиле обычные workload и Job получают по одному точному владельцу на Environment, если соответствующий класс включён. Маршруты закрепляются по паре `routeId, routeVersion`. `targets` включает текущих и прежних владельцев, чтобы при смене контроллера барьер охватил весь набор, даже если ни один компонент сейчас не использует прежнюю цель. Переезд между активными целями требует процедуры с независимым подтверждением завершения старых команд и новым планом. При неизвестной цели или неполном инвентаре переход закрывается.

## Материалы установки

Оператор готовит `policy.json`. Ниже профиль одного окружения. `readers` содержит точные SPIFFE URI клиентских сертификатов Iori, а `controllers` содержит канонические ID допущенных сервисных аккаунтов Kaname. Профиль привязан к полному адресу Environment.

```json
{
  "version": 1,
  "installationId": "site-a",
  "profiles": [
    {
      "address": {
        "accountId": "account-a",
        "projectId": "project-a",
        "applicationId": "iap-00000000000000001",
        "environmentId": "ien-00000000000000001"
      },
      "readers": ["spiffe://site.example/iori/placement"],
      "controllers": ["controller-a", "controller-b"],
      "targets": [
        {"kind": "workloads", "targetId": "workload-a"},
        {"kind": "workloads", "targetId": "workload-history"},
        {"kind": "jobs", "targetId": "jobs-a"},
        {"kind": "routes", "targetId": "routes-a"}
      ],
      "workloadTargetId": "workload-a",
      "jobTargetId": "jobs-a",
      "routes": [{"routeId": "catalog", "routeVersion": "v1", "targetId": "routes-a"}]
    }
  ]
}
```

Для снятого workload владелец размещения публикует `retiredWorkloads` по подтверждённой независимой истории слотов. Запись связывает `componentId`, `componentKind`, `removedAtRevision`, `placementSnapshotId`, `generation`, `specRevision`, выбранный `targetId` и полный `slots` с `targetId`, `clusterId`, `namespaceUid`, `deploymentUid`. Счётчики записываются десятичными строками. Приложите пустой `slots` только при подтверждённом отсутствии допущенных слотов. Сервис вычисляет `coverageDigest` из списка, а владелец read-back отдельно подтверждает исход для каждого слота. Сохраняйте ранее выпущенные снимки, пока их отчёты используются.

Положите `config.json` и `policy.json` вместе с `tls.crt`, `tls.key` и `ca.crt` в защищённый каталог `IORI_PLACEMENT_MATERIAL`. В `config.json` задайте `version=1`, тот же `installationId`, `timeout` до `3s` и `listen.address=0.0.0.0:8443`. `listen.certificateFile`, `listen.keyFile`, `listen.clientCAFile` и `policyFile` указывают на абсолютные пути под `/var/run/iori/placement-owner`. В `policySha256` укажите 64 строчных hex-символа SHA-256 точных байтов `policy.json`. Сертификат сервера должен содержать DNS-имя Service и SPIFFE URI, закреплённый в конфигурации Iori.

## Запуск и сверка

Возьмите `iori-placement-owner` из проверенного пакета v14, опубликуйте образ в целевом реестре и сверьте digest. Создайте неизменяемый Secret с отдельным именем для каждой редакции политики. Разрешите соединения из namespace и Pod с точной меткой Iori API.

```bash
kubectl -n "$IORI_PLACEMENT_NAMESPACE" create secret generic "$IORI_PLACEMENT_SECRET" \
  --from-file="$IORI_PLACEMENT_MATERIAL" --dry-run=client -o json \
  | jq '.immutable = true' | kubectl create -f -
python3 scripts/render-release-components.py placement-owner --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_PLACEMENT_NAMESPACE" --image-repository "$IORI_PLACEMENT_IMAGE_REPOSITORY" \
  --secret "$IORI_PLACEMENT_SECRET" --peer 'control-plane:app.kubernetes.io/name=iori-api' \
  > "$IORI_PLACEMENT_MANIFEST"
kubectl apply -f "$IORI_PLACEMENT_MANIFEST"
kubectl -n "$IORI_PLACEMENT_NAMESPACE" rollout status deployment/iori-placement-owner
```

В `platform.placement.owner` API укажите `origin` HTTPS Service, `peerUri` сервера и `tls` с клиентской парой и CA. `platform.placement.timeout` ограничивает общий бюджет вызова. Для каждой цели в профиле закрепите читателя эффекта и ключ проверки барьера в конфигурации Iori. При первой установке проверьте доступ NetworkPolicy в целевом CNI и отказ соседнего Environment. При смене контроллера сверьте точное поколение, всю совокупность целей до и после смены и подписи владельцев. Разрешение селектора подтверждает адрес владельца. Состояние workload, реальный трафик и результаты Job проверяются отдельными read-back. [Операции контроллера](../product/production/api-contract.md#операции-контроллера-и-оператора) · [Живая приёмка](../product/production/quality.md#живые-условия-d1d6-и-сквозные-прогоны)
