# Чтение фактического состояния Deployment

## Проверка открытого fence при синхронизации ACL

Включите `proxy.enabled` и `proxy.fence.enabled` в релизе Iori. Профиль задаёт установку, кластер, ID контроллера и его домашний Account, доверие к kube-apiserver и mTLS-удостоверения читателей. В `proxy.fence.readers.aclController` укажите URI ACL-контроллера. В `walOwner.allowedCallers.workloadFenceReadback` закрепите URI и SHA-256 SPKI отдельного клиентского сертификата для чтения WAL. Используйте образ `iori-adapter` того же SHA и digest, что и остальные адаптеры в `iori-proxy`.

Читатель доступен внутри `prt-iori` по адресу `https://iori-workload-fence-readback.prt-iori.svc.cluster.local:443`. ACL-контроллер использует этот адрес в `deployment.fenceOwner.origin`. Установка не требует заранее созданных приложений. При запросе прокси берёт точный UID Deployment из подтверждённого снимка в `iori-postgres`. Он сверяет Namespace аккаунта, Deployment окружения и ServiceAccount приложения с Kubernetes. Если ограждение закрыто, есть незавершённая запись или снимок изменился во время чтения, прокси возвращает, что состояние подтвердить не удалось.

Для чтения используются отдельная роль PostgreSQL `iori_workload_fence_reader` и проецируемый токен ServiceAccount прокси с правом `get` на Namespace, Deployment и ServiceAccount. Синхронизацию прав выполняет ACL-контроллер после проверки текущего назначения и решения Kaname.

Для `deployment.managedAcl` контроллер ACL читает декларацию через свой существующий mTLS-клиент `runtime`. Приватный `POST /v1/read-workload-vault-target` проверяет зарегистрированную область workload и `targetId` в `workloadEnrollments`. Iori перепроверяет регистрацию Kaname и текущую ревизию назначения. Доверенный клиент получает каноническую декларацию только своего закреплённого Environment, сверяет её дайджест и выбирает зарегистрированный компонент. Допуск субъекта workload к значениям по-прежнему решается через проверку конкретных привязок в Kaname.

При включённом `runtime.workloadEnrollment` оба приватных маршрута workload дополнительно проверяют текущую запись приложения в PostgreSQL. Кластер и аудитория берутся из этого же профиля. Iori сверяет ID учётки Kaname, ID ключа и срок действия записи. Замена ключа, истечение срока или подтверждённое отсутствие записи закрывают прежний допуск. Ошибка чтения возвращает `503`, чтобы контроллер ACL мог повторить проверку.

### Обнаружение приложений для ACL-контроллера

Для динамического профиля укажите `vaultProjectionAuthority.nativeWorkloads` в конфигурации API. Закрепите `callerUri` выделенного клиента ACL-контроллера, `controllerSubjectId` выделенной учётки Kaname и профиль доставки. В `fence` укажите TLS-материалы читателя API с URI из `proxy.fence.readers.api` и ожидаемый URI сервера прокси.

В `vaultProjection.reconcile.configurationJSON` задайте `nativeWorkloads` с настройками рендера, реестра образов, аудиторией токена Pod и TLS-материалами читателя ACL с URI из `proxy.fence.readers.aclController`. Закрепите отдельные mTLS-удостоверения для `runtimeBindingAuthority` и чтения пользовательской проекции. Helm берёт общий кластер, цель, домашний Account и адрес прокси из `proxy.fence`. Параметры Namespace, ServiceAccount, Deployment и ключа Kaname приходят из Iori во время сверки.

ACL-контроллер собирает окружения одного приложения в общий набор правил для текущего ключа. Недоступность каталога или смена UID останавливает запись неполной политики. Снятие старой политики требует отдельного подтверждения по истории ключей. Пустая страница списка активных окружений такого подтверждения не даёт.

При ожидающем или устаревшем назначении ответ содержит координаты и состояние без декларации. Подтверждённое удаление регистрации или назначения возвращается отдельным результатом. ACL-контроллер снимает правила при таком ответе и обрабатывает недоступность источника как ошибку чтения.

## Наблюдение закреплённого Deployment

`iori-adapter kubernetes --config /var/run/iori/kubernetes/config.json` запускает отдельный read-only процесс. У него собственный ServiceAccount, удостоверение mTLS и сетевой доступ к kube-apiserver. Вход разрешён только удостоверению Iori API, закреплённому в `listener.callerUri`.

Конфигурация версии 1 закрепляет `installationId`, `targetId`, таймаут до `3s`, адрес и TLS-материалы в `listener.listen`, а также `kubernetes.origin`, `caFile` и абсолютный `tokenFile`. В `slot` укажите точные `accountId`, `projectId`, `applicationId`, `environmentId`, `componentId`, `clusterId`, `namespaceUid`, `serviceAccountUid`, `deploymentName`, `deploymentUid` и `selectorLabels`. Имя namespace равно ID аккаунта, имя ServiceAccount приклада равно ID приложения. В качестве Kubernetes-учётных данных адаптера используйте отдельный проецируемый токен с аудиторией kube-apiserver. Выдайте адаптеру `get` для закреплённых Namespace, ServiceAccount и Deployment и `list` для ReplicaSet и Pod в этом namespace.

## Установка из пакета v32

Опубликуйте OCI-образ `iori-adapter` из проверенного пакета с сохранением digest. В `config.json` задайте адрес listener `0.0.0.0:8443`, путь `/var/run/iori/kubernetes-identity/token` для `kubernetes.tokenFile` и пути к доверенным материалам под `/var/run/iori/kubernetes`. Укажите DNS-имя Service в SAN сертификата адаптера. Включите в сертификат отдельный URI удостоверения. Параметр `--peer` указывает точный namespace и метку Pod Iori API для входящей NetworkPolicy. Подставьте те же имена Namespace, ServiceAccount и Deployment, которые закреплены в конфигурации слота.

```bash
kubectl -n "$IORI_NAMESPACE" create secret generic "$IORI_READBACK_SECRET" \
  --from-file=config.json --from-file=tls.crt --from-file=tls.key \
  --from-file=iori-api-ca.crt --from-file=kubernetes-ca.crt
python3 scripts/render-release-components.py kubernetes-readback --release "$IORI_BUNDLE/release.json" \
  --namespace "$IORI_NAMESPACE" --name "$IORI_READBACK_NAME" --secret "$IORI_READBACK_SECRET" \
  --image-repository "$IORI_ADAPTER_REPOSITORY" --peer "$IORI_NAMESPACE:app.kubernetes.io/name=iori-api" \
  --workload-namespace "$IORI_ACCOUNT_ID" --workload-service-account "$IORI_APPLICATION_ID" \
  --workload-deployment "$IORI_DEPLOYMENT" --kubernetes-token-audience "$KUBERNETES_TOKEN_AUDIENCE" \
  > kubernetes-readback-k8s.json
kubectl apply -f kubernetes-readback-k8s.json
kubectl -n "$IORI_NAMESPACE" rollout status "deployment/$IORI_READBACK_NAME" --timeout=2m
```

Рендерер устанавливает отдельный ServiceAccount, Service, NetworkPolicy, Deployment и пары RBAC. Используйте операторский namespace, где право создавать Pod принадлежит администрации площадки. Задайте отдельное имя адаптера для каждого физического слота. В namespace аккаунта RBAC разрешает `list` для Pod и ReplicaSet, а сам адаптер отбирает их по меткам и владельцу. Проверяйте доступ с выданной идентичностью адаптера, включая отказ чтения Secret и доступа к соседнему namespace. При переводе слота в другой аккаунт создайте новую установку адаптера. После переключения удалите прежние привязки и ServiceAccount, чтобы отозвать выданные права.

Приватный запрос `POST /v1/kubernetes/deployment:observe` содержит `version: 1`, полную область `scope`, `generation`, `revision`, `replicas`, `commandMarker`, `launchPlanDigest`, `profileDigest` и точную `manifestReference` выбранной платформы OCI. Область равна закреплённой установке, цели, аккаунту, проекту, приложению, окружению, компоненту и кластеру. Адрес кластера и имена читаемых объектов берутся из доверенной конфигурации процесса.

Адаптер проверяет UID Namespace, ServiceAccount, Deployment и ReplicaSet, актуальность наблюдаемой Kubernetes-генерации, принадлежность Pod и метки утверждённого плана. Для каждого Ready Pod он сверяет образ шаблона, статус контейнера и точную ссылку на манифест в `imageID`. Неоднозначный `imageID`, например одиночный SHA образа из runtime, оставляет наблюдение неподтверждённым. Подпись и происхождение проверяются в Kyverno при admission, а ссылку выбранной платформы подтверждает Registry. Ответ содержит время наблюдения, UID, `resourceVersion` и признаки Ready. Недоступность, несовпадение или изменение когорты при повторном чтении возвращает 503.

Для действующего окна маршрута настройте `platform.evidence.kubernetesReadback` в Iori API. Каждая запись связывает отдельный `evidenceTargetId` с физическими `workloadTargetId`, `workloadOwnerId`, `routeTargetId`, `routeId` и `routeVersion`. В `slot` закрепите ту же установочную область и UID Deployment. Для `kubernetesOwner` и `routeOwner` укажите отдельные mTLS-подключения. В конфигурации владельца маршрута задайте URI сертификата API как `rollout.slots[].statusPeerUri` для нужного физического слота. Удостоверение читает только применённую команду этого слота, а удостоверение Kubernetes-адаптера сверяет тот же Deployment.

Для основного контейнера обычного Deployment без маршрута containerd может указать в `status.imageID` имя первого репозитория из локального кэша. Два пользователя могут опубликовать один manifest в разных репозиториях. В этом случае после проверки утверждённого шаблона и фактического Pod наблюдатель сверяет оба полных имени репозиториев Iori, адрес и порт одного registry, точный digest manifest и digest конфигурации из `status.image`. Конфигурацию сверяют по разрешённому образу исходного приложения. Адрес из статуса не используется для получения данных или выдачи прав. Для init-контейнеров и маршрутизируемых приложений сохраняется требование точной ссылки. Отдельный digest без репозитория в `imageID` недостаточен.

Для Deployment компонента `web` или `worker` без маршрута используйте в той же настройке `workloadCommandOwner` с mTLS-подключением к читающему listener владельца workload. Поля `routeTargetId`, `routeId`, `routeVersion` и `routeOwner` оставьте пустыми. В конфигурации владельца workload добавьте URI отдельного удостоверения API в `installedDeploymentReaders` и закрепите `scopes` за аккаунтом, проектом и `workloadTargetId`. Владельцу нужен тот же физический слот. Это удостоверение читает только маркер и номер записи установленной команды этого Deployment. Для подключения к Kubernetes-адаптеру используется отдельное удостоверение API.

После включения этой настройки точная привязка требуется для каждого Deployment, который претендует на текущую готовность. Несколько приложений, компонентов или физических слотов могут использовать один `evidenceTargetId`. API выбирает адаптер по области, компоненту, кластеру и UID Namespace и Deployment из подтверждённого наблюдения. Для компонента с маршрутом API дополнительно связывает привязку с ID и версией маршрута. Перед переключением слота добавьте его привязку.

При обработке `ReportStatus` API сначала подтверждает сохранённое наблюдение на его исходное время, сведения о профиле и, при наличии, HTTPS-маршрут. Для компонента с маршрутом маркер определяется по применённой записи владельца маршрута. Для обычного Deployment маркер берётся из журнала владельца workload и должен относиться к текущему поколению, ревизии и шаблону. API сверяет команду до и после запроса к адаптеру и сопоставляет ответ с исходной когортой Ready Pod. При подтверждённом изменении когорты отчёт отклоняется. Ошибка чтения или отсутствие точной привязки сохраняет возможность повторить исходный отчёт с тем же ключом. [Целевая цепочка](../product/production/implementation.md#целевая-цепочка)

## Источник статуса Deployment без маршрута

Запустите отдельный процесс `iori-workload-readback --native-sampler-config /абсолютный/путь/sampler.json --native-sampler-serve` для каждого физического Deployment. Задайте `installationId`, `workloadOwnerId`, `slotTargetId`, `evidenceTargetId` и `slot` по каталогу и конфигурации писателя Deployment. Используйте ту же конфигурацию рендера, проверенные Registry и `profileAuthority`. В `ordinaryCommandOwner` задайте выделенное mTLS-подключение к читателю установленной команды. Добавьте его URI к `installedDeploymentReaders` владельца workload в точной области этого слота. Поля `managedRoute`, `runtime` и `audit` опустите. Для `listener.callerUri` закрепите отдельное удостоверение контроллера. Для `publisher` выдайте наблюдателю собственное удостоверение на публикацию снимка этой цели.

Для установки в Kubernetes используйте рендерер из того же проверенного пакета формата v34. Положите `sampler.json` и TLS-материалы в версионированный Secret наблюдателя. В конфигурации задайте `listener.listen.address` как `0.0.0.0:8443`, пути к материалам под `/var/run/iori/workload-readback`, а `kubernetes.tokenFile` и `profileAuthority.kubernetes.readTokenFile` как `/var/run/iori/kubernetes-identity/token`. Сертификат слушателя должен содержать точное имя Service и отдельный URI наблюдателя.

```bash
python3 "$IORI_BUNDLE/scripts/render-release-components.py" ordinary-workload-sampler \
  --release "$IORI_BUNDLE/release.json" --image-repository "$IORI_WORKLOAD_READBACK_REPOSITORY" \
  --namespace "$IORI_NAMESPACE" --name "$IORI_SAMPLER_NAME" --secret "$IORI_SAMPLER_SECRET" \
  --workload-namespace "$IORI_ACCOUNT_ID" --workload-service-account "$IORI_APPLICATION_ID" \
  --workload-deployment "$IORI_DEPLOYMENT" --workload-node "$IORI_WORKLOAD_NODE" \
  --kubernetes-token-audience "$KUBERNETES_TOKEN_AUDIENCE" \
  --peer "$IORI_NAMESPACE:app=iori-controller" \
  --egress-endpoint "$KUBERNETES_API_ENDPOINT" --egress-endpoint "$IORI_API_PEER" \
  --egress-endpoint "$WORKLOAD_COMMAND_READER_PEER" --egress-endpoint "$WORKLOAD_PLAN_READER_PEER" \
  --egress-endpoint "$WORKLOAD_PROFILE_READER_PEER" --egress-endpoint "$REGISTRY_READER_PEER" \
  --egress-endpoint "$WORKLOAD_SNAPSHOT_PUBLISHER_PEER" --dns-peer "$CLUSTER_DNS_PEER" \
  > ordinary-workload-sampler.json
kubectl apply -f ordinary-workload-sampler.json
kubectl -n "$IORI_NAMESPACE" rollout status "deployment/$IORI_SAMPLER_NAME" --timeout=2m
```

Каждое значение `--egress-endpoint` указывает ровно один IP и TCP-порт либо точный селектор `NAMESPACE:LABEL=VALUE:PORT`. Укажите ingress-порт самого upstream Pod, если Service меняет порт через DNAT. Добавьте OpenBao или владельца прямой проекции в соответствии с используемым профилем и проверьте выбор адреса CNI на площадке. Параметр `--dns-peer` открывает UDP и TCP 53 указанным DNS Pod. Доступ контроллера к Service наблюдателя должен также разрешать его исходящий сетевой профиль.

Рендер выдаёт один ServiceAccount, точечные права чтения Namespace, ServiceAccount приложения и Deployment, а также `list` Pod и ReplicaSet в namespace приложения. Параметр `--workload-node` можно повторять для всех узлов, где разрешён этот Deployment. Наблюдатель читает UID только этих узлов. На площадке с проверенными числовыми монотонными версиями Pod из etcd можно задать `podResourceVersions: "native-etcd-monotonic"` и включить `--watch-pods`. Небольшой разрыв версий наблюдатель проверяет точными LIST по селектору слота. Для большего разрыва он читает WATCH в пределах namespace и применяет селектор локально. В остальных профилях разные версии одной выборки срывают окно, и контроллер пробует собрать свежий снимок.

В `environments[].ordinaryStatus[]` контроллера задайте `componentId`, `evidenceTargetId`, `clusterId`, `namespaceUid`, `deploymentUid`, а также отдельные mTLS-подключения `observer` и `readback`. Первое открывает и завершает окно наблюдения. Второе читает опубликованный снимок. Цель снимка входит в защищённую группу `owners` как `kind: workloads`. Для уже активного поколения без журнала отправки статусов откройте новое поколение. Сохраняйте `stateDirectory` контроллера при рестарте.

Готовность подтверждается для полной заявленной когорты. Для `web` и для подтверждения готовности `worker` с привязками Secret или Config нужна HTTP readiness probe. У `worker` без привязок и без пробы применяется стандартный критерий Kubernetes для работающего контейнера. Наблюдатель сверяет утверждённый шаблон, привязки, выбранный OCI-манифест, успешное завершение требуемых init-контейнеров и текущую попытку контейнера приложения. Для отчёта с несколькими компонентами контроллер выбирает одну миллисекунду, которую перекрывают окна подтверждённых компонентов. При доступном HTTPS-наблюдении оно задаёт эту точку. Компонент без подтверждения получает `pending`. Входящие соединения контроллера обслуживают только admission от kube-apiserver.
