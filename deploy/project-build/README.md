# Сборочный клиент Iori в Kubernetes

Внешний сборочный контур запускает один Job на одну попытку. Job берёт локальную Git-копию точного коммита, запускает штатный `build-project-image.sh` через Buildx remote и оставляет `image.oci.tar` и `receipt.json` в PVC. Сборочный worker и публикация работают под собственными полномочиями. Iori API продолжает принимать желаемое состояние с готовым digest образа. [Remote driver Buildx](https://docs.docker.com/build/builders/drivers/remote/) · [Профиль сборки Iori](../../docs/deployment/project-file.md#сборка-на-площадке-с-pss-restricted)

## Подготовить площадку

- Выделите BuildKit, доверяющий CA клиентского сертификата. В примере его endpoint — `buildkitd.buildkit-system.svc.cluster.local:1234`. SAN сертификата сервера должен совпадать с именем, указанным в `buildkit-server-name`. NetworkPolicy примера разрешает трафик к Pod с меткой `app.kubernetes.io/name=buildkitd` в `buildkit-system` и к CoreDNS. Для worker за пределами кластера задайте в правиле BuildKit `ipBlock` его точного адреса и порт mTLS. Сверьте правила с CNI, включая обработку Service DNAT, и ограничьте сетевые права самого worker отдельно. [mTLS BuildKit](https://github.com/moby/buildkit#expose-buildkit-as-a-tcp-service) · [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- Подготовьте проверенный `IORI_BUILD_CLIENT_IMAGE` с digest, `/bin/bash`, Docker CLI с Buildx, Git, Python 3, GNU coreutils, tar и findutils. Запускайте клиент с UID и GID 65532. BuildKit должен собирать `linux/amd64` и возвращать OCI-экспорт клиенту. [Экспорт OCI](https://docs.docker.com/build/exporters/oci-docker/)
- Доверенный fetch заранее записывает самодостаточную локальную Git-копию в `iori-project-build-source`. Корень PVC — корень checkout с собственным `.git`. Владельцем checkout и `.git` должен быть UID 65532, чтобы Git считал эту копию доверенной. Сохраните объекты указанного SHA и оставьте конфигурацию Git без учётных данных. Отдельный `iori-project-build-result` должен быть доступен на запись UID 65532 и вмещать извлечённое дерево, временные файлы и OCI-архив. Выделяйте эти входы отдельной попытке. [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted)

Для первой проверки с сетевым профилем примера подойдёт Dockerfile с `FROM scratch` или разрешённое зеркало. При запросе bearer-токена от реестра BuildKit может поручить даже анонимный обмен токена Buildx-клиенту. Проверьте этот путь с выбранным зеркалом или выдайте клиенту сетевой доступ к конкретному доверенному endpoint токенов. [Обмен токена в BuildKit](https://github.com/moby/buildkit/blob/master/session/auth/authprovider/authprovider.go)

Для Railpack подготовьте `railpack 0.46.1` в клиентском образе и обеспечьте доверенное разрешение версий на площадке. Штатный скрипт выполняет `railpack prepare` внутри клиента до запроса к BuildKit и очищает окружение вызова, включая переменные HTTP-прокси. Холодный Mise и сетевое разрешение версий требуют отдельной приёмки под той же политикой. [Разрешение версий Railpack](https://railpack.com/architecture/package-resolution) · [Исходник Railpack 0.46.1](https://github.com/railwayapp/railpack/blob/v0.46.1/core/mise/mise.go)

## Запустить одну попытку

Укажите точный коммит в `PROJECT_SHA`, будущий тег в `PROJECT_IMAGE`, путь к проверенному пакету в `IORI_BUNDLE`, пути к CA и клиентской паре в `BUILDKIT_CA`, `BUILDKIT_CERT`, `BUILDKIT_KEY`. Нужен доступ оператора на создание ресурсов в отдельном namespace. Для одновременных попыток используйте отдельные экземпляры с собственными именными входами и PVC.

Начальный дедлайн Job — 30 минут. Запросы клиента составляют 100m CPU и 128Mi памяти, лимиты — 1 CPU и 512Mi. `emptyDir` до 1Gi служит для состояния Buildx и временных файлов клиента. Распакованный контекст, промежуточный OCI и готовый архив занимают result PVC. Настройте дедлайн и клиентские ресурсы по размерам контекста и замерам площадки. Лимиты исполнителя задаются отдельно у BuildKit.

```bash
kubectl create -f "$IORI_BUNDLE/deploy/project-build/install.yaml"

kubectl -n iori-project-build create configmap iori-project-build-input \
  --from-literal=revision="$PROJECT_SHA" --from-literal=image="$PROJECT_IMAGE" \
  --from-literal=buildkit-endpoint=tcp://buildkitd.buildkit-system.svc.cluster.local:1234 \
  --from-literal=buildkit-server-name=buildkitd.buildkit-system.svc.cluster.local \
  --dry-run=client -o json | jq '.immutable = true' | kubectl create -f -

kubectl -n iori-project-build create configmap iori-project-build-program \
  --from-file=run.sh="$IORI_BUNDLE/deploy/project-build/run.sh" \
  --from-file=build-project-image.sh="$IORI_BUNDLE/scripts/build-project-image.sh" \
  --dry-run=client -o json | jq '.immutable = true' | kubectl create -f -

kubectl -n iori-project-build create secret generic iori-project-build-mtls \
  --from-file=ca.crt="$BUILDKIT_CA" --from-file=tls.crt="$BUILDKIT_CERT" --from-file=tls.key="$BUILDKIT_KEY"

[[ "$IORI_BUILD_CLIENT_IMAGE" =~ @sha256:[0-9a-f]{64}$ ]] &&
kubectl set image --local -f "$IORI_BUNDLE/deploy/project-build/job.yaml" build="$IORI_BUILD_CLIENT_IMAGE" -o yaml |
  kubectl create -f -
```

После `Complete` передайте отдельному доверенному publisher каталог `bundle` из PVC результатов. Его можно подключить для чтения под тем же файловым UID 65532 или передать штатной доверенной операцией. Сборочный контейнер получает только mTLS-материал BuildKit, Git-дерево и целевой тег. Git-токен, доступ к push и ключ подписи находятся соответственно у fetch и publisher. Публикация сверяет квитанцию и точный OCI digest штатным `publish-project-image.sh`. Для профиля `trusted-build` publisher дополнительно получает подтверждённый provenance. [Публикация и допуск приложения](../../docs/deployment/project-file.md#собрать-приложение-из-git)

Локальная приёмка формы проверяет PSS и регистрацию именованного remote-builder штатным Buildx. Для подтверждения живого контура запустите Dockerfile и Railpack Job под admission Restricted, проверьте отсутствие доступа клиента к kube-apiserver и отказ BuildKit с чужим mTLS-сертификатом. Сверьте OCI с квитанцией, проведите точный digest через доверенную публикацию и проверьте допуск итогового Pod.
