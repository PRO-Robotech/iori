# Регистрация контроллера Iori в Kaname

Профиль использует нативный issuer Kaname в Kind. Служебная учётная запись контроллера уже должна существовать в указанном аккаунте. Делегированный субъект должен иметь право прочитать эту учётку, выпустить её ключ и прочитать операцию выпуска. Для проверки личности нужен отдельный клиентский сертификат с доступом к полосе интроспекции Kaname.

До установки Kaname включите приватную аудиторию контроллера в `kaname.authn.clientToken.allowedAudiences`. Перед первым выпуском Helm читает `prt-kaname/kaname-config` и проверяет включённую выдачу и точное наличие аудитории в списке. Право чтения требуется тому, кто устанавливает Helm-релиз. Init получает доступ только к Secret контроллера.

Задайте в общем файле параметров `installationId`, `secretName`, `controller.accountId`, `controller.serviceAccountId`, `controller.keyName`, `controller.peerUri` и `kaname.audience`. Установите пустой изменяемый Secret отдельным релизом. Его UID Kubernetes закрепит во второй фазе.

```bash
CHART=deploy/kind-mvp/prerequisites/helm/kaname-controller-enrollment
helm install iori-controller-seed "$CHART" -n prt-iori --create-namespace --wait \
  -f "$CONTROLLER_SCOPE_VALUES" --set-string phase=seed
```

Во второй файл параметров добавьте тот же образ `iori-controller` по digest, что и у рабочего Deployment, `sourceRevision` по полному Git SHA и следующие значения.

| Поля | Значение |
| --- | --- |
| `controller.serviceAccountName` | Имя существующей учётной записи в Kaname |
| `kaname.publicAudience` | Публичная аудитория, отличная от приватной `kaname.audience` |
| `kaname.delegatedSubject` | Точный субъект делегированного bearer, например в формате `user:<id>` |
| `kaname.managementSpkiSha256`, `kaname.issuanceSpkiSha256` | SHA-256 SPKI серверных сертификатов на HTTPS-портах 9098 и 9096 |
| `kaname.introspection.clientUri`, `kaname.introspection.serverSpkiSha256` | URI отдельного клиентского сертификата и SHA-256 SPKI сервера интроспекции на 9097 |
| `kaname.tokenKeys` | Список точных `id` и `algorithm` проверенных ключей подписи Kaname в порядке файлов ниже |
| `kubernetes.apiServerIP` | IPv4 адрес API Service. Если CNI проверяет уже преобразованный адрес, добавьте `apiServerNodeIP` и `apiServerNodePort` |

Передайте существующие установочные материалы через `--set-file`. Пример показывает один ключ подписи. Индексы файлов начинаются с нуля.

```bash
helm install iori-controller-enrollment "$CHART" -n prt-iori --create-namespace --wait \
  -f "$CONTROLLER_SCOPE_VALUES" -f "$CONTROLLER_ENROLLMENT_VALUES" \
  --set-string phase=prepare,seedReleaseName=iori-controller-seed \
  --set-file "materialFiles.delegated\.jwt=$CONTROLLER_DELEGATED_BEARER_FILE" \
  --set-file "materialFiles.management-ca\.pem=$KANAME_MANAGEMENT_CA_FILE" \
  --set-file "materialFiles.issuance-ca\.pem=$KANAME_ISSUANCE_CA_FILE" \
  --set-file "materialFiles.introspection-ca\.pem=$KANAME_INTROSPECTION_CA_FILE" \
  --set-file "materialFiles.introspection\.crt=$KANAME_INTROSPECTION_CLIENT_CERT_FILE" \
  --set-file "materialFiles.introspection\.key=$KANAME_INTROSPECTION_CLIENT_KEY_FILE" \
  --set-file "materialFiles.token-key-0\.pem=$KANAME_TOKEN_PUBLIC_KEY_FILE"
```

В релизе контроллера передайте `assignmentController.enrollmentRelease=iori-controller-enrollment` и имя начального Secret в `assignmentController.enrollmentSecret`. Init рабочей реплики выпускает ключ через Kaname. После успешной публикации тот же Secret содержит неизменяемые `profile.json` и `private-key.pem`. Запуск основного контейнера ждёт подтверждённой проекции обоих файлов. При повторном старте готовая квитанция позволяет восстановить допуск без повторной выдачи. Неопределённый результат сохраняет отметку попытки.

В этом профиле готовность Helm означает проверенный выпуск короткоживущего токена и работу цикла контроллера. `targets.ready` отдельно подтверждает успешное чтение всех страниц назначений в настроенных Projects. Если в существующем Project ещё предстоит создать App/Env, задайте `projectTemplates` в конфигурации контроллера. Для каждого шаблона укажите точные `accountId`, `projectId` и закреплённых `owners` с обычным Deployment. Аккаунт Project должен совпадать с аккаунтом служебной учётки контроллера. Сверка начинается после действующего назначения на конкретное окружение. После готовности установки передайте в API только публичный `profile.json` из готового Secret.
