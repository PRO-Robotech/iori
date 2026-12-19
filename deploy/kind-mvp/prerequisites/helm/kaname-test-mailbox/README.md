# Тестовый почтовый ящик Kaname в Kind

В поставке v60 [родительский релиз Kaname](../../kaname/README.md) включает StatefulSet и Service `kaname-mailbox` с [Mailpit v1.35.1](https://github.com/axllent/mailpit/releases/tag/v1.35.1). Параметр `mailbox.enabled` входит в готовый профиль. Для установки используйте [каноническую последовательность](../../../../../docs/deployment/openbao-kind.md#последовательность-установки).

Cert-manager выпускает `Certificate/tls-kaname-mailbox-server` с выходным Secret `tls-kaname-mailbox`. Kaname отправляет письма на `kaname-mailbox.prt-kaname.svc.cluster.local:2465` по TLS с первого байта. Он проверяет сертификат Mailpit по CA из `prt-kaname/trust-kaname-server` под ключом `ca.crt`, смонтированному как `/etc/kaname/tls/server/ca.crt`. Сценарии в `iori-admin-0` используют адрес `https://kaname-mailbox.prt-kaname.svc.cluster.local` и CA из `prt-iori/trust-kaname-server` под тем же ключом.

NetworkPolicy допускает SMTP от Pod Kaname в `prt-kaname` и HTTPS от `iori-admin-0` в `prt-iori`. Исходящие соединения Mailpit закрыты. Требуется CNI с поддержкой NetworkPolicy. Шаблон почтового ящика (`deploy/platform/kaname/templates/mailbox.yaml`)

Mailpit хранит письма с одноразовыми кодами только в памяти Pod. База и временные файлы используют отдельные тома `emptyDir` с `medium: Memory`. При замене Pod письма исчезают. Профиль предназначен для синтетических пользователей. Режим `MP_DEMO_MODE` блокирует `POST /api/v1/send` до обработки содержимого. При приёмке проверьте доставку тестового письма от Kaname, чтение через `GET /api/v1/messages` из `iori-admin-0` и отказ отправки через HTTP API. [Приёмка из Pod admin](../../../../../docs/deployment/openbao-kind.md#приёмка-из-pod-admin) · [Обработка отправки в Mailpit](https://github.com/axllent/mailpit/blob/v1.35.1/server/apiv1/send.go#L45-L50)

## Отдельный профиль Mailpit

Локальный чарт в этом каталоге подходит для составного профиля с готовым релизом `bao-certificates` и выпущенным им `Certificate/tls-kaname-mailbox-server` в `prt-kaname`. Для такой конфигурации установите отдельный релиз из корня исходного дерева.

```bash
helm install kaname-mailbox deploy/kind-mvp/prerequisites/helm/kaname-test-mailbox \
  --namespace prt-kaname --create-namespace --wait --timeout 3m --set enabled=true
```

В собственном профиле Kaname настройте релей и путь к уже смонтированному CA Mailpit.

```yaml
kaname:
  inviteMail:
    relay: kaname-mailbox.prt-kaname.svc.cluster.local:2465
    tlsMode: implicit
    caBundleFile: /etc/kaname/tls/server/ca.crt
    from: kaname@kaname-helm.test
```
