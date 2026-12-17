# Тестовый почтовый ящик Kaname в Kind

Чарт запускает [Mailpit v1.35.1](https://github.com/axllent/mailpit/releases/tag/v1.35.1) для синтетической регистрации. Установите его после `bao-certificates` в `prt-kaname`, когда выпущен `Certificate/tls-kaname-mailbox-server`. Mailpit монтирует сертификат и ключ из `Secret/tls-kaname-mailbox`. Чарт принимает только публичные параметры установки.

```bash
helm install kaname-mailbox deploy/kind-mvp/prerequisites/helm/kaname-test-mailbox \
  --namespace prt-kaname --create-namespace --wait --timeout 3m --set enabled=true
```

Kaname отправляет письма на `kaname-mailbox.prt-kaname.svc.cluster.local:2465` с TLS с первого байта. Публичный CA `kaname-server` уже доступен каноническому профилю Kaname по пути `/etc/kaname/tls/server/ca.crt`.

```yaml
kaname:
  inviteMail:
    relay: kaname-mailbox.prt-kaname.svc.cluster.local:2465
    tlsMode: implicit
    caBundleFile: /etc/kaname/tls/server/ca.crt
    from: kaname@kaname-helm.test
```

Сценарии в `iori-admin-0` получают адрес `https://kaname-mailbox.prt-kaname.svc.cluster.local` и CA из `prt-iori/bao-certificates-trust`. NetworkPolicy разрешает HTTPS только административному Pod в `prt-iori`, разрешает SMTP только Pod Kaname в `prt-kaname` и закрывает исходящие соединения ящика. Требуется CNI с поддержкой NetworkPolicy. [Поддержка NetworkPolicy в штатном Kind](https://github.com/kubernetes-sigs/kind/releases/tag/v0.24.0)

Mailpit принимает входящие письма по SMTPS и хранит их только в памяти Pod. База и временные файлы Mailpit используют отдельные тома `emptyDir` с `medium: Memory`. Письма содержат одноразовые коды и исчезают при замене Pod. Этот профиль предназначен только для синтетических пользователей Kind. Режим `MP_DEMO_MODE` блокирует `POST /api/v1/send` до обработки содержимого запроса. Для приёмки проверьте доставку тестового письма от Kaname, чтение через `GET /api/v1/messages` из `iori-admin-0` и отказ отправки через HTTP API. [Обработка отправки в Mailpit v1.35.1](https://github.com/axllent/mailpit/blob/v1.35.1/server/apiv1/send.go#L45-L50)
