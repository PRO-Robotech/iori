# Тестовый почтовый ящик Kaname в Kind

Чарт использует официальный [Mailpit v1.35.1](https://github.com/axllent/mailpit/releases/tag/v1.35.1) с закреплённым OCI index. Установите его в чистый `prt-kaname` для синтетической регистрации. При `enabled=false` чарт не создаёт ресурсов.

Укажите `MAILBOX_PKI` как каталог сертификата `mailbox.crt` и закрытого ключа `mailbox.key` для этой установки. Сертификат должен быть выдан CA, которому доверяет Kaname.

```bash
helm --kubeconfig "$KIND_KUBECONFIG" install kaname-mailbox \
  deploy/kind-mvp/prerequisites/helm/kaname-test-mailbox \
  --namespace prt-kaname --create-namespace --wait --timeout 3m \
  --set enabled=true \
  --set-file "tls.certificate=$MAILBOX_PKI/mailbox.crt" \
  --set-file "tls.privateKey=$MAILBOX_PKI/mailbox.key" \
  --set-string "portForwardUser=$MAILBOX_READER"
```

`MAILBOX_READER` задаёт точное имя пользователя Kubernetes, которому разрешён port-forward к `kaname-mailbox-0`. При пустом значении чарт оставляет Role без привязки. Храните полный Helm-рендер приватно, поскольку он содержит ключ SMTPS. Helm передаёт ключ через Secret `kaname-mailbox-tls`.

В values установки Kaname задайте параметры релея. Файл CA уже монтируется из ключа `ca.crt` штатного Secret `kaname-server-tls`. Сертификат mailbox содержит SAN `kaname-mailbox.prt-kaname.svc.cluster.local`. На порту 2465 Mailpit принимает TLS с первого байта. [Настройка SMTPS в Mailpit](https://mailpit.axllent.org/docs/configuration/smtp/)

```yaml
kaname:
  inviteMail:
    relay: kaname-mailbox.prt-kaname.svc.cluster.local:2465
    tlsMode: implicit
    caBundleFile: /etc/kaname/tls/server/ca.crt
    from: kaname@kaname-helm.test
```

Service публикует только SMTPS. NetworkPolicy пропускает этот порт от Pod с `app=kaname` в `prt-kaname` и закрывает исходящие соединения mailbox. SMTP relay и forwarding отсутствуют в настройках Mailpit. Письма остаются в локальном временном хранилище Pod. HTTP endpoint отправки требует отдельного учётного материала, который чарт оставляет внутри Secret. [SMTP relay](https://mailpit.axllent.org/docs/configuration/smtp-relay/) · [Доступ к HTTP API](https://mailpit.axllent.org/docs/configuration/http/)

Откройте интерфейс по `http://127.0.0.1:8025` через локальный туннель для разрешённого пользователя. Mailpit слушает HTTP только на loopback. SMTP слушает IP Pod, а containerd направляет port-forward к loopback внутри Pod. [Port-forward и RBAC](https://kubernetes.io/docs/tasks/access-application-cluster/port-forward-access-application-cluster/) · [Доступ containerd к loopback](https://github.com/containerd/containerd/blob/v2.2.0/internal/cri/server/sandbox_portforward_linux.go#L60-L80)

```bash
kubectl --kubeconfig "$KIND_KUBECONFIG" -n prt-kaname port-forward \
  --address=127.0.0.1 pod/kaname-mailbox-0 8025:8025
```
