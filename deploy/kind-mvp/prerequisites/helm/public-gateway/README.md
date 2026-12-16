# Публичный Gateway платформы

Установите чарт в `prt-envoy` после Gateway API 1.6.1, Envoy Gateway 1.10.1 и `GatewayClass` `envoy`. Чарт создаёт `Gateway` `public-gw` и профиль его Envoy Service `public-gw-envoy`. Для Kind используется `ClusterIP`. На площадке с внешней балансировкой задайте `serviceType: LoadBalancer`.

| Параметры `listeners` | Секция Gateway | Namespace HTTPRoute |
| --- | --- | --- |
| `ioriApi` | `iori-api` | `prt-iori` |
| `ioriVaultLogin` | `iori-vault-login` | `prt-iori` |
| `ioriRegistrationLogin` | `iori-registration-login` | `prt-iori` |
| `kanameAuth` | `kaname-auth` | `prt-kaname` |

На Kind сначала установите `iori-kind-certificates` в `prt-envoy` и дождитесь `Ready` у `Certificate/iori-kind-public-gateway`. Затем установите Gateway с общим TLS Secret того же имени для трёх HTTPS-слушателей Iori на `443` и issuer Kaname на `9096`.

```bash
helm install public-gw "$prereq/helm/public-gateway" -n prt-envoy --wait --set kindMaterials=true
```

Чарт сверяет четыре DNS-имени установленного Certificate с каноническими именами Kind. Закрытый ключ читает Envoy из TLS Secret cert-manager по `certificateRefs`.

## Другие установки

Задайте `hostname` и `tlsSecret` для Iori API и Kaname. Для отдельных адресов входа заполните соответствующие параметры Iori. Используйте разные DNS-имена. Укажите `port`, если опубликованный HTTPS origin использует порт, отличный от `443`. Для профиля Kind порт issuer Kaname равен `9096`.

```yaml
listeners:
  ioriApi:
    hostname: iori.example.test
    tlsSecret: iori-public-tls
  kanameAuth:
    hostname: kaname.prt-kaname.svc.cluster.local
    port: 9096
    tlsSecret: kaname-edge-tls
```

Передайте цепочку сертификатов и незашифрованный закрытый ключ PEM в `tls.certificate` и `tls.privateKey` слушателя. Чарт создаёт именной неизменяемый Secret типа `kubernetes.io/tls` в `prt-envoy` в том же Helm-релизе. Другой слушатель может ссылаться на это имя, если сертификат охватывает его DNS-имя. При смене сертификата в Helm укажите новое имя Secret. Для управления через cert-manager укажите `tlsSecret` в `prt-envoy` и опустите `tls`.

```bash
helm install public-gw "$prereq/helm/public-gateway" -n prt-envoy --create-namespace --wait \
  -f "$PUBLIC_GATEWAY_VALUES" \
  --set-file "listeners.ioriApi.tls.certificate=$IORI_PUBLIC_CERT" \
  --set-file "listeners.ioriApi.tls.privateKey=$IORI_PUBLIC_KEY" \
  --set-file "listeners.kanameAuth.tls.certificate=$KANAME_EDGE_CERT" \
  --set-file "listeners.kanameAuth.tls.privateKey=$KANAME_EDGE_KEY"
```

Маршрут указывает `parentRefs` с `name: public-gw`, `namespace: prt-envoy`, точным `sectionName` из таблицы и DNS-именем слушателя в `hostnames`. На отдельных адресах входа Iori публикуйте пути `/cli/v1`. Браузерные маршруты и OAuth issuer Kaname используют секцию `kaname-auth`.

Сертификат в Gateway обслуживает внешнее TLS-соединение. Политика `BackendTLSPolicy` в `prt-iori` нацелена на публичный порт сервиса Iori API. Ресурсы Envoy `Backend` в `prt-kaname` задают проверку сертификатов сервисов Kaname и клиентский сертификат браузерного шлюза. Для сетевых политик приложений используйте namespace `prt-envoy` и метки Envoy `gateway.envoyproxy.io/owning-gateway-name: public-gw` и `gateway.envoyproxy.io/owning-gateway-namespace: prt-envoy`. [Подключение маршрутов из разных namespace](https://gateway-api.sigs.k8s.io/guides/user-guides/multiple-ns/)
