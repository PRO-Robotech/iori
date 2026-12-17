# Публичный Gateway платформы

Установите чарт в `prt-envoy` после Gateway API 1.6.1, Envoy Gateway 1.10.1 и `GatewayClass` `envoy`. Чарт создаёт `Gateway` `public-gw` и профиль его Envoy Service `public-gw-envoy`. Для Kind используется `ClusterIP`. На площадке с внешней балансировкой задайте `serviceType: LoadBalancer`.

| Параметры `listeners` | Секция Gateway | Namespace HTTPRoute |
| --- | --- | --- |
| `ioriApi` | `iori-api` | `prt-iori` |
| `ioriVaultLogin` | `iori-vault-login` | `prt-iori` |
| `ioriRegistrationLogin` | `iori-registration-login` | `prt-iori` |
| `kanameAuth` | `kaname-auth` | `prt-kaname` |

На Kind сначала установите `bao-certificates` в `prt-envoy`. Установка проверит `Certificate/tls-public-gateway-server` и подпись `Issuer/bao-public-gateway` через OpenBao.

```bash
helm install --create-namespace --wait public-gw "$prereq/helm/public-gateway" -n prt-envoy --set kindMaterials=true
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

Закрытые ключи нельзя передавать в values. Внешний профиль также требует заранее выпущенный через cert-manager сертификат для каждого указанного имени. Чарт использует только ссылки на результаты выдачи.
