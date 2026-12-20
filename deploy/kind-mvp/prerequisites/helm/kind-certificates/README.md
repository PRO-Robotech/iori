# Первичный TLS OpenBao в Kind

## Родительский релиз OpenBao

[Последовательность установки Kind](../../../../../docs/deployment/openbao-kind.md#последовательность-установки) включает `prt-cert-manager/cert-manager`, `prt-trust-manager/trust-manager` и `prt-openbao/openbao`. Родительский чарт `iori-openbao` объявляет локальный самоподписанный CA `Certificate/tls-openbao-bootstrap-ca` с Secret `iori-kind-openbao-ca`. Этот CA подписывает `Certificate/tls-openbao-bootstrap-server`, пару первого слушателя в Secret `openbao-tls`. Cert-manager использует два ключа ECDSA P-256. Клиенты сверяют имена `openbao`, `openbao.prt-openbao.svc` и `openbao.prt-openbao.svc.cluster.local`. Шаблон первого TLS (`deploy/platform/openbao/templates/bootstrap-certificates.yaml`).

Перед инициализацией постоянный `openbao-platform-controller` читает `Certificate/tls-openbao-bootstrap-server` и сверяет принадлежность релизу `openbao`, спецификацию и готовность текущего поколения. Публичные сертификаты читает из проецируемых `tls.crt`. Контроллер проверяет исходную цепочку, DNS, сроки и статус OpenBao. Пара первого TLS используется сервером OpenBao, а контроллер получает только нужные публичные поля. [Начальная проверка](../../../../../internal/kindidentity/bao_platform_bootstrap.go) · [Права на чтение Certificate](../../../../platform/openbao/templates/bootstrap-verification.yaml)

Первый Vault Issuer подписывает рабочий `tls-openbao-server` через начальный TLS на `8215`. Компоненты платформы затем обращаются к `8200` с рабочим CA из `trust-openbao-server`. Локальный CA начального слушателя и цепочка TLS вебхука trust-manager используются при запуске. Прикладное доверие определяется отдельным каталогом PKI OpenBao из 28 публичных сертификатов в `iori-base` или 29 в `iori-database`. [Переход на рабочий TLS и распределение CA](../bao-certificates/README.md#выпуск-и-проверка-сертификатов)

## Отдельный чарт `kind-certificates`

Самостоятельный чарт рассчитан на первичную установку под именем `iori-kind-certificates` в `prt-openbao`. Он создаёт те же два объекта `Certificate` и их Secret. Локальная проверка двух публичных `tls.crt` выполняется с закрытой сетью и без токена ServiceAccount. Для полного профиля Kind используется последовательность родительских чартов. [Шаблон проверки отдельного чарта](templates/readiness.yaml) · [Порядок установки Kind](../../../../../docs/deployment/openbao-kind.md#последовательность-установки)
