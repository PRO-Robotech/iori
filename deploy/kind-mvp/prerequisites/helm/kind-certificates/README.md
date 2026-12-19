# Первичный TLS OpenBao в Kind

## Kind v60

[Последовательность установки Kind](../../../../../docs/deployment/openbao-kind.md#последовательность-установки) включает `prt-cert-manager/cert-manager`, `prt-trust-manager/trust-manager` и `prt-openbao/openbao`. Родительский чарт `iori-openbao` объявляет локальный самоподписанный CA `Certificate/tls-openbao-bootstrap-ca` с Secret `iori-kind-openbao-ca`. Этот CA подписывает `Certificate/tls-openbao-bootstrap-server`, пару первого слушателя в Secret `openbao-tls`. Cert-manager использует два ключа ECDSA P-256. Клиенты сверяют имена `openbao`, `openbao.prt-openbao.svc` и `openbao.prt-openbao.svc.cluster.local`. Шаблон первого TLS (`deploy/platform/openbao/templates/bootstrap-certificates.yaml`).

Hook `iori-kind-key-projection` читает два публичных `tls.crt` и проверяет цепочку, DNS и сроки. Короткоживущий проецируемый токен даёт только `get` на `Certificate/tls-openbao-bootstrap-server`. Проверка сверяет принадлежность релизу `openbao`, спецификацию, `Ready=True` для текущего поколения и даты выданного сертификата. Сеть ограничена адресами Kubernetes API. Закрытые ключи в проверку не передаются. Hook релиза (`deploy/platform/openbao/templates/bootstrap-verification.yaml`), код проверки (`internal/kindidentity/projection.go`).

Первый Vault Issuer подписывает рабочий `tls-openbao-server` через начальный TLS на `8215`. Компоненты платформы затем обращаются к `8200` с рабочим CA из `trust-openbao-server`. Локальный CA начального слушателя и цепочка TLS вебхука trust-manager используются при запуске. Прикладное доверие определяется отдельным каталогом PKI OpenBao из 28 публичных сертификатов. [Переход на рабочий TLS и распределение CA](../bao-certificates/README.md#выпуск-и-проверка-сертификатов).

## Отдельный чарт `kind-certificates`

Самостоятельный чарт рассчитан на первичную установку под именем `iori-kind-certificates` в `prt-openbao`. Он создаёт те же два объекта `Certificate` и их Secret. Его hook `iori-kind-key-projection` проверяет два публичных `tls.crt` локально. Для него отключено монтирование токена ServiceAccount, сеть закрыта в обе стороны и права на Kubernetes API отсутствуют. Для продолжения этой схемы применяется [отдельный чарт `bao-certificates`](../bao-certificates/README.md#отдельный-чарт-bao-certificates). [Шаблон проверки отдельного чарта](templates/readiness.yaml).
