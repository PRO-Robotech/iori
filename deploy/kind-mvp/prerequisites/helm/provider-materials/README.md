# Материалы OpenBao и Zot для Kind

Установите материалы перед штатным чартом соответствующего провайдера.

```bash
helm install openbao-materials ./helm/provider-materials -n prt-openbao --create-namespace --wait --set profile=openbao
helm install zot-materials ./helm/provider-materials -n prt-zot --create-namespace --wait --set profile=zot
```

TLS Secrets `openbao-tls` и `zot-tls` содержат сертификат сервиса, его ключ и цепочку доверия. Клиенты берут только `ca.crt` из публичного ConfigMap `openbao-ca` или `zot-ca`. У каждого профиля свой CA. Закрытый ключ CA существует только во время выпуска сертификата.

OpenBao получает отдельный 32-байтный ключ из `openbao-seal`, ключ `key`. Zot читает `zot-htpasswd/htpasswd`. Клиентские учётные данные находятся в `zot-iori-reader` и `zot-iori-publisher`, у каждой записи стандартные поля `username` и `password`. Права на репозиторий задаются в штатном чарте Zot.

Материалы неизменяемые. При повторной установке полный набор ресурсов того же выпуска используется повторно. Частичный набор или несовпадение владельца блокирует установку. Values задаёт только профиль. Вывод `helm template` содержит сгенерированные Secrets, поэтому проверка рендера должна обрабатывать их без печати содержимого.
