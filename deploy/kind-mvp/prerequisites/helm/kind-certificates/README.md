# Первичный TLS OpenBao в Kind

Чарт устанавливается один раз в `prt-openbao` под именем `iori-kind-certificates`. До инициализации OpenBao cert-manager создаёт только локальный CA и сертификат первого HTTPS-слушателя OpenBao. Объект `Certificate/tls-openbao-bootstrap-ca` публикует CA в Secret `iori-kind-openbao-ca`. Объект `Certificate/tls-openbao-bootstrap-server` публикует пару первого слушателя в Secret `openbao-tls`. После подготовки PKI сертификаты платформы, включая Kaname и Iori, выпускаются через `bao-certificates` с общим корнем OpenBao.

Задание готовности читает только два публичных файла `tls.crt`. Токен ServiceAccount и закрытые ключи в этот Pod не монтируются. Политика сети запрещает входящий и исходящий трафик. У задания нет прав изменять объекты Kubernetes.

[Последовательность установки](../../../../../docs/deployment/openbao-kind.md) закрепляет образ адаптера и порядок релизов.
