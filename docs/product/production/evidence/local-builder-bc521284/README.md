# Подпись локальной сборки Iori bc521284

SHA-256 исходного сжатого архива v58 для linux/amd64 равен `3ba6a902416e26b795b4a575427baf99ee3ddb5dafd092c7a23747b074773ec5`. Подпись удостоверяет именно эти байты.

**Это локальная подпись.** Сборку повторили дважды с пустыми кешами Go и сверили с установленным пакетом. Ключ ECDSA P-256 создан в одноразовом OpenBao Transit. Экспорт и резервное копирование незашифрованного ключа отключены. После отзыва начального токена Cosign 3.1.6 работал через закрытый Unix-сокет OpenBao Agent. После подписания хранилище в памяти уничтожено. Записи в журнале прозрачности нет. Выпуск production v1 не одобрен.

## Проверить подпись без сети

Получите отпечаток ключа SPKI SHA-256 по независимому каналу и запишите его в `IORI_LOCAL_BUILDER_SPKI_SHA256`. Запускайте из каталога с архивом и папкой открытых материалов. Нужны OpenSSL и стандартные утилиты GNU.

```bash
set -euo pipefail
dir=local-builder-bc521284
file=iori-components-linux-amd64-bc521284.tar.gz
fp=$(openssl pkey -pubin -in "$dir/local-builder.pub" -outform DER | sha256sum | cut -d' ' -f1)
test "$fp" = "${IORI_LOCAL_BUILDER_SPKI_SHA256:?}"
openssl dgst -sha256 -verify "$dir/local-builder.pub" -signature "$dir/archive.sig" "$file"
openssl dgst -sha256 -verify "$dir/local-builder.pub" -signature "$dir/local-build.sig" "$dir/local-build.json"
(cd "$dir" && sha256sum -c SHA256SUMS)
```

## Границы проверки

`archive.sigstore.json` и `local-build.sigstore.json` содержат те же подписи, что и файлы DER. Подписанный индекс `local-build.json` связывает SHA архива, манифеста, описи, запроса и каждой пары SPDX и DSSE. Его поля `trustedBuild` и `productionApproval` равны `false`. В 20 аттестациях SLSA указан идентификатор локального сборщика с отпечатком его ключа. Подписи проверены Cosign и OpenSSL. Предмет каждой аттестации сверен с манифестом OCI или исполняемым файлом внутри сжатого архива.

Для промышленного выпуска требуется независимое воспроизведение в доверенной среде, комплект аттестаций с регистрацией в журнале и отдельная подпись владельца выпуска. Для допуска используйте утверждённую вне пакета политику и штатные проверки Iori. Файлы `release-evidence.json` и `release.sigstore.json` здесь отсутствуют.
