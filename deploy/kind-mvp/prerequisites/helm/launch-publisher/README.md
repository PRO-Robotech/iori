# Публикация carrier Iori в Zot

Установите чарт после готовности Zot с профилем
`zot-workload-identity.yaml` и релиза `bao-certificates` в `prt-zot`, перед
включением Iori workload admission и запуском tenant Pod.

```bash
helm install --create-namespace --wait --timeout 10m iori-launch-publisher ./launch-publisher \
  --namespace prt-zot \
  --set-string "adapterImage=$IORI_ADAPTER_IMAGE" \
  --set-string "toolingImage=$IORI_PUBLISHER_TOOLING_IMAGE" \
  --set-string "source.image=$IORI_CARRIER_SOURCE" \
  --set-string "source.ip=$IORI_CARRIER_SOURCE_IP" \
  --set-file "source.caPEM=$IORI_CARRIER_SOURCE_CA"
```

Укажите digest образа Iori с командой `kind-publisher` и digest образа с
`skopeo` и Cosign `v3.1.6`. Оба образа должны быть доступны kubelet при
создании Job. Источник carrier имеет вид
`registry:port/iori/iori-launch-init@sha256:…`. `source.ip` закрепляет
адрес источника для Pod. Для DNS-имени Helm добавляет `hostAliases`, а издатель
проверяет TLS-сертификат реестра по этому имени и заданному CA. Для адреса вида `172.18.0.2:30555` укажите тот же
IP в `source.ip` и IP SAN в сертификате реестра. Такой адрес должен быть
доступен из Kind по Docker bridge.
Загрузка образов Job самим kubelet использует разрешение имён и доверие узла.

Релиз `bao-certificates` запрашивает через cert-manager сертификат
`tls-launch-publisher` у OpenBao `pki-image-signing/sign/launch-publisher`.
Издатель проверяет назначение сертификата и цепочку до выделенного CA
`image-signing` под общим корнем Kind. Ключ ECDSA P-256 в формате PKCS#8
получает только основной контейнер Job. После проверки сертификата издатель
импортирует этот ключ в зашифрованный формат Cosign и сверяет открытый ключ
с сертификатом. Случайный пароль для временной копии существует только в памяти
процессов импорта и подписи. При повторе Job используется исходная пара
из сертификата. Init-контейнер переносит статический
исполняемый файл Iori в том в памяти. Тот же том хранит материалы подписи,
краткоживущие registry credentials, рабочие файлы и результаты Cosign.
Чарт даёт Job право читать и запечатывать один ConfigMap. Удостоверение
Zot действует для одного репозитория carrier.

Job независимо сверяет исходный и опубликованный digest, подписывает точный
адрес Zot и перечитывает его OCI-подпись. Cosign проверяет Sigstore Bundle v0.3
ключом из сертификата без обращения к Rekor или TUF. Успешный Job запечатывает
`prt-zot/iori-launch-publisher`. ConfigMap содержит `carrier-image`,
`publisher-public.pem`, `publisher-key.sha256` и `signature-bundle.json`.
При повторе Job подтверждает уже запечатанную публикацию и сохранённую подпись.

Этот релиз удостоверяет только платформенный carrier. Для образов приложений
нужен [отдельный издатель](../application-publisher/README.md). Политика
приёма workload проверяет подпись каждого вида образов своим публичным ключом.
