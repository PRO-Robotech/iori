# Публикация carrier Iori в Zot

Установите чарт после готовности Zot с профилем
`zot-workload-identity.yaml` и cert-manager, перед включением Iori workload
admission и запуском tenant Pod.

```bash
helm install iori-launch-publisher ./launch-publisher \
  --namespace prt-zot --wait --timeout 10m \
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
адрес источника для Pod. Можно использовать адрес доверенного bootstrap OCI
registry на Docker bridge, если тот доступен из Kind. Helm связывает имя
источника с IP через `hostAliases`, а TLS проверяет это имя с заданным CA.
Загрузка образов Job самим kubelet использует разрешение имён и доверие узла.

В `prt-zot` cert-manager выпускает самоподписанный сертификат
`iori-launch-publisher-signer` для подписи кода. Ключ ECDSA P-256 в формате
PKCS#8 монтируется только в основной контейнер Job. Init-контейнер переносит
статический исполняемый файл Iori в том в памяти. Тот же том хранит
краткоживущие registry credentials, рабочие файлы и результаты Cosign.
Чарт даёт Job право читать и запечатывать один ConfigMap. Удостоверение
Zot действует для одного репозитория carrier.

Job независимо сверяет исходный и опубликованный digest, подписывает точный
адрес Zot и перечитывает его OCI-подпись. Cosign проверяет Sigstore Bundle v0.3
ключом из сертификата без обращения к Rekor или TUF. Успешный Job запечатывает
`prt-zot/iori-launch-publisher`. ConfigMap содержит `carrier-image`,
`publisher-public.pem`, `publisher-key.sha256` и `signature-bundle.json`.
При повторе Job подтверждает уже запечатанную публикацию и сохранённую подпись.

Этот релиз удостоверяет платформенный carrier. Сборки приложений подписывает
уполномоченный издатель приложений. Политика приёма workload должна доверять
публичным ключам для используемых образов. При политике с одним публичным
ключом она примет только образы, подписанные соответствующим ключом.
