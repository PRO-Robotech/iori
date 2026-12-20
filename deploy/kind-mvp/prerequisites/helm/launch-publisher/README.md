# Публикация служебного образа Iori в Zot

Релиз `zot` резервирует ConfigMap `prt-zot/iori-launch-publisher` для открытой квитанции и объявляет ожидаемый `carrierDigest`. Постоянный контроллер `application-publisher` из `prt-oci-publish` сверяет исходный образ, публикацию и подпись. Готовность релиза издателя подтверждает этот результат до установки Iori. [Последовательность установки Kind](../../../../../docs/deployment/openbao-kind.md#последовательность-установки) · [Резерв квитанции Zot](../../../../platform/zot/templates/publish.yaml)

## Что получает издатель

Закреплённый служебный образ `iori-launch-init` берётся из каталога `oci/iori-launch-init` проверенного пакета. В Kind этот каталог доступен издателю в `/inputs/carrier` с рекурсивным монтированием только для чтения. Сохраните распакованный каталог на время жизни узла. Издатель сверяет Linux/amd64, `carrierDigest`, размеры и SHA-256 конфигурации и слоя. Затем Skopeo копирует `oci:/inputs/carrier:iori-launch-init` с сохранением digest по адресу `zot.prt-zot.svc.cluster.local:5000/iori/system/iori-launch-init`. При ошибке проверьте контрольные суммы файлов пакета и доступность тома для UID 65532. [Проверка и копирование образа](../../../../../internal/kindpublisher/publisher.go)

## Кто подписывает образ

В `prt-oci-publish` cert-manager выпускает `tls-iori-launch-publisher-signer` у OpenBao `pki-image-signing/sign/launch-publisher`. Основной контейнер `application-publisher` монтирует закрытый ключ из Secret `tls-launch-publisher`. Издатель сверяет назначение `CodeSigning` и цепочку от `image-signing` до корня Kind. Для подписи Cosign он использует проверенный ключ ECDSA P-256 и временную рабочую копию. `stage-adapter` монтирует только том с исполняемым файлом. Удостоверение Zot издателя ограничено одним репозиторием launcher. [Монтирования и сетевые ограничения](../../../../platform/oci-publish/templates/publisher.yaml)

Контроллер сверяет исходный и опубликованный digest, подписывает точный адрес Zot и перечитывает OCI-подпись. Cosign проверяет Sigstore Bundle v0.3 ключом из сертификата. Только после сверки контроллер запечатывает `prt-zot/iori-launch-publisher` с полями `carrier-image`, `publisher-public.pem`, `publisher-key.sha256` и `signature-bundle.json`. При повторном запуске он проверяет сохранённую квитанцию, опубликованный образ и подпись. Подписант образов приложений использует отдельный ключ. [Цикл сверки](../../../../../cmd/iori-adapter/application_publisher.go) · [Издатель образов приложений](../application-publisher/README.md)
