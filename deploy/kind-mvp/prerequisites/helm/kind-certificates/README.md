# Сертификаты Kind

Установите cert-manager до выпуска сертификатов. Один и тот же чарт выпускает материалы только в namespace своего релиза.

```bash
certificates="$PWD/deploy/kind-mvp/prerequisites/helm/kind-certificates"
for namespace in prt-iori prt-kaname prt-envoy prt-openbao prt-zot prt-cnpg; do
  helm install iori-kind-certificates "$certificates" -n "$namespace" --create-namespace --wait
  kubectl -n "$namespace" wait --for=condition=Ready certificates --all --timeout=5m
done
```

Названия Certificate и соответствующего Secret образуются из `iori-kind-` и имени роли. Для xDS, OpenBao, Zot и CloudNativePG Secret сохраняет имя, которое использует штатный компонент. CA TLS-серверов, TLS-клиентов и ключей подписи разделены. CA xDS поддерживает клиентскую и серверную проверку Envoy. Cert-manager ротирует обычные листовые TLS-ключи. Ключи с закреплённым SPKI, ключи подписи и источники долговременных секретов сохраняются при повторном выпуске сертификата.

Потребитель проверяет установленный `Certificate`, его `issuerRef`, условие `Ready` и точный Secret. Идентичности для входящих TLS-соединений, чтения состояния и публикации наблюдений используют отдельные сертификаты. Канонические адреса и URI находятся в `files/inventory.yaml`.

Клиентское удостоверение kube-apiserver для admission webhook и его публичный CA подготовьте до запуска Kind. Сервер `iori-controller-native-create` получает собственный сертификат после установки этого чарта. Чтобы выпустить отдельное удостоверение личного оператора, передайте точный SPIFFE URI при установке релиза в `prt-iori` через `--set-string operatorSPIFFE=…`.
