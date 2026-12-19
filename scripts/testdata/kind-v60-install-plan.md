<!-- package:inputs -->

| `IORI_ENVOY_GATEWAY_IMAGE` | `iori/iori-envoy-gateway@sha256:002f05b7b626289908cdeeac46229dd9070d0247bb5274031af0200da238b632` |
| `IORI_ADAPTER_IMAGE` | `iori/iori-adapter@sha256:8410482d8e11fb8f222d8b3c116bf9ea6c4525b6a49b65f5ec19c78c62efc88c` |
| `IORI_ADMIN_IMAGE` | `iori/iori-admin@sha256:a8394056a7345c66889a7aebd813b94e86c716b5c01b2b4cb3bffbccd0096237` |
| `IORI_CONTROLLER_IMAGE` | `iori/iori-controller@sha256:761d373331bfe92a85688aa43509a2f93268e9bcdf46b4c052f3fe6b34d6573a` |
| `IORI_API_IMAGE` | `iori/iori-api@sha256:50ad9636057a99653048fb8c1924d56d9f054e45917c879157a4d00336b41c9b` |
| `IORI_PROJECTION_IMAGE` | `iori/iori-vault-projection-owner@sha256:67ca384abd115a40178938a5eec2532ea6371745d9992be4d63eb3ab9366db1a` |
| `IORI_CARRIER_IMAGE` | `iori/iori-launch-init@sha256:56d054d43bafeb2c7328e23f79aadfd97a43e05dc335f6b03bca1b3ca70c056a` |
| `IORI_WAL_IMAGE` | `iori/iori-wal-owner@sha256:05214b3a816c430fa0fc1854c2bc2ef2c8b7d1bfc3859eacb71e9146e153e667` |
| `IORI_PUBLISHER_TOOLING_IMAGE` | `iori/iori-launch-init-publisher-tools@sha256:9175dca89d06299c41885ba7d1c20d6e7038acb91258e98ad6153a341cb38545` |
| `KANAME_IMAGE` | `iori/kaname@sha256:2dfd5b57be4193df7e5e73632545eab75c3c5ff0718a9f7af9ea5e27b76053ef` |

## Последовательность установки

`kind create cluster --config kind-openbao.yaml --name iori-rollout --wait 180s`

```sh
helm install --create-namespace --wait --timeout 5m cert-manager ../../platform/helm/iori-cert-manager-0.2.0.tgz -n prt-cert-manager
helm install --create-namespace --wait --timeout 5m trust-manager ../../platform/helm/iori-trust-manager-0.2.0.tgz -n prt-trust-manager --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 10m openbao ../../platform/helm/iori-openbao-0.2.0.tgz -n prt-openbao --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string openbao.ioriAdapterImage="$IORI_ADAPTER_IMAGE" --set-string runtime.image="$IORI_ADAPTER_IMAGE" --set-string runtime.controllerImage="$IORI_CONTROLLER_IMAGE"
helm install --create-namespace --wait --timeout 5m cnpg ../../platform/helm/iori-cnpg-0.2.0.tgz -n prt-cnpg --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 10m zot ../../platform/helm/iori-zot-0.2.0.tgz -n prt-zot --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.image="$IORI_CARRIER_IMAGE" --set-string source.ip="$IORI_BOOTSTRAP_REGISTRY_IP" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
helm install --create-namespace --wait --timeout 10m envoy ../../platform/helm/iori-envoy-0.2.0.tgz -n prt-envoy --no-hooks --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string gateway-helm.global.images.envoyGateway.image="$IORI_ENVOY_GATEWAY_IMAGE"
helm install --create-namespace --wait --timeout 10m iori-observability ../../platform/helm/iori-observability-0.2.0.tgz -n prt-observability --server-side=false --set-string adapterImage="$IORI_ADAPTER_IMAGE"
helm install --create-namespace --wait --timeout 15m iori-kyverno ../../platform/helm/iori-kyverno-0.2.0.tgz -n prt-kyverno -f ../../platform/kyverno/registry-helper.yaml --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string "kyverno.admissionController.extraInitContainers[0].image=$IORI_ADMIN_IMAGE"
helm install --create-namespace --wait --timeout 15m kaname ../../platform/helm/iori-kaname-0.2.0.tgz -n prt-kaname --wait-for-jobs --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string kaname.image="$KANAME_IMAGE"
helm install --create-namespace --wait --timeout 10m application-publisher ../../platform/helm/iori-oci-publish-0.2.0.tgz -n prt-oci-publish --wait-for-jobs --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string toolingImage="$IORI_PUBLISHER_TOOLING_IMAGE" --set-string source.registry="$IORI_BOOTSTRAP_REGISTRY" --set-file source.caPEM="$IORI_BOOTSTRAP_REGISTRY_CA"
helm install --create-namespace --wait --timeout 15m iori ../../platform/helm/iori-0.2.0.tgz -n prt-iori --wait-for-jobs --set-string adapterImage="$IORI_ADAPTER_IMAGE" --set-string kindApplication.sourceRevision=fff80aaea35554f0b0e596c91adf361e5a5dc7b1 --set-string kindApplication.images.api="$IORI_API_IMAGE" --set-string kindApplication.images.controller="$IORI_CONTROLLER_IMAGE" --set-string kindApplication.images.adapter="$IORI_ADAPTER_IMAGE" --set-string kindApplication.images.admin="$IORI_ADMIN_IMAGE" --set-string kindApplication.images.projection="$IORI_PROJECTION_IMAGE" --set-string kindApplication.images.carrier="$IORI_CARRIER_IMAGE" --set-string kindApplication.images.wal="$IORI_WAL_IMAGE" --set-string kindApplication.kanameImage="$KANAME_IMAGE"
```

## Приёмка

```sh
python3 -IB "$IORI_PACKAGE/deploy/platform/tests/helm_service_checks.py" --accept --kubeconfig "$KUBECONFIG" --kube-context kind-iori-rollout
helm test iori-kyverno -n prt-kyverno --kube-context kind-iori-rollout
python3 -B "$IORI_PACKAGE/deploy/iori/tests/accept_openbao_kind.py" --context kind-iori-rollout --package "$IORI_PACKAGE" --registry "$IORI_BOOTSTRAP_REGISTRY" --scenario all
```

<!-- package:end -->
