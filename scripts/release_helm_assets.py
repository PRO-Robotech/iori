# Copyright (c) PRO-Robotech
# SPDX-License-Identifier: Apache-2.0
"""Site assets introduced by the Helm installation profile."""

import ast
import hashlib
import json
import re
import tarfile

HELM_SITE_DIRECTORIES = ("deploy/iori", "deploy/kind-mvp/prerequisites")
PREREQUISITES = HELM_SITE_DIRECTORIES[1]
V37_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.4.tgz"
V39_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.5.tgz"
V40_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.6.tgz"
V44_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.7.tgz"
V45_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.8.tgz"
V52_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.12.tgz"
V54_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.13.tgz"
V55_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.14.tgz"
V56_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.15.tgz"
V57_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.19.tgz"
V59_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.20.tgz"
V73_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.21.tgz"
V75_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.22.tgz"
V78_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.27.tgz"
V81_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.28.tgz"
V82_KANAME_INSTALLATION = f"{PREREQUISITES}/helm/kaname-installation-0.1.29.tgz"
KIND_HOOK_CHARTS = {
    f"{PREREQUISITES}/helm/openbao-0.30.8.tgz": "a1a202d6300de36b3be9d924d52ba7dd24c6a1c7cd5b660b9bbda975f725f02b",
    f"{PREREQUISITES}/helm/zot-0.1.124.tgz": "5049ddf00e90c9288e810c4452ebcf7f5a96f6ddc253ab2e1202040567076965",
    f"{PREREQUISITES}/helm/acceptance/openbao-0.30.8.tgz": "f796de69de03e0aa7ad9d4c817af325c5e8672c69dafc52598c2283ea451fa64",
    f"{PREREQUISITES}/helm/acceptance/zot-0.1.124.tgz": "33eff390ebf0e71abb9916fbcd1dbd68db84b1c30b17374e2d74d93367f5706f",
}
KIND_BUILD_REGISTRY = f"{PREREQUISITES}/kind-build-registry.yaml"
KIND_BUILD_REGISTRY_TEST = f"{PREREQUISITES}/helm/release-authority/tests/render.py"
KIND_MANAGED_HTTPS_ISSUER = f"{PREREQUISITES}/managed-https-issuer.yaml"
# Keep the upstream tag and index as provenance. Kind pulls the exact amd64 child.
KIND_PROVIDERS = {
    "cnpg-kaname-postgresql": (
        "ghcr.io/cloudnative-pg/postgresql:16.16-202612140810-standard-trixie", "database.image",
        "fc1d69e76b6af748870952705311c14d5b33df7f0d8306fa045bd67c91e32241",
    ),
    "cnpg-iori-postgresql": (
        "ghcr.io/cloudnative-pg/postgresql:18.6-system-trixie", "postgresql.image",
        "48a0038fdd9672d12853d5300666b2592f97f9d34a993ea42e3ecb5a9a5e43e3",
    ),
    "kyverno-admission": (
        "reg.kyverno.io/kyverno/kyverno:v1.20.0", "admissionController.container.image",
        "9de49c5416ea536f00a205527197ac048abdf32c5a75d633cd9afff8928f359d",
    ),
    "kyverno-pre": (
        "reg.kyverno.io/kyverno/kyvernopre:v1.20.0", "admissionController.initContainer.image",
        "339067e083430e0c97007541bef9cfdbac89bee13f7228772c77ae8aead14b8b",
    ),
    "kyverno-background": (
        "reg.kyverno.io/kyverno/background-controller:v1.20.0", "backgroundController.image",
        "c72df38320a48fc9de10f9d23d087a117853bb08207b7f60f6d1e8457fb3ddb7",
    ),
    "kyverno-cleanup": (
        "reg.kyverno.io/kyverno/cleanup-controller:v1.20.0", "cleanupController.image",
        "0f9ce0c203561c52499e871a987ff987371f57385fcafe7af1a01dfd6db1feee",
    ),
    "kyverno-reports": (
        "reg.kyverno.io/kyverno/reports-controller:v1.20.0", "reportsController.image",
        "f54e3cc106fadb1a615d0ec11c42f741f51d3580a5f70dfbe7bd7ec58864ef03",
    ),
}
KIND_PROVIDER_INDEXES = {
    f"{PREREQUISITES}/upstream/{role}.json": pin for role, (_, _, pin) in KIND_PROVIDERS.items()
}
# An index and its selected linux/amd64 manifest are distinct provenance items.
# For OpenBao and Zot the original reference is already a single OCI manifest.
KIND_UPSTREAM = {
    "kube-apiserver": (
        "registry.k8s.io/kube-apiserver:v1.37.0",
        "d1045e5c6d2f016797d22143eba7502e1bb712a4681836a7c35763a9c192dd70",
    ),
    "kube-controller-manager": (
        "registry.k8s.io/kube-controller-manager:v1.37.0",
        "997c997924eb8574f63f204a0b0af133aaf33c10df84009c32d34037f4e0e077",
    ),
    "kube-scheduler": (
        "registry.k8s.io/kube-scheduler:v1.37.0",
        "a27622f132aa09cf2461ba077894a070c0186ec607366d14e805912d4804d11f",
    ),
    "etcd": (
        "registry.k8s.io/etcd:3.7.0-0",
        "6ecefbe2510c4a30573a62a4d6dd175acf881ca67003fcd91849a16df7a724d5",
    ),
    "kube-proxy": (
        "registry.k8s.io/kube-proxy:v1.37.0",
        "77bf2b08ff8ac1a4a446cffaa85e79e87379c8cb54fcf60f2cb6c62c966829c8",
    ),
    "coredns": (
        "registry.k8s.io/coredns/coredns:v1.14.6",
        "900f9c109f7a33545d3c811516e8376df9019147b750f5ce3e254468769176ea",
    ),
    "cert-manager-controller": (
        "quay.io/jetstack/cert-manager-controller",
        "9f4f96a33c7774cef24466fcd85031997531a03a8d117f151126baa8d1290dcc",
    ),
    "cert-manager-webhook": (
        "quay.io/jetstack/cert-manager-webhook",
        "055ac8e9de6a0ba6763794838fe38944acc650f68ebe1b01dd8be079e580f458",
    ),
    "cert-manager-cainjector": (
        "quay.io/jetstack/cert-manager-cainjector",
        "083d0e906f8eb44e255fe4ff817ae54e49f9ed82e22f1011bb4e9e4f4b8a641f",
    ),
    "cert-manager-startupapicheck": (
        "quay.io/jetstack/cert-manager-startupapicheck",
        "1c519d4afca1413d1e4ccd78bdc756184418ab55a34569a3b3de39d32f9974e1",
    ),
    "openbao-agent-envoy": (
        "ghcr.io/openbao/openbao:2.7.3",
        "b9418c63e2185157d8ee8689a8a93265d5aadad677d6320156172bd42ad3b10b",
    ),
    "zot-registry": (
        "ghcr.io/project-zot/zot-linux-amd64:v2.1.24",
        "9988964dc3f76fed99ad9097d096724d2ebce996643de27fc3915c83491b5a91",
    ),
    "cnpg-generated-bootstrap": (
        "ghcr.io/cloudnative-pg/cloudnative-pg:1.31.0",
        "6ed63fb1eabc68487e1abdc5ca70973ccb8caced885f887a8953f0260ca9293e",
    ),
    "kaname-mailbox": (
        "ghcr.io/axllent/mailpit:v1.35.1",
        "1f1a10999bb1ff72519f4d2693b1e08d878dd90f3beeb6abb5ecf1889f960721",
    ),
    "envoy-dataplane": (
        "docker.io/envoyproxy/envoy:distroless-v1.40.2",
        "09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded",
    ),
    "victoria-operator": (
        "docker.io/victoriametrics/operator:v0.76.0",
        "c0655485e33b4bcac00839f4842778fa807a9344d33729684a14f26e5a1e2755",
    ),
    "victoria-logs": (
        "docker.io/victoriametrics/victoria-logs",
        "66f069eca6c23ac2480e4344df62e70875834d90659d54897ab8ab46380ab673",
    ),
    "victoria-metrics": (
        "docker.io/victoriametrics/victoria-metrics",
        "ba4d76cc1259e3cd11333778b303a9ba3e0929c7d6331888596abb056b31e4af",
    ),
    "kyverno-tests": (
        "ghcr.io/kyverno/readiness-checker:v1.20.0",
        "6079a30d75fe7ba868a5a7e5dfa71ee92a3a8bae97adcea1c8cfb1009280ee6c",
    ),
}
V78_METRICS_UPSTREAM = {
    "vmagent": ("docker.io/victoriametrics/vmagent", "3eeb7e7607687d926a2d70379575e0e087715a61a1d779c5e808ab7ca87c69d3"),
    "vmagent-reloader": ("docker.io/victoriametrics/operator", "9cd445beaa43c3e6481918562c0aaa4e81c0afc9e10e2895f120b553b3079381"),
}
KIND_DIRECT_MANIFESTS = {"openbao-agent-envoy", "zot-registry"}
KIND_KUBEADM_TARGETS = {
    "kube-apiserver": "kube-apiserver",
    "kube-controller-manager": "kube-controller-manager",
    "kube-scheduler": "kube-scheduler",
    "etcd": "etcd",
    "kube-proxy": "kubeproxydaemonset",
    "coredns": "corednsdeployment",
}
KIND_CONVERTED = {
    *KIND_KUBEADM_TARGETS, "cert-manager-controller", "cert-manager-webhook",
    "cert-manager-cainjector", "cert-manager-startupapicheck",
}
KIND_UPSTREAM_ROOTS = {
    f"{PREREQUISITES}/upstream/{role}.{'manifest' if role in KIND_DIRECT_MANIFESTS else 'index'}.json": pin
    for role, (_, pin) in KIND_UPSTREAM.items()
}
STANDALONE_HTTPS_ISSUER_ASSETS = (
    KIND_MANAGED_HTTPS_ISSUER,
    *(f"{PREREQUISITES}/helm/managed-https-issuer/{name}" for name in (
        "Chart.yaml", "values.yaml", "templates/_helpers.tpl", "templates/authorization.yaml",
        "templates/guard-certificates.yaml", "templates/guard-credentials.yaml", "templates/guard-resources.yaml",
        "templates/runtime.yaml", "tests/authorization.py", "tests/runtime.py",
    )),
)
V59_HELM_ADDITIONS = (
    KIND_BUILD_REGISTRY, KIND_BUILD_REGISTRY_TEST, f"{PREREQUISITES}/cert-manager-kind.yaml",
    *STANDALONE_HTTPS_ISSUER_ASSETS,
    *KIND_PROVIDER_INDEXES, *KIND_UPSTREAM_ROOTS,
    *(f"{PREREQUISITES}/upstream/{role}.manifest.json" for role in KIND_UPSTREAM if role not in KIND_DIRECT_MANIFESTS),
    *(f"{PREREQUISITES}/upstream/{role}.oci.json" for role in KIND_UPSTREAM if role in KIND_CONVERTED),
    *(f"{PREREQUISITES}/node/bootstrap/{target}+json.json" for target in KIND_KUBEADM_TARGETS.values()),
)
# The Kind mapping, consumer node image, certificate and Zot service must agree.
# The Zot chart archive itself is already pinned in KIND_HOOK_CHARTS.
V59_BUILD_REGISTRY_SHA256 = {
    **KIND_PROVIDER_INDEXES,
    **KIND_UPSTREAM_ROOTS,
    f"{PREREQUISITES}/cert-manager.yaml": "bdb18e348ea8ff52fe4e73da4ed30800f9a9b5fde51dd0c37c03f37accc17f2a",
    f"{PREREQUISITES}/cert-manager-kind.yaml": "7506ca58027b65a6c3d4f52bd04b09af1b45a83d8f09147814c35b93a047d614",
    f"{PREREQUISITES}/openbao-kind.yaml": "4cc649c63aafb9b20810b8f4493f1691acdbb78c89f81809f31b3f85beaf3470",
    f"{PREREQUISITES}/openbao.yaml": "0a67358c8bf936d083136b04274357fc48c3bfdf6e0b711d80e4b4383903f453",
    f"{PREREQUISITES}/cloudnative-pg.yaml": "1c4bdf46429654d6460aa3a66cd25fc7f779f89eea01f83c6f08561f9dcaf885",
    f"{PREREQUISITES}/envoy-gateway.yaml": "e70102ea94abfe0776cc75dccd09b8888e69c20a96fd081051ef608b81a5e330",
    f"{PREREQUISITES}/zot-workload-identity.yaml": "5a2787397760ed26d331f6c0866afc561cbf38048d07b32081b4110f77349efb",
    f"{PREREQUISITES}/helm/kaname-test-mailbox/values.yaml": "5654fdb75acdb16552dcda92ca1100aa50d90b8d168976cdc24e4a6328fe410a",
    f"{PREREQUISITES}/victoria-operator.yaml": "19608d467e8574c26c8c37306ce3ac1ff4fdcae161000204026806d402bb7459",
    f"{PREREQUISITES}/observability.yaml": "738f2ae8d48e594f0372d9eb4793cb59515319e7191b3598f4cbc9e27b996a4d",
    f"{PREREQUISITES}/kyverno.yaml": "2e5a32c26abc5a480f7d32636696ebf07b9ed1e24e85a76c5125096a85ca4dc7",
    "deploy/observability/templates/backends.yaml": "75ff4da9dbfa546e22aea01b7198e470ecf5f4d79fa5bdf416a10b13d1d77879",
    "deploy/observability/templates/query.yaml": "c32ecdb04cb64125da4ffbf0d7b142ba271e751c978b753da46a8ca99b915649",
    "deploy/observability/values.yaml": "544a5ee9f5e3a6ca71a8b356eae59bd6c763a443cc40cf8775b54e3368a349f6",
    "deploy/observability/values.schema.json": "806ff9679f08ce74638e445a00fae0ceb10918b7e6876a0df44fcad662f7c8b2",
    f"{PREREQUISITES}/kyverno-zot-workload-identity.yaml": "24fca997942d746cc77df0c042721ca037020ebbf0bcda45540a2a7b398c0e83",
    KIND_BUILD_REGISTRY: "77181dda3f3c86b2e5ff80144b0f3f14dd93ec2e3771b80467f1e88902498485",
    KIND_MANAGED_HTTPS_ISSUER: "28e06763c5515e91419be0f828a59892ed1a989420f005edababe1c118374b97",
    f"{PREREQUISITES}/kind-openbao.yaml": "128b0bac8cb590646a4a4cc3ed7d249f69a169c770327525ef7edfb119cf8970",
    f"{PREREQUISITES}/release-zot.yaml": "200ed18454d1e2646adcb2fff11f1fdbe173f6aade31c8d20e5c7ed996fa408a",
    f"{PREREQUISITES}/helm/release-authority/Chart.yaml": "b0b89d81c689554b56de05f1f266b7b7fe1832e8536c5ac28e337c20ca8632d3",
    f"{PREREQUISITES}/helm/release-authority/templates/authority.yaml": "32e92c8aeaeba4f434be20c4fb1ec06563e298f0f05e5278b1ae734f090ab91c",
    f"{PREREQUISITES}/helm/release-authority/values.yaml": "bb84694faa6e0bf05383112ba5e267260218eb023b419012f786702efb35e2e4",
}
V61_BUILD_REGISTRY_SHA256 = {
    **V59_BUILD_REGISTRY_SHA256,
    f"{PREREQUISITES}/kind-openbao.yaml": "d861194041630edf62665989a6864904510975669ddf9206dfdd8b498eae532e",
}
KIND_PKI_INVENTORY = f"{PREREQUISITES}/helm/bao-certificates/files/inventory.yaml"
KIND_CNPG_AUDIT_POLICY = f"{PREREQUISITES}/node/cnpg-audit-policy.yaml"
V69_BUILD_REGISTRY_SHA256 = {
    **V61_BUILD_REGISTRY_SHA256,
    f"{PREREQUISITES}/kind-openbao.yaml": "7f33d5d1362495ccc800f0873bc92ba751422b18d52e3d4b00e038fd1b1c69e8",
    KIND_CNPG_AUDIT_POLICY: "a9f91f47577b0b1138e01d321b90a36a24d9dcecbdb633209b99549a2d75394b",
}
DATABASE_WORKLOAD_TEMPLATE = "deploy/iori/templates/_database-workload.tpl"
V71_BUILD_REGISTRY_SHA256 = {
    **V69_BUILD_REGISTRY_SHA256,
    DATABASE_WORKLOAD_TEMPLATE: "dc7464d126577f77cc9909890fd37836e308f88ef72002b061e779d83ea5318e",
    "deploy/observability/templates/query.yaml": "67f087c150fbef6a0e61c3c6fcbdd261530e522826698c11218a521522410227",
    "deploy/observability/templates/network-policy.yaml": "95b0e38e05fe52b750fe14c9fc7ae5f2a9f6b74f5e482d05a3a6aacbd2f6d36b",
    KIND_PKI_INVENTORY: "a2996f29e2c5bb0ca7fc538aef1f617f900a568b568ce9db590329a69d3b460e",
}
V72_BUILD_REGISTRY_SHA256 = {
    **V71_BUILD_REGISTRY_SHA256,
    DATABASE_WORKLOAD_TEMPLATE: "3d1dd22aef1d32e5ac8b264d002a2016c0635c0cdadce4afd425165e7d6ec600",
    KIND_PKI_INVENTORY: "79ff8b5f4a53a0a8ec15de65418c5e4cbd0656bcb747187bec249513e56ef708",
}
V73_BUILD_REGISTRY_SHA256 = {
    **V72_BUILD_REGISTRY_SHA256,
    f"{PREREQUISITES}/openbao-kind.yaml": "4dbd266d2caf549fb57d054737716f5b5f8b19f74e0902ef60548cd925d30313",
}
V75_BUILD_REGISTRY_SHA256 = {
    **V73_BUILD_REGISTRY_SHA256,
    DATABASE_WORKLOAD_TEMPLATE: "b936c5febc6d2b6da5b4e1a02d6b09a55ab23e9258e5bebf7558e891a67487a4",
}
V77_BUILD_REGISTRY_SHA256 = {
    **V75_BUILD_REGISTRY_SHA256,
    "deploy/observability/templates/query.yaml": "ebad3d904d20e17a3f9b817b75a567d7a905a0cb80279947e5f4a68ca8177e51",
    KIND_CNPG_AUDIT_POLICY: "527fa5e1dfcc3498b95919f6c96541eae0e38955bfbadf1a863b5f87559e489f",
    DATABASE_WORKLOAD_TEMPLATE: "4e0eca6444acb221006c5aa9e1c3028f79f0133a21a015173d80dd2a40b54719",
    KIND_PKI_INVENTORY: "fc0afb64d6e21599784859ff98d07c58e61ce555213ee0468b93a9f196d95d55",
}
# Historical releases use these standalone installation and test inputs.
# The v78 parent charts supply the corresponding resources and values.
V78_ARCHIVED_ASSETS = (
    f"{PREREQUISITES}/cert-manager-kind.yaml",
    f"{PREREQUISITES}/cloudnative-pg.yaml",
    f"{PREREQUISITES}/envoy-gateway.yaml",
    f"{PREREQUISITES}/helm/acceptance/openbao-0.30.8.tgz",
    f"{PREREQUISITES}/helm/acceptance/zot-0.1.124.tgz",
    f"{PREREQUISITES}/helm/bao-cnpg-profile/Chart.yaml",
    f"{PREREQUISITES}/helm/bao-cnpg-profile/templates/profile.yaml",
    f"{PREREQUISITES}/helm/bao-cnpg-profile/tests/render.py",
    f"{PREREQUISITES}/helm/bao-cnpg-profile/values.yaml",
    f"{PREREQUISITES}/helm/bao-kyverno-profile/Chart.yaml",
    f"{PREREQUISITES}/helm/bao-kyverno-profile/templates/profile.yaml",
    f"{PREREQUISITES}/helm/bao-kyverno-profile/tests/render.py",
    f"{PREREQUISITES}/helm/bao-kyverno-profile/values.yaml",
    f"{PREREQUISITES}/helm/bao-platform-controller/.helmignore",
    f"{PREREQUISITES}/helm/bao-platform-controller/Chart.yaml",
    f"{PREREQUISITES}/helm/bao-platform-controller/templates/controller.yaml",
    f"{PREREQUISITES}/helm/bao-platform-controller/tests/render.py",
    f"{PREREQUISITES}/helm/bao-platform-controller/values.yaml",
    f"{PREREQUISITES}/helm/envoy-class/Chart.yaml",
    f"{PREREQUISITES}/helm/envoy-class/templates/class.yaml",
    f"{PREREQUISITES}/helm/kaname-auth-edge/Chart.yaml",
    f"{PREREQUISITES}/helm/kaname-auth-edge/README.md",
    f"{PREREQUISITES}/helm/kaname-auth-edge/files/auth.js",
    f"{PREREQUISITES}/helm/kaname-auth-edge/files/form.html",
    f"{PREREQUISITES}/helm/kaname-auth-edge/templates/_trust.tpl",
    f"{PREREQUISITES}/helm/kaname-auth-edge/templates/edge.yaml",
    f"{PREREQUISITES}/helm/kaname-auth-edge/tests/browser.cjs",
    f"{PREREQUISITES}/helm/kaname-auth-edge/tests/render.py",
    f"{PREREQUISITES}/helm/kaname-auth-edge/values.yaml",
    f"{PREREQUISITES}/helm/kaname-test-mailbox/Chart.yaml",
    f"{PREREQUISITES}/helm/kaname-test-mailbox/README.md",
    f"{PREREQUISITES}/helm/kaname-test-mailbox/templates/mailbox.yaml",
    f"{PREREQUISITES}/helm/kaname-test-mailbox/values.schema.json",
    f"{PREREQUISITES}/helm/kaname-test-mailbox/values.yaml",
    f"{PREREQUISITES}/helm/kind-certificates/Chart.yaml",
    f"{PREREQUISITES}/helm/kind-certificates/README.md",
    f"{PREREQUISITES}/helm/kind-certificates/templates/certificates.yaml",
    f"{PREREQUISITES}/helm/kind-certificates/templates/readiness.yaml",
    f"{PREREQUISITES}/helm/kind-certificates/tests/render.py",
    f"{PREREQUISITES}/helm/kind-certificates/values.yaml",
    f"{PREREQUISITES}/helm/kind-identity/Chart.yaml",
    f"{PREREQUISITES}/helm/kind-identity/README.md",
    f"{PREREQUISITES}/helm/kind-identity/kaname-publication.yaml",
    f"{PREREQUISITES}/helm/kind-identity/templates/install.yaml",
    f"{PREREQUISITES}/helm/kind-identity/tests/render.py",
    f"{PREREQUISITES}/helm/kind-identity/values.yaml",
    f"{PREREQUISITES}/helm/kyverno-admission-rbac/Chart.yaml",
    f"{PREREQUISITES}/helm/kyverno-admission-rbac/README.md",
    f"{PREREQUISITES}/helm/kyverno-admission-rbac/templates/_helpers.tpl",
    f"{PREREQUISITES}/helm/kyverno-admission-rbac/templates/aggregated-roles.yaml",
    f"{PREREQUISITES}/helm/kyverno-admission-rbac/templates/rbac.yaml",
    f"{PREREQUISITES}/helm/openbao-jwt-bootstrap/Chart.yaml",
    f"{PREREQUISITES}/helm/openbao-jwt-bootstrap/README.md",
    f"{PREREQUISITES}/helm/openbao-jwt-bootstrap/templates/prepare.yaml",
    f"{PREREQUISITES}/helm/openbao-jwt-bootstrap/templates/validate.yaml",
    f"{PREREQUISITES}/helm/openbao-jwt-bootstrap/tests/render.py",
    f"{PREREQUISITES}/helm/openbao-jwt-bootstrap/values.yaml",
    f"{PREREQUISITES}/helm/provider-materials/Chart.yaml",
    f"{PREREQUISITES}/helm/provider-materials/README.md",
    f"{PREREQUISITES}/helm/provider-materials/templates/kyverno.yaml",
    f"{PREREQUISITES}/helm/provider-materials/templates/materials.yaml",
    f"{PREREQUISITES}/helm/provider-materials/templates/zot-public.yaml",
    f"{PREREQUISITES}/helm/provider-materials/tests/verify-envoy.py",
    f"{PREREQUISITES}/helm/provider-materials/tests/verify-kyverno.py",
    f"{PREREQUISITES}/helm/provider-materials/tests/verify-zot-workload-identity.py",
    f"{PREREQUISITES}/helm/provider-materials/values.schema.json",
    f"{PREREQUISITES}/helm/provider-materials/values.yaml",
    f"{PREREQUISITES}/kaname/templates/_helpers.tpl",
    f"{PREREQUISITES}/kaname/templates/_kind-bao.tpl",
    f"{PREREQUISITES}/kaname/templates/_postgres.tpl",
    f"{PREREQUISITES}/kaname/templates/authority-delivery.yaml",
    f"{PREREQUISITES}/kaname/templates/authority-publication.yaml",
    f"{PREREQUISITES}/kaname/templates/bao-agent.yaml",
    f"{PREREQUISITES}/kaname/templates/bao-private-agent.yaml",
    f"{PREREQUISITES}/kaname/templates/material.yaml",
    f"{PREREQUISITES}/kaname/templates/postgresql.yaml",
    f"{PREREQUISITES}/kaname/tests/test_kind_bao.py",
    f"{PREREQUISITES}/kaname/tests/test_postgresql_tls.py",
    f"{PREREQUISITES}/kaname/tests/test_registration_writer_config.py",
    f"{PREREQUISITES}/kind-kaname.yaml",
    f"{PREREQUISITES}/kyverno.yaml",
    f"{PREREQUISITES}/observability.yaml",
    f"{PREREQUISITES}/openbao-kind.yaml",
    f"{PREREQUISITES}/victoria-operator.yaml",
    "scripts/build-kind-hook-charts.py",
    "scripts/test-kind-hook-charts.py",
)
V78_BUILD_REGISTRY_SHA256 = {
    **{path: pin for path, pin in V77_BUILD_REGISTRY_SHA256.items() if path not in STANDALONE_HTTPS_ISSUER_ASSETS + V78_ARCHIVED_ASSETS},
    "deploy/observability/templates/backends.yaml": "2f90244827c9efbefbf872fe631199d50c4b91d079c81a85570889eb2f3b348d",
    "deploy/observability/templates/query.yaml": "c32ecdb04cb64125da4ffbf0d7b142ba271e751c978b753da46a8ca99b915649",
    "deploy/kind-mvp/prerequisites/kind-openbao.yaml": "cbe9232601788a39ff068f92517ccb93595cee91747e1f7e52fec211062732f8",
    "deploy/iori/templates/_database-workload.tpl": "576c7f1c0391563fd0dba901aac9309b25cc2bd7f44aa62f17e9ae25a248e749",
    "deploy/observability/templates/network-policy.yaml": "36b15518dc2bb78082cf337daada0ab3717abd2a7adbb3cd825bb6e948bc9eb6",
    "deploy/kind-mvp/prerequisites/helm/bao-certificates/files/inventory.yaml": "7af2272bc81ea911dbef0912bfe0600b9deaa1d684b2ac208cd37cbb90280f32",
    "deploy/kind-mvp/prerequisites/node/openbao-runtime.json": "f4cb89dae48555e02039430cb756800b5b0ac69f8f85afc4a95c09147b7cf406",
    "deploy/kind-mvp/prerequisites/upstream/vmagent-reloader.index.json": "9cd445beaa43c3e6481918562c0aaa4e81c0afc9e10e2895f120b553b3079381",
    "deploy/kind-mvp/prerequisites/upstream/vmagent-reloader.manifest.json": "1fd37115a62e85ef42100e7d4f2022fc656e0354eeaf36b9c5c81ad1d4b184a2",
    "deploy/kind-mvp/prerequisites/upstream/vmagent.index.json": "3eeb7e7607687d926a2d70379575e0e087715a61a1d779c5e808ab7ca87c69d3",
    "deploy/kind-mvp/prerequisites/upstream/vmagent.manifest.json": "81e54ab4b5b7a08ec5bf3056e2e4cf110374e7d7b96824e322f36314c90e30f5",
    "deploy/postgresql/20261205130000_job_ledger.sql": "90109e60277fd35faf1266894c9547a7dcdf3a81c6a08e6505cebc31945f497f",
    "deploy/postgresql/20261205140000_job_outcomes.sql": "bfec444e0164f17010332a375ad188e356c4f60c68dad61d16e80cc969debe15",
    "deploy/postgresql/20261213020000_job_fence_dispatch.sql": "d4bf736f7f2769d33319e12bfb642deb51e120f038dc8b5ddc2953dbe4623d66",
    "deploy/postgresql/20261213030000_job_pod_attempts.sql": "9841aea26181aa607da0c830ef6cf3d766d7172319f94e9d4f119609af89e459",
    "deploy/postgresql/20261220060000_kind_job_activation.sql": "f915c9fa0c155a7c67397a1e6e090df444bcf9946d706658b6b1f48944b32f4c",
    "deploy/postgresql/20261220100000_kind_job_outcome_readback.sql": "dc438e2455ac01f05a844aed0be828b7821d87bc7bd901b7e4a4ba5938355c53",
    "deploy/postgresql/20261220190000_kind_job_activation_expiry.sql": "328eaaa3fdcf1d1b6f0cfcfe3b0a4e18f44d4d9e43997fb02793a4f75a4cf502",
    "deploy/postgresql/20261207020000_job_plans.sql": "508edac0b30ba25283674e871404669fdb3e911dad59d331053a9b0007f44d91",
    "deploy/postgresql/20261220180000_job_migration_approvals.sql": "8f9dd641e064b39e619a92e8112d3c28994079035dfac0c31929a6f33df28764",
    "deploy/postgresql/20261213010000_job_issuance.sql": "96de508f12e86ced076e65ec7fbc1ca3685e606c51a6ee439f92edca947f2f88",
    "deploy/postgresql/20261220080000_kind_job_native_issuance.sql": "71372d7cc2a3ecd3ef17713cbe6a8f74c4e03ce73bb34b94939b75c047bf8a2f",
    "deploy/postgresql/20261220090000_kind_job_native_issuance_readback.sql": "c4308cbf5b028b0e9d9b4db1c405b03750888ff8a79be9507d743d9dc2e3edda",
    "deploy/postgresql/20261220070000_job_migration_leases.sql": "2fdecb8867c1cd43812360f50004811011ece3c813b54e51922201532a0afa7b",
    "deploy/postgresql/20261220191000_job_migration_network.sql": "194952c84b2c5ac377a2d554f0d0cdb7f4aade3858467f52960558b4b69c61e6",
    "deploy/postgresql/20261220234000_job_migration_api_readback.sql": "c93b19b843af67182e6da6a1bf0f086e1307299094a395f529c33af8b3c2ca73",
    "deploy/postgresql/20261220234100_job_migration_job_observations.sql": "a74fb9692ca0540f38a03b1128db62b300adc603c8489f710573ae1d1b4d2d7b",
    "deploy/postgresql/20261220234200_job_migration_broker_work.sql": "f9da34ae92e0173507624b77ba1537db9b14be3b18e28e01da7efca3a933ed89",
    "deploy/postgresql/20261220120000_kind_job_admitted_pod_readback.sql": "1fc6d080271fa752948925115417872d2e53492a0337d76d823157590fbdfdba",
    "examples/config-secret-postgres/Dockerfile": "ef675bd698b1393a2947d8208a4f74d9a476e93034fc9ebc0dd8f077fc18a834",
    "examples/config-secret-postgres/go.mod": "dec7dc61a7316483d5a6f59d3581cdfca7bb889cc86cad47971a809f797222fb",
    "examples/config-secret-postgres/go.sum": "10f85f016b4bb4919ddc6453cc8c09962bc186a29d39ed064332a23ed5a58115",
    "examples/config-secret-postgres/main.go": "5d8112cc1e49d5522e8e32eb43ffb577d355e2e222749a3ea0f3f5979c7ea8c7",
    "examples/config-secret-postgres/config.go": "899643fffaf6ca51cbff0f348184368d004a7573d537414579cb751e4931d6c0",
    "examples/config-secret-postgres/notes.go": "80d83c8f1eb251a1d69f258b927e482514f5b01ee5da489902c8461f6fbb5d40",
    "examples/config-secret-postgres/migrate.go": "42c0cdb96ea9c50d9120a4d96bc0be18031ae33aeabab04f1b4f3bca21826943",
    "examples/config-secret-postgres/migrate_test.go": "00eb7266c9a718111e00c61ba75e060769b0a3c679915186f8ba032cf9fa1721",
    "examples/config-secret-postgres/migrations/001_notes.sql": "e301b43bb4f64f902a35a68c67dfba997bd2569a65a18c3b715aeec75e160a7f",
    "examples/config-secret-postgres/README.md": "d57a48cff0c77bf9fd02f20743e8a9f3c36dd4b69d157ffecfe4926bca6efe3e",
    "examples/config-secret-postgres/iori.yaml": "3683798c6cfad612113f7845ea3b1d1935b4b2d653d205685c9c83bbb858b2ed",
}
V79_BUILD_REGISTRY_SHA256 = {
    **V78_BUILD_REGISTRY_SHA256,
    "examples/config-secret-postgres/README.md": "3b40224d3ab1b5ba89eadc872c70eebec5cc99766eaa6fcfb90e8c319ddbaadc",
}
V81_BUILD_REGISTRY_SHA256 = {
    **V79_BUILD_REGISTRY_SHA256,
    "deploy/iori/templates/_database-workload.tpl": "0f1b057ff8fa80eb7e167a32be62d839eafdc0a6d7830df6f2c19dd40e96d064",
}
V82_BUILD_REGISTRY_SHA256 = {
    **V81_BUILD_REGISTRY_SHA256,
    KIND_PKI_INVENTORY: "b3636041a58c6114f50f893f997b78200e6bab2cef66601df451cb784c99ab10",
}
V84_BUILD_REGISTRY_SHA256 = {
    **V82_BUILD_REGISTRY_SHA256,
    "deploy/iori/templates/assignment-controller.yaml": "c38170a1fe953019791b1269cb59ec95b7e89b0288a481728f2175b04a6bdd66",
    "deploy/iori/tests/accept_openbao_kind.py": "8ac6e142b97170218ce022dcbdcb381cd1a7052f69ccf25b0c3d98eceb087af0",
    "deploy/iori/tests/controller_installation_workload.py": "25d48339ab6f93f2808f4711b05c762db93c7583431e10b16e4fb9558aa83351",
    "deploy/iori/tests/test_accept_openbao_kind.py": "5f047f7a75b0810c4e3aaf14025dde8a86a7abfaa367a79274d9a7b2eccde577",
}
V85_BUILD_REGISTRY_SHA256 = {
    **V84_BUILD_REGISTRY_SHA256,
    "deploy/iori/tests/accept_openbao_kind.py": "977d5be6fc64e39746fd8edc858ef2241e569defd9f212046a11f90e7a24ee36",
    "deploy/iori/tests/test_accept_openbao_kind.py": "35c380e25ec1fe649a9b216fbad1d6c15299df6eca41ee15ac6377ac6b0818ff",
    "scripts/test-verify-kind-pki.py": "f8eb60dd48c917991f258de07e4a15b2a7549128dc84fc2ab4a7ccc1fece2cb5",
    "scripts/verify-kind-pki.py": "1df24a326800c92a6975d509429d59abc5c3adac2dfe9e608ee9f881d6f83616",
}
V86_BUILD_REGISTRY_SHA256 = {
    **V85_BUILD_REGISTRY_SHA256,
    KIND_PKI_INVENTORY: "f4d4a5b8820b335595b1a212082999c3a5bd6a4c4a16b0619a3aae24726d9561",
    "deploy/iori/templates/postgresql.yaml": "07b55b6f09f58a776957facd4e61c190a98edd40503174f718f8739776dc5681",
    "deploy/iori/tests/accept_openbao_kind.py": "9cc628610e7ad61d2da6accf45e781a7e80ed3caf7f22a8178c5adee54efbb8c",
    "deploy/iori/tests/cnpg_mtls.py": "1b324fd666ee5502f6175f218bc342fc0e0376f2336957edb6fa4dd4119f7824",
    "deploy/iori/tests/proxy.py": "eff5120224cf08f28a183cdcd15e835a832f7e8c7a0e9302b4eebe4d8203f7de",
    "deploy/iori/tests/test_accept_openbao_kind.py": "0b82460c9283172a042bcb4096daaf2ba2b4a59e986dc13a643fba615ba0284a",
}
V87_BUILD_REGISTRY_SHA256 = {
    **V86_BUILD_REGISTRY_SHA256,
    "deploy/iori/files/kind/api.yaml": "e0f313d1c1a8d01db9209b3e1b4a14c4a6eb3c475711bbeb3230f928c22970fb",
    "deploy/iori/templates/_bao-api-materials.tpl": "45fcca63f92b4484c54a347727a37e11a6808f4e94f349ede50d1d75e67f635d",
    "deploy/iori/templates/admin.yaml": "ce9aa067eceb474652a1c071a89d688643d2e3cfd0576081cd2660df39611425",
    "deploy/iori/tests/bao_install.py": "2285ecdce32c867a98f4d9670c893015ed8af7db306afbdb0d23654544efb6c8",
    "deploy/iori/tests/proxy.py": "6b3821b2477a9a43c8ab735cea55b8a8d1b089dd4d1f9bc204f48437e425fdbb",
}
V88_BUILD_REGISTRY_SHA256 = {
    **V87_BUILD_REGISTRY_SHA256,
    KIND_PKI_INVENTORY: "1df3b42b1b179e0038eda969804407703771427004b3cfe6babf7f84bd314495",
    "deploy/iori/tests/accept_openbao_kind.py": "352388bce03b59bc1485787a4b7c71cb37e6712c7e5a36712b9a0bc0af36cca9",
    "deploy/iori/tests/test_accept_openbao_kind.py": "cb390aa52dcb731894a0f63d7c57f11d1324eab6d63da745586c511f4d82c2d7",
    "deploy/iori/tests/trust_manager_fixture.py": "8eab3d64a9f14a7cb37aff3c47a2ab0a38788a56f9f2bf47e3e4303d812023f4",
    "scripts/test-verify-kind-pki.py": "2c65db286ae5ce61595095e6151ff71eefea0ff9e58f542e04c31db01bc9322a",
    "scripts/verify-kind-pki.py": "374179123c602ca3bb2d6c62b5ae6aa87b43457de7f98d14c9ac177b1c8f4df9",
}
KIND_BUILD_REGISTRY_SHA256 = {
    59: V59_BUILD_REGISTRY_SHA256,
    60: V59_BUILD_REGISTRY_SHA256,
    61: V61_BUILD_REGISTRY_SHA256,
    62: V61_BUILD_REGISTRY_SHA256,
    63: V61_BUILD_REGISTRY_SHA256,
    64: V61_BUILD_REGISTRY_SHA256,
    65: V61_BUILD_REGISTRY_SHA256,
    66: V61_BUILD_REGISTRY_SHA256,
    67: V61_BUILD_REGISTRY_SHA256,
    68: V61_BUILD_REGISTRY_SHA256,
    69: V69_BUILD_REGISTRY_SHA256,
    70: V69_BUILD_REGISTRY_SHA256,
    71: V71_BUILD_REGISTRY_SHA256,
    72: V72_BUILD_REGISTRY_SHA256,
    73: V73_BUILD_REGISTRY_SHA256,
    74: V73_BUILD_REGISTRY_SHA256,
    75: V75_BUILD_REGISTRY_SHA256,
    76: V75_BUILD_REGISTRY_SHA256,
    77: V77_BUILD_REGISTRY_SHA256,
    78: V78_BUILD_REGISTRY_SHA256,
    79: V79_BUILD_REGISTRY_SHA256,
    80: V79_BUILD_REGISTRY_SHA256,
    81: V81_BUILD_REGISTRY_SHA256,
    82: V82_BUILD_REGISTRY_SHA256,
    83: V82_BUILD_REGISTRY_SHA256,
    84: V84_BUILD_REGISTRY_SHA256,
    85: V85_BUILD_REGISTRY_SHA256,
    86: V86_BUILD_REGISTRY_SHA256,
    87: V87_BUILD_REGISTRY_SHA256,
    88: V88_BUILD_REGISTRY_SHA256,
}
V58_HELM_ADDITIONS = (
    *(name for name in KIND_HOOK_CHARTS if "/acceptance/" in name),
    "scripts/build-kind-hook-charts.py",
    "scripts/test-kind-hook-charts.py",
    "scripts/verify-kind-pki.py",
    "scripts/test-verify-kind-pki.py",
)
V57_HELM_ADDITIONS = (
    f"{PREREQUISITES}/helm/bao-certificates/files/iori-base.yaml",
    "deploy/iori/tests/controller_issued.py",
    "deploy/iori/tests/standalone_portal.py",
)
V57_HELM_REMOVALS = (
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/Chart.yaml",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/README.md",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/files/verify-projection.py",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/files/verify_jwt_profile.py",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/openbao-values.yaml",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/templates/_projection.tpl",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/templates/_subject.tpl",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/templates/initialize.yaml",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/tests/render.py",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/values.yaml",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/Chart.yaml",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/README.md",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/templates/_scope.tpl",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/templates/enroll.yaml",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/templates/seed.yaml",
    f"{PREREQUISITES}/helm/kaname-controller-enrollment/values.yaml",
    f"{PREREQUISITES}/helm/provider-materials/templates/envoy.yaml",
)
V56_HELM_REMOVALS = (
    f"{PREREQUISITES}/zot.yaml",
    "deploy/iori/templates/database-credentials.yaml",
)
KANAME_RUNTIME_BUILDER = "scripts/build-kind-kaname-oci.py"
KANAME_RUNTIME_DIR = f"{PREREQUISITES}/kaname-runtime"
KANAME_RUNTIME_PATCH = f"{KANAME_RUNTIME_DIR}/patches/openbao-private-material.patch"
KANAME_NATIVE_LOCK = f"{KANAME_RUNTIME_DIR}/native-runtime.json"
KANAME_NATIVE_IMAGE = f"{KANAME_RUNTIME_DIR}/native-oci.digest"
KANAME_NATIVE_CHART_PATCH = f"{PREREQUISITES}/kaname/patches/native-publication.patch"
KANAME_NATIVE_PATCHES = ("native-wrapping-key-files.patch", "native-model-publication.patch")
KANAME_NATIVE_ASSETS = (
    KANAME_NATIVE_LOCK, KANAME_NATIVE_IMAGE, KANAME_NATIVE_CHART_PATCH,
    *(f"{KANAME_RUNTIME_DIR}/patches/{name}" for name in KANAME_NATIVE_PATCHES),
)
V78_KANAME_NATIVE_DIGEST = "sha256:8ada0d5d6e6685199fa72a32f8d3a5178a9c8b109783d869117b5159e178aab9"
V81_KANAME_NATIVE_DIGEST = "sha256:f0bcf783536b2341bf84f116ceeec3a90764fb4fc7a74b19bd1c637632a34b23"
V82_KANAME_NATIVE_DIGEST = "sha256:dc246440f776b47af1e48e4185c613d7963247f09217a9a6a42a6ed434fd2635"
KANAME_NATIVE_MODEL_MIGRATION = b"20261220130000_model_installation_receipt.sql"
V78_KANAME_NATIVE_INPUT_SHA256 = {
    KANAME_RUNTIME_BUILDER: "54fe70d3181cab2a2a1b70f9a70a8cea7a982cc5b0f42c29009b8a909743b6b9",
    KANAME_RUNTIME_PATCH: "9187d75a08ff28dbe7dad97d7d8c9e3de2c8561cce2f22ad9876de08fd76d68f",
    KANAME_NATIVE_LOCK: "e03b96a8ce014fe659f3d7b49435fceeb677b1eb7a98287f4ea24dc4f157b925",
    KANAME_NATIVE_CHART_PATCH: "a5c47938d6060f118933008a86906cb734d2cd459d4c787c58203b668377e386",
}
V81_KANAME_NATIVE_INPUT_SHA256 = {
    **V78_KANAME_NATIVE_INPUT_SHA256,
    KANAME_RUNTIME_BUILDER: "85c83a5a17a1d99872768b2b650ae02394e8ff00d6b023f2a0074ad37194376a",
    KANAME_NATIVE_LOCK: "144f49e38135afc7f3b9ac6cb04c271cccb978444d5377f77d41bcaad17f9ffe",
}
V82_KANAME_NATIVE_INPUT_SHA256 = {
    **V81_KANAME_NATIVE_INPUT_SHA256,
    KANAME_NATIVE_LOCK: "be585d505c4d336158b0283c4762a7824fe06d3dfa8efe0fdb49d35ea6a969cf",
}
KANAME_NATIVE_RELEASES = {
    **dict.fromkeys((78, 79, 80), (V78_KANAME_NATIVE_DIGEST, V78_KANAME_NATIVE_INPUT_SHA256)),
    81: (V81_KANAME_NATIVE_DIGEST, V81_KANAME_NATIVE_INPUT_SHA256),
    82: (V82_KANAME_NATIVE_DIGEST, V82_KANAME_NATIVE_INPUT_SHA256),
    83: (V82_KANAME_NATIVE_DIGEST, V82_KANAME_NATIVE_INPUT_SHA256),
    84: (V82_KANAME_NATIVE_DIGEST, V82_KANAME_NATIVE_INPUT_SHA256),
    85: (V82_KANAME_NATIVE_DIGEST, V82_KANAME_NATIVE_INPUT_SHA256),
    86: (V82_KANAME_NATIVE_DIGEST, V82_KANAME_NATIVE_INPUT_SHA256),
    87: (V82_KANAME_NATIVE_DIGEST, V82_KANAME_NATIVE_INPUT_SHA256),
    88: (V82_KANAME_NATIVE_DIGEST, V82_KANAME_NATIVE_INPUT_SHA256),
}
V51_MAILBOX_FORWARD = f"{PREREQUISITES}/helm/kaname-test-mailbox/templates/port-forward.yaml"
KIND_KUBELET_CONFIG = f"{PREREQUISITES}/node/credentials.json"
KIND_RUNBOOK = "docs/deployment/openbao-kind.md"
V59_KIND_INSTALL_COUNT = 44
V60_KIND_INSTALL_COUNT = 11
# After reviewing an intentional install input change, update the corresponding pin with kind_install_plan_sha256.
V61_KIND_INSTALL_PLAN_SHA256 = "f45a85ac3238d6d70c146cdbb584ef2ce090df56cb1b22875d7ffed912fda68b"
V73_KIND_INSTALL_PLAN_SHA256 = "371690525942a24338f17490ee7b465e96e5d5b27c79a596e47d2465e601f5e7"
KIND_INSTALL_PLAN_SHA256 = {
    59: "8645cff521bf4e8dee9cbed77bdba3597446eee1d9c642e5b1ec5f0728791503",
    60: "5dee57a9b37f0ac48b8ad7f06d28947a4c7e49cec7d84e763ba7b41407d0cb1c",
    61: V61_KIND_INSTALL_PLAN_SHA256,
    62: V61_KIND_INSTALL_PLAN_SHA256,
    63: V61_KIND_INSTALL_PLAN_SHA256,
    64: V61_KIND_INSTALL_PLAN_SHA256,
    65: V61_KIND_INSTALL_PLAN_SHA256,
    66: V61_KIND_INSTALL_PLAN_SHA256,
    67: V61_KIND_INSTALL_PLAN_SHA256,
    68: V61_KIND_INSTALL_PLAN_SHA256,
    69: V61_KIND_INSTALL_PLAN_SHA256,
    70: V61_KIND_INSTALL_PLAN_SHA256,
    71: V61_KIND_INSTALL_PLAN_SHA256,
    72: V61_KIND_INSTALL_PLAN_SHA256,
    73: V73_KIND_INSTALL_PLAN_SHA256,
    74: V73_KIND_INSTALL_PLAN_SHA256,
    75: "6153417cb1082686707757ca29e78070ece274ce66e51f449a280badc9d5fa86",
    76: "6153417cb1082686707757ca29e78070ece274ce66e51f449a280badc9d5fa86",
    77: "8bb16779ff496598ee6ad8140c63f2338a505d8dc5d57a5ca2c0000824b60470",
    78: "76146a2e36ee07d3e261d57314eb4b4216e79f22118f8e63055c4a4a9e07a494",
    79: "76146a2e36ee07d3e261d57314eb4b4216e79f22118f8e63055c4a4a9e07a494",
    80: "76146a2e36ee07d3e261d57314eb4b4216e79f22118f8e63055c4a4a9e07a494",
    81: "a04c1e4bf8ab34c32d66be3c8ecc213263f91cabd02ed1b8496ec02c451bf759",
    82: "8b50d9962f73165471165fa2656f138e1ef7dee37a6e17a39bbd4a0d5c7dc5f2",
    83: "8b50d9962f73165471165fa2656f138e1ef7dee37a6e17a39bbd4a0d5c7dc5f2",
    84: "8b50d9962f73165471165fa2656f138e1ef7dee37a6e17a39bbd4a0d5c7dc5f2",
    85: "8b50d9962f73165471165fa2656f138e1ef7dee37a6e17a39bbd4a0d5c7dc5f2",
    86: "8b50d9962f73165471165fa2656f138e1ef7dee37a6e17a39bbd4a0d5c7dc5f2",
    87: "8b50d9962f73165471165fa2656f138e1ef7dee37a6e17a39bbd4a0d5c7dc5f2",
    88: "8b50d9962f73165471165fa2656f138e1ef7dee37a6e17a39bbd4a0d5c7dc5f2",
}
V60_PLATFORM = "deploy/platform"
PLATFORM_INSTALLATIONS = f"{V60_PLATFORM}/installations.json"
PLATFORM_INSTALLATIONS_SHA256 = {
    **dict.fromkeys(range(60, 73), "b89b299c70ab13e5eeb1fe24333dc0f7644c51141b3d1aa4592f73a634b803a7"),
    **dict.fromkeys((73, 74), "83bd6f4bb0ff2db8434ce7f3f9b353fd8d6857c8f0552c6241d5e16c32411f46"),
    75: "6efdc5ba474f540ea4c07fa7d34cbd098c233cd16b636bdc7d35f821eb82bdf6",
    76: "6efdc5ba474f540ea4c07fa7d34cbd098c233cd16b636bdc7d35f821eb82bdf6",
    77: "6efdc5ba474f540ea4c07fa7d34cbd098c233cd16b636bdc7d35f821eb82bdf6",
    78: "83f2348c84571b5eaf078de2941bd0d73e99604ece52728338b034776ddac7d3",
    79: "83f2348c84571b5eaf078de2941bd0d73e99604ece52728338b034776ddac7d3",
    80: "83f2348c84571b5eaf078de2941bd0d73e99604ece52728338b034776ddac7d3",
    81: "c16f4a02146cecbfbeb58a9f25d3652729d771ac42743b29723e7c9d1b187086",
    82: "149b70c1ae14356dc606cbf01512706511006437a150134e709bca9b7f8805df",
    83: "149b70c1ae14356dc606cbf01512706511006437a150134e709bca9b7f8805df",
    84: "149b70c1ae14356dc606cbf01512706511006437a150134e709bca9b7f8805df",
    85: "149b70c1ae14356dc606cbf01512706511006437a150134e709bca9b7f8805df",
    86: "149b70c1ae14356dc606cbf01512706511006437a150134e709bca9b7f8805df",
    87: "149b70c1ae14356dc606cbf01512706511006437a150134e709bca9b7f8805df",
    88: "149b70c1ae14356dc606cbf01512706511006437a150134e709bca9b7f8805df",
}
V78_HELPER_SHA256 = "82f48eb2e4a0b98369c5d1fe8b9ceced4b4f417efc527877bd06af7f67405ac0"
V60_HELPER_SHA256 = "4c3aa693d6bcf54a07d5e31f85a36729b14715a886a5845ac91e8a9df85ea0a0"
V60_PLATFORM_CHARTS = {
    "deploy/platform/helm/iori-cert-manager-0.2.0.tgz": "4bf9944c4a23b57e0fa343a848ca67758cd6e6ca4ed2caac9b005519aa7e578f",
    "deploy/platform/helm/iori-trust-manager-0.2.0.tgz": "ebee726da38daab5a0b5748066059b27aaa49dc7d4d02292050e593733e8d184",
    "deploy/platform/helm/iori-openbao-0.2.0.tgz": "14b53569a76a06d45c70d37def57d1f7892e5f72d377c3e8c1809139bf92c2e4",
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "fcf73cfd424a33fd56b825aa14bf967dc4d38d209221a6d568a7ffc4150c934b",
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "e6cdc7eeac9e6e184483eaefe5df82b4106ccc572c9092161826703f2847ee51",
    "deploy/platform/helm/iori-envoy-0.2.0.tgz": "edbf149831f3c6f7a13d552460a3eaf78db490052d7fca7706efd1fe0b1ba5ac",
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "5fbb8fe69d6f11e32d6d3b5f66ed6d13ad4f86301cca1d5c8a93f6e33bb56e8d",
    "deploy/platform/helm/iori-kyverno-0.2.0.tgz": "4b505b1d5f45077d5201370afb3a71b43b2e1ba22241ae86396037b3d7065419",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "e001cebb085e1c94a896a40affa251bab44161f1a23151ea4d76c6dfbf739aa8",
    "deploy/platform/helm/iori-oci-publish-0.2.0.tgz": "ea0b1e7e22a86cdf9c48e84a73c7ef7c5f5b82a56159edf9324d5142654aa56f",
    "deploy/platform/helm/iori-0.2.0.tgz": "b22d56b2685467e1f1a53b6b6f08a5bda917795ceb203ce319c5f1d3c01ad4d4",
}
UNIFIED_IORI_CHART = "deploy/platform/helm/iori-0.2.0.tgz"
UNIFIED_OPENBAO_CHART = "deploy/platform/helm/iori-openbao-0.2.0.tgz"
V61_PLATFORM_CHARTS = {
    **V60_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "afc04b9bd53b38b7a023a73d20e2abfbdf6ffd8341ef92736d0b322331ae937d",
    UNIFIED_IORI_CHART: "c763c9a4465ba04ca3fbbc663ed308c61f4d1289260e5fc7959aa0da155293b9",
}
V62_PLATFORM_CHARTS = {
    **V61_PLATFORM_CHARTS,
    UNIFIED_IORI_CHART: "c2f0a55c13ecb840c45b466c2ff87350d4f0e389745d31e97dcef7e8e309f69e",
}
V63_PLATFORM_CHARTS = {
    **V62_PLATFORM_CHARTS,
    UNIFIED_IORI_CHART: "e2dd17fc70039bb95f4ae049c0e8218fbd158b770159ce4ec6a9f17bcb32cf38",
}
V64_PLATFORM_CHARTS = {
    **V63_PLATFORM_CHARTS,
    UNIFIED_IORI_CHART: "79c26116b7b4a3eed311898efa182bca145ba71b746563de3fba76e7ea0ad00a",
}
V65_PLATFORM_CHARTS = {
    **V64_PLATFORM_CHARTS,
    UNIFIED_OPENBAO_CHART: "7004d06b5ebace7c65f48b5081a62b33e5affdac0bed7510414e9fbc9184b478",
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "f5880c491f1ab1c781e3b3f3e50db78dda48fa0959afe8f546401ee0b4e47733",
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "0c5f5cabb1973166c1f8ec25ec24c1a56174470d001567e4912166e007a8b37e",
    "deploy/platform/helm/iori-envoy-0.2.0.tgz": "fadab0aecb97d6888ebfe708f03300f397d4295e1a495ffb3484a638a4c0df44",
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "b67d639eb1229cd334cbc1a6cf6bcaae7774f08800246c71dccf3f64a51ea58b",
    "deploy/platform/helm/iori-kyverno-0.2.0.tgz": "5726428208dbc7e8d5cf18caaeaec407d7a36e8b9e4f1bee404da5ef202936ab",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "accce3274b8ff4dc2961c79ed11e8be0a20409853c2e268e9c1c9db756b6e8af",
    "deploy/platform/helm/iori-oci-publish-0.2.0.tgz": "122cc54afc7e7804c802fd560694ed995ac3ed4ee21ebda1a9d99dc2c9e432df",
    UNIFIED_IORI_CHART: "9a2691a1dfad4f828afbfe132fcffad431e23b38525e07327910632f8105e9ca",
}
V66_PLATFORM_CHARTS = {
    **V65_PLATFORM_CHARTS,
    UNIFIED_OPENBAO_CHART: "fb9a199317b0244488acd59fba82aef866d97a14d35610fd03a09dd121de345f",
}
V67_PLATFORM_CHARTS = {
    **V66_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "b4300740ec74bc25778492e4ff08a0581af9481ebb9a7e220afd33293130ba52",
    UNIFIED_IORI_CHART: "6c1d235ff25ef7ecf9ddb7d77b1b0770d1a596c9ee8bd29952dc29c8cbbb72e7",
    UNIFIED_OPENBAO_CHART: "32386b0e65c399ae8c99e4dd47cbfa7e2fd6563a35a3c5fbeefd649ddc684f5a",
}
V68_PLATFORM_CHARTS = {
    **V67_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "bf3a620915c5b48754443ab13498de80282b10ac72d817db7b234b1dc59f4346",
}
V69_PLATFORM_CHARTS = {
    **V68_PLATFORM_CHARTS,
    UNIFIED_IORI_CHART: "f9238343b3a81ec9879e5649cd0e56453684a71990ef61dae801300983edb7ed",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "3a5ec98c8610b9cfd451e36b2ef1f5071461a3a331d3aa51160d5bbd1df2c39a",
}
V70_PLATFORM_CHARTS = {
    **V69_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "3b0aeb675dd0308ec63a3515fe0dcddc71c7ba1cb7cb471e549ad325607db317",
}
V71_PLATFORM_CHARTS = {
    **V70_PLATFORM_CHARTS,
    UNIFIED_OPENBAO_CHART: "a9115da1aa548433ac80300632e7bb693329c8536c32ee24314eb420dd9be18d",
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "1d3b32ab2115b6093a167e874ba2fa71cbe0030350c5eb85a9676a3d9e36ee5f",
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "1b21bfcf476e57166c82310a185fc5c04b1881ae876b1bcea6afa745f45cc46c",
    "deploy/platform/helm/iori-envoy-0.2.0.tgz": "92f1bf36837b1fe41e3d2cfa5cd5be2904a2e96acbabf2bbfda9cf881b98e1da",
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "d3a3f755d2985841405d578002b2345ddb7e9096ce233b9b7c0ef86f4d5c1c05",
    "deploy/platform/helm/iori-kyverno-0.2.0.tgz": "b27421a6879b9974ffa3c271b22198f42314fdbfe7bd76dafd6964ed92cfa787",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "4668495379796880e099782d938394ea55925ec4626e036267632b8993f564e5",
    "deploy/platform/helm/iori-oci-publish-0.2.0.tgz": "de563a4becd482028c2cfd51729a166decb25fb9e44d80e2b6fc7c96c7cdf5fc",
    UNIFIED_IORI_CHART: "f38d951841f2671fc39ced9f93482cc3b4dcc051890842451668af2941208ae2",
}
V72_PLATFORM_CHARTS = {
    **V71_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-trust-manager-0.2.0.tgz": "6b24da318df67302f2c3b3003a50e534a7d60990a01eec8d958cde914b2f0d60",
    UNIFIED_OPENBAO_CHART: "cc44b641f7f51510dd8501633c5eadebb989396a8abda1100f9160590e3d041d",
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "f2cf19394d6a573a9fea32a215fa28d88ad9e5c03708d5068ffe93118bd00583",
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "e1bc6aa3cdbdd474de9c85b1ca385bbcb0fd0533a0caecc1e7ffa5fcea648a0b",
    "deploy/platform/helm/iori-envoy-0.2.0.tgz": "d1fe75afc94d89e62cdd29e2ec4771c84e248930c98e12244370557caf8a929b",
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "5d1add651c30f5afd4f4fc4a4814cf0a3ae406ef0204edb6e3ab32f21a49be3a",
    "deploy/platform/helm/iori-kyverno-0.2.0.tgz": "adf6ebca7f822d699f952293ee699dd97020a781ccda6041cf42e84f2e9a8a7c",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "f8528a309bb8ede2b275b535f3cec9fff01b7b219ecd8b06c41b7b440a346176",
    "deploy/platform/helm/iori-oci-publish-0.2.0.tgz": "107d3c5d698d2cd29d37d5207a570050a84751fd45ddeeefde0764a817e08323",
    UNIFIED_IORI_CHART: "c3fb70f93aff36dcfef834ae75b5dfc32150c75a656f43ed67479d0ca0c912bc",
}
V73_PLATFORM_CHARTS = {
    **V72_PLATFORM_CHARTS,
    UNIFIED_OPENBAO_CHART: "7c9a3d1a7c00c791ec72a0fcb1edc6b5acfeacaa2122563a363610708c15ccb1",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "410d5badb70039e550b74ffdb131524dfe7dbfe528afac95492643a723b5da31",
    UNIFIED_IORI_CHART: "bc8689bbf532d103feec60afef1ffa3de570d76aa626ec8e7cddc05ffe8fe0b6",
}
V74_PLATFORM_CHARTS = {
    **V73_PLATFORM_CHARTS,
    UNIFIED_IORI_CHART: "5ef17e617a1b83cad8901353c743e73e1233731a5346d51065f5475c176774d0",
}
V75_PLATFORM_CHARTS = {
    **V74_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "dedcdf7f5662eb29838ef1cdcc77e94d4184b7449cf04f5deb14ee936cfb2417",
    UNIFIED_IORI_CHART: "3e584780d924c6058f4e9f31617e88d5daaab3993f2be2f7f32364e0105c3c90",
}
V76_PLATFORM_CHARTS = {
    **V75_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "00f7bfc081c494bb3f15f719991b90dca4646a001774467fcb48f1300d8a7a7b",
    UNIFIED_IORI_CHART: "827435cddce8ddee111491e475900d0dc48002f09807835d8d668ef7175468a2",
}
V77_PLATFORM_CHARTS = {
    **V76_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-openbao-0.2.0.tgz": "be9fb365fd88c675e511e76bce79a543b7748807882a9af8bfb4e91c67f8e773",
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "6cb5bf89845c48c72838f31ff9d66ddcb98583ecd47d935e5d6254c9ef28af0c",
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "030d6657f7c24a10064d822eb73c917f32a76cde988dc38558db80e470f7077f",
    "deploy/platform/helm/iori-envoy-0.2.0.tgz": "139e28c77378b9ce7c3368fe148ff4768a478bc26d61214f6e8200a5574bb017",
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "cf1f61b6790bc556c97e56053d6157bdbbabb4d5a1ae1c58bbee9f09fdf5ef3f",
    "deploy/platform/helm/iori-kyverno-0.2.0.tgz": "7dfab85c29a88fb3520544d998e8a353e37049f8a4a0192e2a312966995881d8",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "2a078ac0ef530c50ee676943aaa7a900d2a27ec50e32b1bd0beb650a9ac77148",
    "deploy/platform/helm/iori-oci-publish-0.2.0.tgz": "2d4f849817b787fd2f4347ad1d5d4e08851ff7288c96bee3c746be9d0e53b051",
    UNIFIED_IORI_CHART: "70af05720acfc1875a7be59ba6fbb8c32bed9cc1f6bc161392d15071557f807a",
}
V78_PLATFORM_CHARTS = {
    **V77_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-trust-manager-0.2.0.tgz": "f1c8761105499ce91bab5319032f752853fa4114ccb4a5d16da6f8354c5838f2",
    "deploy/platform/helm/iori-openbao-0.2.0.tgz": "59c4192e8f5a0bf0f42547380a113eb67a8bee1be7dadfd1fad5c6a411381405",
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "be17801d0164613c711f429023653f7725b38413bcd68f9e56924c240e576b5d",
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "d830a5ac0fc465a3db5777ec0a519c59e5615764498932d4a2845f956b8c9814",
    "deploy/platform/helm/iori-envoy-0.2.0.tgz": "9e2f5a6b791e146597dced704ddb06ecc4661f5d65d783f1a02da37b3164ab96",
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "11b11ef34d31750850c6eb22950011c1a048920feca51c1a17d4458b2d490d47",
    "deploy/platform/helm/iori-kyverno-0.2.0.tgz": "a1fc8f8b43be0b268ff405b0ec1150e02554794d1bbc37db74ff560048ae09f4",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "6755b194cb894d8822a0402b560752dee463024b7c1a637a76e6dbe3123d4722",
    "deploy/platform/helm/iori-oci-publish-0.2.0.tgz": "725e3bb70df64592b1143eded2a8eb4eafa969a2d614683c0f9b713c4402e6d0",
    "deploy/platform/helm/iori-0.2.0.tgz": "775bfd8f90cde43273eeda72e3ca8e6b0a771a032a257337fadb50bb8ce2d54f",
}
V79_PLATFORM_CHARTS = {
    **V78_PLATFORM_CHARTS,
    UNIFIED_IORI_CHART: "cc63307c34bd835e28ebb651763609fdb13944c5b350afc67b9adec5a91b25bd",
}
V80_PLATFORM_CHARTS = {
    **V79_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "62795f3349e79b73249eec4e5e8ab040b2e9fbcd1a263e38b8b8f7d556345492",
}
V81_PLATFORM_CHARTS = {
    **V80_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "c6a9d4a9f6a4532a934f0cd176e6443d61657b0cf6ba14fccf37e1f320965a8a",
    UNIFIED_IORI_CHART: "3a114a389a57f33b1373b7aa0441fedfd339721ccce82d1ef13dca0cf16a6a47",
}
V82_PLATFORM_CHARTS = {
    **V81_PLATFORM_CHARTS,
    "deploy/platform/helm/iori-openbao-0.2.0.tgz": "f582f02ed51ec0dccd84c7f512f92bfbda955145902d1afb6683e560e7a046b1",
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "2b8dc6a538e943621bc27a76e07fead24b109e10a2b4a516f3c9774986101476",
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "a13223f04b158758d2ea61fa15e863252df32f357a38d6e303ac1373ccbdae34",
    "deploy/platform/helm/iori-envoy-0.2.0.tgz": "084936e743856122917abb4372218cdc26e60c05d8eea7bcbde9a68b21af4e10",
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "abea2bb51b17eeff0899eff8e5edf9203342427d079759807b2432c7160ccdcc",
    "deploy/platform/helm/iori-kyverno-0.2.0.tgz": "0dd4dac865401c98b43af03ba5018933d3a69d21310df6ff827fad1674873260",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "add9de82160d20ad091d3937b7da43856170ab662666a34a5d8d274123ac5797",
    "deploy/platform/helm/iori-oci-publish-0.2.0.tgz": "47b8bcf3f365d1db0b27ebb7969b2c35cc3a50a28913885cc3743ac5b3214a27",
    UNIFIED_IORI_CHART: "a570f7b9733184a3aee3f21b8fc8a58b56e72279391c77064deb315b1418c831",
}
V83_PLATFORM_CHARTS = {
    **V82_PLATFORM_CHARTS,
    UNIFIED_IORI_CHART: "1beb3a229632cf3f28973c6b27597693f9160fbaeeae58dd5e452717ee9dba64",
}
V84_PLATFORM_CHARTS = {
    **V83_PLATFORM_CHARTS,
    UNIFIED_IORI_CHART: "bd328ce4a11296293018dd9603ca1665414b3af7d27dca6c026de571022a581d",
}
V85_PLATFORM_CHARTS = {
    **V84_PLATFORM_CHARTS,
    UNIFIED_OPENBAO_CHART: "67f2ece7005779835fa67a65612a5f6ec2aa8f4a15349d5669570613e16afff5",
}
V86_PLATFORM_CHARTS = {
    **V85_PLATFORM_CHARTS,
    UNIFIED_OPENBAO_CHART: "acded35f98bb74384be0477af6e51ef6eb799034980690d60c05a23aadce661d",
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "e9a9fdb12d18b988511ee0126e27707467cb7bc5f4e61530e9d0ab41f6dc4f5d",
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "7257d45ebfbdc9f1b9e6a601be36facc3365d5abde4101bc06e7cbf67f3d447d",
    "deploy/platform/helm/iori-envoy-0.2.0.tgz": "bd628b2f2fdea83c92ed09f8005085c6a1c08bef5ef775116897d45eef35a438",
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "c1d87a6cf30ff3d177b098b2e62faadc5939560120ebaf1ccff65984140726ea",
    "deploy/platform/helm/iori-kyverno-0.2.0.tgz": "20a50c19f7e96b0d6c60abffb590e688e6e767b8264376bbf82df47ad6a08622",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "d2466bb634c1ff8c846bf10f90292399b1fdd093c98f5597199f2e6a18dafb92",
    "deploy/platform/helm/iori-oci-publish-0.2.0.tgz": "0bcde33ee15789e4fb5b66d9e702634552afe21d4d474787dbe8cf4db7b4c218",
    UNIFIED_IORI_CHART: "76b6a3a1f90c8eb0cd8dc78920559bb4d1ab234235d9c6f988cefd5f12272823",
}
V87_PLATFORM_CHARTS = {
    **V86_PLATFORM_CHARTS,
    UNIFIED_IORI_CHART: "f787c21db0a64005726832bcbb9da8243fa98bf13891aa666e9469acd1977784",
}
V88_PLATFORM_CHARTS = {
    **V87_PLATFORM_CHARTS,
    UNIFIED_OPENBAO_CHART: "db407029327382ae40c19f5f9c9c3d1cd2a656810be8fbe266234647946e4969",
    "deploy/platform/helm/iori-cnpg-0.2.0.tgz": "6bd1a8e6c9962353ece3b9a6e9de746adcebf54adfc55bc593b4410bf1f30409",
    "deploy/platform/helm/iori-zot-0.2.0.tgz": "d19972756e22434d44946f415d2cccaaf124fed3049e35f8c07232655f21b893",
    "deploy/platform/helm/iori-envoy-0.2.0.tgz": "49b211eb6b6c3cf2dfb31358df2dc74342a04bc8cd749c79d793d9e8c49b82ed",
    "deploy/platform/helm/iori-observability-0.2.0.tgz": "0aa6724262dbbd093fd90ecef578cebe2ad28258f1edc220f2620e676854174c",
    "deploy/platform/helm/iori-kyverno-0.2.0.tgz": "7233415ee44fca37f89a73dd0b803776353d40c28030f57f3806c7b1903768ee",
    "deploy/platform/helm/iori-kaname-0.2.0.tgz": "1735869e5eba05ea7bb5c121398f12505aae2f1e427c3c66931484ee1e148545",
    "deploy/platform/helm/iori-oci-publish-0.2.0.tgz": "5053f7378298e754641ddb9feb4af4cdd230907617733d8ce901046fb366c6be",
    UNIFIED_IORI_CHART: "b6937745c8e3e15689eb04a90a91a75dbfb8283657883d38b3087776e3ce0dec",
}
VAULT_PROJECTION_JOURNAL_SHA256 = {
    82: "b25c7049a047246362be7d7c1153c6c076f6df4bb5aa8017655e41dcd1f93824",
    83: "1db988221611c2f69c5afc225c3f23984b348bc497e61f06a42489c902c9a29e",
    84: "1db988221611c2f69c5afc225c3f23984b348bc497e61f06a42489c902c9a29e",
    85: "1db988221611c2f69c5afc225c3f23984b348bc497e61f06a42489c902c9a29e",
    86: "1db988221611c2f69c5afc225c3f23984b348bc497e61f06a42489c902c9a29e",
    87: "1db988221611c2f69c5afc225c3f23984b348bc497e61f06a42489c902c9a29e",
    88: "1db988221611c2f69c5afc225c3f23984b348bc497e61f06a42489c902c9a29e",
}
PLATFORM_CHARTS_SHA256 = {
    60: V60_PLATFORM_CHARTS,
    61: V61_PLATFORM_CHARTS,
    62: V62_PLATFORM_CHARTS,
    63: V63_PLATFORM_CHARTS,
    64: V64_PLATFORM_CHARTS,
    65: V65_PLATFORM_CHARTS,
    66: V66_PLATFORM_CHARTS,
    67: V67_PLATFORM_CHARTS,
    68: V68_PLATFORM_CHARTS,
    69: V69_PLATFORM_CHARTS,
    70: V70_PLATFORM_CHARTS,
    71: V71_PLATFORM_CHARTS,
    72: V72_PLATFORM_CHARTS,
    73: V73_PLATFORM_CHARTS,
    74: V74_PLATFORM_CHARTS,
    75: V75_PLATFORM_CHARTS,
    76: V76_PLATFORM_CHARTS,
    77: V77_PLATFORM_CHARTS,
    78: V78_PLATFORM_CHARTS,
    79: V79_PLATFORM_CHARTS,
    80: V80_PLATFORM_CHARTS,
    81: V81_PLATFORM_CHARTS,
    82: V82_PLATFORM_CHARTS,
    83: V83_PLATFORM_CHARTS,
    84: V84_PLATFORM_CHARTS,
    85: V85_PLATFORM_CHARTS,
    86: V86_PLATFORM_CHARTS,
    87: V87_PLATFORM_CHARTS,
    88: V88_PLATFORM_CHARTS,
}
V62_DATABASE_ORDER_SCOPE_SQL_SHA256 = {
    "scope_enrollment_grants.sql": "b9e0bb5f7c2b81a0d0f525016394b5ce2f84f33b90d86972cd331aa0036668dd",
    "scope_provider.sql": "4b783cbd4bab8b2db99fb7e04539ca0920532eea62c04321fc5c23debb1cc738",
    "scope_directory.sql": "c492c10c53112570383f5ce9030f7be8031830ed6ccf893d898f4f31623ac408",
}
V67_DATABASE_ORDER_SCOPE_SQL_SHA256 = {
    **V62_DATABASE_ORDER_SCOPE_SQL_SHA256,
    "scope_provider.sql": "0e924c59bf22e44adbe44067cae5acc7f66c7a49ce8d10e29a90efd58d72b509",
}
DATABASE_ORDER_OPENBAO_GENERATION_SQL = "internal/dborderowner/scope_provider_openbao_generation.sql"
V74_DATABASE_ORDER_SCOPE_SQL_SHA256 = {
    **V67_DATABASE_ORDER_SCOPE_SQL_SHA256,
    "scope_provider_openbao_generation.sql": "92bd9c480a553c0bfdddffe188cf48500c118e4a60ad6bc7cbb79667a0cc8d3f",
}
V77_DATABASE_ORDER_SCOPE_SQL_SHA256 = {
    **V74_DATABASE_ORDER_SCOPE_SQL_SHA256,
    "scope_provider.sql": "15a331c8fd1ee3af7ed5a286efbba2633a5cc7222ec65b990b43ffed2a4a65a8",
    "scope_directory.sql": "eed756aacc7084ee56b82754df4eb075538d00f478c71c5d6e8d887d73074cd9",
}
V78_DATABASE_ORDER_SCOPE_SQL_SHA256 = {
    **V77_DATABASE_ORDER_SCOPE_SQL_SHA256,
    "scope_directory.sql": "d461029c3d011a45c84ac3b63e343b489a2a68445ef12bde1aa323d1a938a363",
    "scope_directory_enrollment.sql": "8afa10d79251af48b391a11f6c7a854c86e3feb1d005e98a92894b2bdcd3a80f",
    "scope_directory_enrollment_witness.sql": "705b250c9ad77305b76f688c1ae8585e3ff262a9c71fb78ad320faf97fbb3ad6",
}
DATABASE_ORDER_SCOPE_SQL_SHA256 = {
    62: V62_DATABASE_ORDER_SCOPE_SQL_SHA256,
    63: V62_DATABASE_ORDER_SCOPE_SQL_SHA256,
    64: V62_DATABASE_ORDER_SCOPE_SQL_SHA256,
    65: V62_DATABASE_ORDER_SCOPE_SQL_SHA256,
    66: V62_DATABASE_ORDER_SCOPE_SQL_SHA256,
    67: V67_DATABASE_ORDER_SCOPE_SQL_SHA256,
    68: V67_DATABASE_ORDER_SCOPE_SQL_SHA256,
    69: V67_DATABASE_ORDER_SCOPE_SQL_SHA256,
    70: V67_DATABASE_ORDER_SCOPE_SQL_SHA256,
    71: V67_DATABASE_ORDER_SCOPE_SQL_SHA256,
    72: V67_DATABASE_ORDER_SCOPE_SQL_SHA256,
    73: V67_DATABASE_ORDER_SCOPE_SQL_SHA256,
    74: V74_DATABASE_ORDER_SCOPE_SQL_SHA256,
    75: V74_DATABASE_ORDER_SCOPE_SQL_SHA256,
    76: V74_DATABASE_ORDER_SCOPE_SQL_SHA256,
    77: V77_DATABASE_ORDER_SCOPE_SQL_SHA256,
    78: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    79: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    80: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    81: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    82: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    83: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    84: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    85: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    86: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    87: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
    88: V78_DATABASE_ORDER_SCOPE_SQL_SHA256,
}
V63_DATABASE_ORDER_WAL_SQL_SHA256 = {
    "schema.sql": "245719cf7592ff50264b9bf341173d15d06be501625e74f1499ea14133355e7d",
    "effects.sql": "6c6a71482732ed8bb0df5072ca080e3f384f678c42b221fcc9ba124fb2ef6427",
}
V77_DATABASE_ORDER_WAL_SQL_SHA256 = {
    **V63_DATABASE_ORDER_WAL_SQL_SHA256,
    "schema.sql": "46adb855cf2b094cefc1783f248e79467b683632a5f69270bc25adf37b5caa8f",
    "qualification.sql": "a4a351792fca0756c5d6ee285c7ec183b5168e150810c74d6cb47345dda3e704",
}
V78_DATABASE_ORDER_WAL_SQL_SHA256 = {
    **V77_DATABASE_ORDER_WAL_SQL_SHA256,
    "schema.sql": "92f03f06897c173e638a39e00a3a3e9fdf7ae33f9fa25153862fe380c607f268",
    "effects.sql": "c1b36d1d028abd6838c512636ae922dae98c14d76e97582c63b5fe75c595fec8",
    "qualification.sql": "bda7ed16c370756c725c1f590e3c1fd2578fba39cec5f5c2b22e0b74b322e1c5",
}
OPENBAO_BINDING_LEASE_SQL = "deploy/postgresql/openbao-binding-leases.sql"
V65_OPENBAO_BINDING_LEASE_SQL_SHA256 = "5c0598873a4aa06a1ab7414369a25013b46e6ebba7bf4d793fe5cddfa180b372"
OPENBAO_BINDING_LEASE_SQL_SHA256 = {
    64: "6df94f3a7c1cfb00269b626884cc822b46b083dabc94e092bfa9a399179a620d",
    65: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    66: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    67: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    68: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    69: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    70: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    71: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    72: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    73: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    74: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    75: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    76: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    77: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    78: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    79: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    80: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    81: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    82: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    83: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    84: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    85: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    86: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    87: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
    88: V65_OPENBAO_BINDING_LEASE_SQL_SHA256,
}
DATABASE_ORDER_SCOPE_PROVIDER_MIGRATION = "20261219010000_database_order_scope_provider.sql"
DATABASE_ORDER_SCOPE_PROVIDER_MIGRATION_SHA256 = "32c76dda98539a5764febcd0afb7b5dbae0b1bb39252c2c11168d239a19d2405"
RESERVATION_RECOVERY_MIGRATION = "20261220010000_reservation_recovery.sql"
RESERVATION_RECOVERY_MIGRATION_SHA256 = "7e541251c6d5b2391220329c887fed597118a0df7473f21640d77f358bee229d"
ENVIRONMENT_RESERVATION_DELETION_MIGRATION = "20261220020000_environment_reservation_deletion.sql"
ENVIRONMENT_RESERVATION_DELETION_MIGRATION_SHA256 = "e489d18eddc9ca517dbf46cd6f4ac868dd89a40998234f562533d55e7b3d796a"
WORKLOAD_USAGE_MIGRATION = "20261220030000_workload_usage_observations.sql"
WORKLOAD_USAGE_MIGRATION_SHA256 = "bbce9f7cb09a18319405166218fb05252ba2b878d44ebbb3e4347245ff7a667e"
ENVIRONMENT_WITHDRAWAL_MIGRATION = "20261220040000_environment_withdrawal.sql"
ENVIRONMENT_WITHDRAWAL_MIGRATION_SHA256 = "a1a651bdaea52d1f93c64e6f8546a54ede06b33407f77d4afaadd180e221c632"
INSTALLATION_JOB_ASSIGNMENTS_MIGRATION = "20261220050000_installation_job_assignments.sql"
INSTALLATION_JOB_ASSIGNMENTS_MIGRATION_SHA256 = "436dd7bd716835dd262921e2053f5a61bad6b5da324a052a0ab142831c913eec"
APPLICATION_IMAGE_IMPORTS_MIGRATION = "20261220160000_application_image_imports.sql"
APPLICATION_IMAGE_IMPORTS_MIGRATION_SHA256 = "8edb9b2ec010434fdcdbe9795774ffae5d139f3ada9321adf51fd511aad312ab"
APPLICATION_IMAGE_IMPORT_CLEANUP_MIGRATION = "20261220193000_application_image_import_cleanup.sql"
APPLICATION_IMAGE_IMPORT_CLEANUP_MIGRATION_SHA256 = "33e4c6d003deedead3a6ee2530ad2cb68ada8d473083ae325db86c6f2c5cf83b"
MANAGED_HTTPS_ISSUERS_MIGRATION = "20261220213000_managed_https_issuers.sql"
MANAGED_HTTPS_ISSUERS_MIGRATION_SHA256 = "c3506819b53fb52399f1973b09160e3847d9c9190a60e4122d0773ca18fb1a03"
CNPG_KIND_WRITER_FENCE_MIGRATION = "20261220214500_cnpg_kind_writer_fence.sql"
CNPG_KIND_WRITER_FENCE_MIGRATION_SHA256 = "5f1ad35277e7059ebc43a20d86542112bab4089ebd920d09f86af4b3884656ef"
CNPG_KIND_WRITER_GUARD_MIGRATION = "20261220220000_cnpg_kind_writer_guard.sql"
CNPG_KIND_WRITER_GUARD_MIGRATION_SHA256 = "c0aef30043521a34c4be9c4a274b69e3b45c474231d692a1b81d13e2d62aa989"
DATABASE_ENROLLMENT_WITNESSES_MIGRATION = "20261220221000_database_enrollment_witnesses.sql"
DATABASE_ENROLLMENT_WITNESSES_MIGRATION_SHA256 = "15b633a3699067e3ec6e72070d8b72771b8e252ce81098c52b36bbc90894b783"
CNPG_KIND_CREATE_AUDIT_MIGRATION = "20261220222000_cnpg_kind_create_audit.sql"
CNPG_KIND_CREATE_AUDIT_MIGRATION_SHA256 = "7653983e33a8f0bf73dff9892bd10036c7acb4cf0ffc48a861af3f1afc10c0f4"
CNPG_KIND_QUALIFICATION_CAPTURE_MIGRATION = "20261220224000_cnpg_kind_qualification_capture.sql"
CNPG_KIND_QUALIFICATION_CAPTURE_MIGRATION_SHA256 = "36023155dd2dda3669bf53155857401ea812cf0e8f2a7868f7bc23ef331904a8"
DATABASE_PUBLICATION_ACTIVATIONS_MIGRATION = "20261220225000_database_publication_activations.sql"
DATABASE_PUBLICATION_ACTIVATIONS_MIGRATION_SHA256 = "0255f4f0a7c387512b7d2208acafccb107110665231f9969004e0a2474ce760e"
DATABASE_PUBLICATION_READS_MIGRATION = "20261220232000_database_publication_reads.sql"
DATABASE_PUBLICATION_READS_MIGRATION_SHA256 = "dc52cb610da1cc84db1fac335bf2d4fe09995cc435b9a043b5dffe00443590f8"
DATABASE_BINDING_CONTROL_MIGRATION = "20261220233000_database_binding_control.sql"
DATABASE_BINDING_CONTROL_MIGRATION_SHA256 = "0c9cab4b06bf133b9232861789d7156e6e687ad17e3439507ca539d9cb8fee1d"
RUNTIME_READINESS_MIGRATION = "20261221140000_runtime_readiness.sql"
RUNTIME_READINESS_MIGRATION_SHA256 = "6e1a2a8cd579985bfa70b2a51482c4d7d5ee315d2705cb22fd4ebde17c57a04c"
V60_TRUST_MANAGER = ("quay.io/jetstack/trust-manager", "783afe31d39f122a811b96ac3aedab9f358488088df21622ae5b057b4a38b5c2")
V60_HELM_ADDITIONS = (
    "deploy/iori/tests/trust_manager_fixture.py",
    "deploy/iori/templates/_ca-projections.tpl",
    f"{PREREQUISITES}/helm/trust-manager-v0.26.0.tgz",
    f"{PREREQUISITES}/upstream/trust-manager.index.json",
    f"{PREREQUISITES}/upstream/trust-manager.manifest.json",
    PLATFORM_INSTALLATIONS,
    "deploy/platform/kyverno/registry-helper.yaml",
    "deploy/platform/helm-service-acceptance.md",
    "deploy/platform/tests/helm_service_checks.py",
    "docs/deployment/openbao-bootstrap-calls.md",
)
V61_HELM_ADDITIONS = (f"{PREREQUISITES}/kaname/README.md.in",)
V53_HELM_ADDITIONS = (
    KIND_RUNBOOK,
    "docs/deployment/cli.md",
    "docs/deployment/platform.md",
    "docs/product/production/implementation.md",
    "docs/product/production/readiness.md",
    "docs/product/production/quality.md",
    "docs/product/production/reviews.md",
    "docs/product/production/openbao-platform.md",
    "docs/product/production/image-import.md",
)
V54_HELM_ADDITIONS = (
    KANAME_RUNTIME_PATCH,
    f"{PREREQUISITES}/kaname/patches/private-agent-socket.patch",
    f"{PREREQUISITES}/kaname/templates/bao-private-agent.yaml",
)
KIND_IMAGES = {
    "IORI_ADAPTER_IMAGE": "iori-adapter",
    "IORI_ADMIN_IMAGE": "iori-admin",
    "IORI_CONTROLLER_IMAGE": "iori-controller",
    "IORI_API_IMAGE": "iori-api",
    "IORI_PROJECTION_IMAGE": "iori-vault-projection-owner",
    "IORI_CARRIER_IMAGE": "iori-launch-init",
    "IORI_WAL_IMAGE": "iori-wal-owner",
}


def kind_oci_manifest(site, role, pin):
    """Verify the upstream root, select exactly one child and preserve all blob descriptors."""
    path = site / "upstream" / role
    raw = path.with_suffix(".manifest.json").read_bytes()
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    manifest = json.loads(raw)
    if role in KIND_DIRECT_MANIFESTS:
        if digest != f"sha256:{pin}":
            raise ValueError(f"unexpected Kind direct manifest for {role}")
    else:
        index = path.with_suffix(".index.json").read_bytes()
        if hashlib.sha256(index).hexdigest() != pin:
            raise ValueError(f"unexpected Kind index for {role}")
        children = [m for m in json.loads(index)["manifests"] if m.get("platform", {}).get("os") == "linux"
                    and m["platform"].get("architecture") == "amd64"]
        if (len(children) != 1 or children[0]["digest"] != digest or children[0]["size"] != len(raw)
                or children[0]["mediaType"] != manifest.get("mediaType")):
            raise ValueError(f"unexpected Kind upstream manifest for {role}")
    oci = "application/vnd.oci.image.manifest.v1+json"
    config = "application/vnd.oci.image.config.v1+json"
    layer = "application/vnd.oci.image.layer.v1.tar+gzip"
    if manifest["schemaVersion"] != 2 or not manifest["layers"]:
        raise ValueError(f"unexpected Kind manifest for {role}")
    if role not in KIND_CONVERTED:
        if (manifest["mediaType"] != oci or manifest["config"]["mediaType"] != config
                or any(x["mediaType"] != layer for x in manifest["layers"])):
            raise ValueError(f"unexpected Kind OCI media types for {role}")
        return digest, digest
    if (manifest["mediaType"] != "application/vnd.docker.distribution.manifest.v2+json"
            or manifest["config"]["mediaType"] != "application/vnd.docker.container.image.v1+json"
            or any(x["mediaType"] != "application/vnd.docker.image.rootfs.diff.tar.gzip"
                   for x in manifest["layers"])):
        raise ValueError(f"unexpected Kind Docker media types for {role}")
    # Only the media types and JSON serialization differ. The config, layers and their order stay intact.
    manifest["mediaType"] = oci
    manifest["config"]["mediaType"] = config
    for descriptor in manifest["layers"]:
        descriptor["mediaType"] = layer
    converted = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    if path.with_suffix(".oci.json").read_bytes() != converted:
        raise ValueError(f"unexpected Kind OCI conversion for {role}")
    return digest, "sha256:" + hashlib.sha256(converted).hexdigest()


def verify_release_migration_tail(names, digest, version):
    """Require each format's final embedded migrations in that format's order."""
    pins = ((DATABASE_ORDER_SCOPE_PROVIDER_MIGRATION, DATABASE_ORDER_SCOPE_PROVIDER_MIGRATION_SHA256,
             "database order scope provider"),)
    if version >= 72:
        pins += ((RESERVATION_RECOVERY_MIGRATION, RESERVATION_RECOVERY_MIGRATION_SHA256,
                  "reservation recovery"),)
        missing = "release requires the database order scope provider followed by reservation recovery as the final embedded migrations"
    else:
        missing = "release requires the database order scope provider as the latest embedded migration"
    if version >= 77:
        pins += ((ENVIRONMENT_RESERVATION_DELETION_MIGRATION, ENVIRONMENT_RESERVATION_DELETION_MIGRATION_SHA256,
                  "environment reservation deletion"),
                 (WORKLOAD_USAGE_MIGRATION, WORKLOAD_USAGE_MIGRATION_SHA256, "workload usage observations"))
        missing = ("release requires the scope provider, reservation recovery, environment reservation deletion "
                   "and workload usage observations migrations in order")
    if version >= 78:
        pins += ((ENVIRONMENT_WITHDRAWAL_MIGRATION, ENVIRONMENT_WITHDRAWAL_MIGRATION_SHA256,
                  "environment withdrawal"),
                 (INSTALLATION_JOB_ASSIGNMENTS_MIGRATION, INSTALLATION_JOB_ASSIGNMENTS_MIGRATION_SHA256,
                  "installation Job assignments"),
                 (APPLICATION_IMAGE_IMPORTS_MIGRATION, APPLICATION_IMAGE_IMPORTS_MIGRATION_SHA256, "application image imports"),
                 (APPLICATION_IMAGE_IMPORT_CLEANUP_MIGRATION, APPLICATION_IMAGE_IMPORT_CLEANUP_MIGRATION_SHA256,
                  "application image import cleanup"),
                 (MANAGED_HTTPS_ISSUERS_MIGRATION, MANAGED_HTTPS_ISSUERS_MIGRATION_SHA256,
                  "managed HTTPS issuer assignments"),
                 (CNPG_KIND_WRITER_FENCE_MIGRATION, CNPG_KIND_WRITER_FENCE_MIGRATION_SHA256,
                  "Kind CNPG writer fence"),
                 (CNPG_KIND_WRITER_GUARD_MIGRATION, CNPG_KIND_WRITER_GUARD_MIGRATION_SHA256,
                  "Kind CNPG writer guard"),
                 (DATABASE_ENROLLMENT_WITNESSES_MIGRATION, DATABASE_ENROLLMENT_WITNESSES_MIGRATION_SHA256,
                  "database enrollment witnesses"),
                 (CNPG_KIND_CREATE_AUDIT_MIGRATION, CNPG_KIND_CREATE_AUDIT_MIGRATION_SHA256,
                  "Kind CNPG CREATE audit"),
                 (CNPG_KIND_QUALIFICATION_CAPTURE_MIGRATION, CNPG_KIND_QUALIFICATION_CAPTURE_MIGRATION_SHA256,
                  "Kind CNPG qualification capture"),
                 (DATABASE_PUBLICATION_ACTIVATIONS_MIGRATION, DATABASE_PUBLICATION_ACTIVATIONS_MIGRATION_SHA256,
                  "database publication activation"),
                 (DATABASE_PUBLICATION_READS_MIGRATION, DATABASE_PUBLICATION_READS_MIGRATION_SHA256,
                  "database publication reads"),
                 (DATABASE_BINDING_CONTROL_MIGRATION, DATABASE_BINDING_CONTROL_MIGRATION_SHA256,
                  "database binding control"),
                 (RUNTIME_READINESS_MIGRATION, RUNTIME_READINESS_MIGRATION_SHA256,
                  "runtime readiness"))
        missing = "release requires these final migrations in order: " + ", ".join(name for name, _, _ in pins)
    if tuple(names[-len(pins):]) != tuple(name for name, _, _ in pins):
        raise ValueError(missing)
    for name, expected, description in pins:
        if digest(name) != expected:
            raise ValueError(f"unexpected {description} migration digest: {name}")


def verify_database_order_sql(root, version):
    """Check the pinned SQL used by the unified chart and standalone installation."""
    pins = DATABASE_ORDER_SCOPE_SQL_SHA256[version].copy()
    description = "database order scope SQL"
    if version >= 77:
        for name, digest in pins.items():
            source = root / "internal/dborderowner" / name
            with source.open("rb") as file:
                if hashlib.file_digest(file, "sha256").hexdigest() != digest:
                    raise ValueError(f"unexpected database order scope SQL source digest: internal/dborderowner/{name}")
    if version >= 63:
        wal = V63_DATABASE_ORDER_WAL_SQL_SHA256
        if version >= 77:
            wal = V77_DATABASE_ORDER_WAL_SQL_SHA256 if version == 77 else V78_DATABASE_ORDER_WAL_SQL_SHA256
        pins.update(wal)
        description = "database order bootstrap SQL"
        for name, digest in wal.items():
            source = root / "internal/dborderowner" / name
            with source.open("rb") as file:
                if hashlib.file_digest(file, "sha256").hexdigest() != digest:
                    raise ValueError(f"unexpected database order WAL SQL source digest: internal/dborderowner/{name}")
    if version >= 64:
        source = root / OPENBAO_BINDING_LEASE_SQL
        digest = OPENBAO_BINDING_LEASE_SQL_SHA256[version]
        with source.open("rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != digest:
                raise ValueError(f"unexpected OpenBao binding lease SQL source digest: {OPENBAO_BINDING_LEASE_SQL}")
        pins[source.name] = digest
    if version >= 74:
        source = root / DATABASE_ORDER_OPENBAO_GENERATION_SQL
        with source.open("rb") as file:
            if hashlib.file_digest(file, "sha256").hexdigest() != pins[source.name]:
                raise ValueError(f"unexpected OpenBao enrollment SQL source digest: {DATABASE_ORDER_OPENBAO_GENERATION_SQL}")

    prefix = "iori/files/kind/sql/database-order/"
    expected = {prefix + name: digest for name, digest in pins.items()}
    verified = set()
    with tarfile.open(root / UNIFIED_IORI_CHART, mode="r:gz") as archive:
        for member in archive:
            if member.name not in expected:
                continue
            if member.name in verified or not member.isfile():
                raise ValueError(f"invalid {description} member: {member.name}")
            with archive.extractfile(member) as file:
                if hashlib.file_digest(file, "sha256").hexdigest() != expected[member.name]:
                    raise ValueError(f"unexpected {description} digest: {member.name}")
            verified.add(member.name)
    missing = expected.keys() - verified
    if missing:
        raise ValueError(f"missing {description} members: {', '.join(sorted(missing))}")


def verify_kind_kubeadm_image(site, role, source, image):
    target = KIND_KUBEADM_TARGETS[role]
    path = "/spec/containers/0/image" if target == role else "/spec/template/spec/containers/0/image"
    patch = [{"op": "test", "path": path, "value": source},
             {"op": "replace", "path": path, "value": image}]
    actual = (site / "node/bootstrap" / f"{target}+json.json").read_bytes()
    if actual != (json.dumps(patch, indent=2) + "\n").encode():
        raise ValueError(f"unexpected Kind kubeadm override for {role}")


def verify_kind_upstream_images(root, instructions, installs, version):
    site = root / PREREQUISITES
    roots = dict(KIND_UPSTREAM)
    if version >= 78:
        roots.update(V78_METRICS_UPSTREAM)
    if installs is None:
        roots["trust-manager"] = V60_TRUST_MANAGER
    for role, (source, pin) in roots.items():
        digest, target = kind_oci_manifest(site, role, pin)
        image = f"172.18.0.1:30555/iori/upstream/{source}@{target}"
        if role in V78_METRICS_UPSTREAM:
            image = f"{source}@{target}"
        if role in KIND_KUBEADM_TARGETS:
            verify_kind_kubeadm_image(site, role, source, image)
        if role == "kyverno-tests":
            # The stock Helm test pulls this multi-architecture index directly.
            image = f"{source}@sha256:{pin}"
        link = f"../../{PREREQUISITES}/upstream/{role}"
        index = "—" if role in KIND_DIRECT_MANIFESTS else f"[`sha256:{pin}`]({link}.index.json)"
        asset = "oci" if role in KIND_CONVERTED else "manifest"
        if role == "kyverno-tests":
            asset = "index"
        row = (f"| `{source}` | {index} | [`{digest}`]({link}.manifest.json) "
               f"| [`{image}`]({link}.{asset}.json) |")
        if instructions.splitlines().count(row) != 1:
            raise ValueError(f"unexpected Kind upstream image mapping for {role}")
    if installs is None:
        # From v60 the exact values and upstream chart bytes live inside each
        # independently pinned parent archive, not in the helm install flags.
        return
    profiles = {
        "cert-manager": "cert-manager.yaml -f cert-manager-kind.yaml",
        "openbao": "openbao.yaml -f openbao-kind.yaml",
        "cnpg": "cloudnative-pg.yaml",
        "zot": "zot-workload-identity.yaml",
        "envoy": "envoy-gateway.yaml",
        "managed-https-issuer": "managed-https-issuer.yaml",
        "iori-victoria-operator": "victoria-operator.yaml",
        "iori-observability": "observability.yaml",
        "iori-kyverno": "kyverno.yaml -f kyverno-zot-workload-identity.yaml",
    }
    for release, files in profiles.items():
        commands = [line for line in installs if f" {release} " in line]
        if (len(commands) != 1 or f" -f {files} " not in commands[0] + " "
                or commands[0].count(" -f ") != len(files.split(" -f "))):
            raise ValueError(f"unexpected Kind values for {release}")


def bind_kind_image_table(instructions, components, *, version):
    images = KIND_IMAGES if version < 78 else {**KIND_IMAGES, "IORI_NOTES_DIGEST": "iori-notes"}
    for variable, image in images.items():
        if image == "iori-notes":
            prefix = "| `IORI_NOTES_DIGEST` | `"
        elif version >= 61 and image == "iori-launch-init":
            prefix = "| `IORI_CARRIER_DIGEST` | `"
        else:
            prefix = f"| `{variable}` | `iori/{image}@"
        instructions, count = re.subn(
            re.escape(prefix) + r"sha256:[a-f0-9]{64}` \|",
            prefix + components[image]["digest"] + "` |", instructions,
        )
        if count != 1:
            raise ValueError(f"missing or duplicate image in Kind installation table: {image}")
    return instructions


def kind_install_plan_sha256(instructions, version=59):
    """Hash the install commands and image inputs, normalizing only generated digests and revision."""
    install_count = V60_KIND_INSTALL_COUNT if version >= 60 else V59_KIND_INSTALL_COUNT
    inputs = instructions.partition("<!-- package:inputs -->")[2].partition("<!-- package:end -->")[0]
    heading = "\n## Последовательность установки\n"
    section = inputs.partition(heading)[2].partition("\n## ")[0]
    fences = [line for line in section.splitlines() if line.lstrip().startswith(("```", "~~~"))]
    block = re.search(r"^```sh\n(.*?)^```$", section, re.MULTILINE | re.DOTALL)
    if inputs.count(heading) != 1 or fences != ["```sh", "```"] or not block:
        raise ValueError("expected one Kind Helm install block")
    commands = block[1].splitlines()
    helm_lines = [line for line in inputs.splitlines() if re.match(r"[ \t]*helm[ \t]+install[ \t]", line)]
    if len(commands) != install_count or commands != helm_lines:
        raise ValueError(f"expected the {install_count} Kind Helm installs in one shell block")
    if version >= 77:
        # The trust source and all consumers must agree before sys/init.
        # Check this independently of the digest so an accidental repin cannot
        # bless an installation that the postStart hook must reject.
        for pos, namespace, fields in (
            (1, "prt-trust-manager", ("certificateProfile",)),
            (2, "prt-openbao", ("certificateProfile", "openbao.server.extraEnvironmentVars.IORI_CERTIFICATE_PROFILE")),
            (-1, "prt-iori", ("certificateProfile",)),
        ):
            args = commands[pos].split()
            for field in fields:
                assignments = [i for i, arg in enumerate(args) if arg.startswith(field + "=")]
                if (f" -n {namespace} " not in commands[pos] or len(assignments) != 1
                        or args[assignments[0]-1] != "--set-string" or args[assignments[0]] != field + "=iori-database"):
                    raise ValueError(f"unexpected Kind Helm install plan digest: {namespace} requires {field}=iori-database")
    normalized, count = re.subn(
        r"(?<=--set-string kindApplication\.sourceRevision=)[a-f0-9]{40}(?= )", "0" * 40, block[1],
    )
    if count != 1:
        raise ValueError("expected one Kind source revision in the Helm install plan")
    rows = re.findall(r"^\| `(?:IORI_[A-Z_]+_IMAGE|IORI_CARRIER_DIGEST|IORI_NOTES_DIGEST|KANAME_IMAGE)` \| [^\n]+ \|$", inputs, re.MULTILINE)
    neutral_components = {image: {"digest": "sha256:" + "0" * 64} for image in KIND_IMAGES.values()}
    if version >= 78:
        flag = ' --set-string kindApplication.notesDigest="$IORI_NOTES_DIGEST"'
        if commands[-1].count(flag) != 1 or block[1].count("kindApplication.notesDigest=") != 1:
            raise ValueError("unexpected Kind Helm install plan digest: expected the Notes example in the Iori installation")
        neutral_components["iori-notes"] = {"digest": "sha256:" + "0" * 64}
    table = bind_kind_image_table("\n".join(rows) + "\n", neutral_components, version=version)
    return hashlib.sha256((table + "\n" + normalized).encode("utf-8")).hexdigest()


def verify_kind_provider_images(root, instructions, version=59):
    """Bind Helm inputs and the publication table to the checked upstream indexes."""
    installs = [line for line in instructions.splitlines() if line.startswith("helm install ")]
    unified = version >= 60
    verify_kind_upstream_images(root, instructions, None if unified else installs, version)
    kyverno = (root / PREREQUISITES / "kyverno-zot-workload-identity.yaml").read_text(encoding="utf-8")
    for role, (source, field, pin) in KIND_PROVIDERS.items():
        index = json.loads((root / PREREQUISITES / "upstream" / f"{role}.json").read_bytes())
        children = [entry for entry in index["manifests"]
                    if entry.get("platform", {}).get("os") == "linux"
                    and entry["platform"].get("architecture") == "amd64"]
        if len(children) != 1 or children[0]["mediaType"] != "application/vnd.oci.image.manifest.v1+json":
            raise ValueError(f"expected one linux/amd64 OCI manifest for {role}")
        digest = children[0]["digest"]
        if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
            raise ValueError(f"invalid linux/amd64 image digest for {role}")
        image = f"iori/upstream/{source}@{digest}"
        row = f"| `{source}` | [`sha256:{pin}`](../../{PREREQUISITES}/upstream/{role}.json) | `{image}` |"
        if instructions.splitlines().count(row) != 1:
            raise ValueError(f"unexpected Kind upstream image mapping for {role}")
        if unified:
            continue
        if role.startswith("kyverno-"):
            release = "iori-kyverno"
            argument = f'--set-string "{field}.registry=${{IORI_BOOTSTRAP_REGISTRY:?}}"'
            repository, tag = image.split(":", 1)
            if f"repository: {repository}\n" not in kyverno or f"tag: {tag}\n" not in kyverno:
                raise ValueError(f"unexpected Kind Kyverno values for {role}")
        else:
            release = "kaname" if role == "cnpg-kaname-postgresql" else "iori-postgres"
            argument = f'--set-string {field}="$IORI_BOOTSTRAP_REGISTRY/{image}"'
        matches = [line for line in installs if f" {release} " in line]
        if (len(matches) != 1 or matches[0].count(argument) != 1
                or matches[0].count(f"{field}.registry=" if release == "iori-kyverno" else f"{field}=") != 1):
            raise ValueError(f"unexpected Kind mirror argument for {role}")
    if kind_install_plan_sha256(instructions, version) != KIND_INSTALL_PLAN_SHA256[version]:
        raise ValueError("unexpected Kind Helm install plan digest")


def bind_kind_install_values(body, components):
    """Provide complete references for Helm without requiring a registry rewrite."""
    start, end = "<!-- package:helm-values -->", "<!-- /package:helm-values -->"
    prefix, found, tail = body.partition(start)
    _, closed, suffix = tail.partition(end)
    if not found or not closed or body.count(start) != 1 or body.count(end) != 1:
        raise ValueError("expected one Kind Helm values section")
    staging = "172.18.0.1:30555"
    values = {
        "IORI_BOOTSTRAP_REGISTRY_IP": "172.18.0.1",
        "IORI_BOOTSTRAP_REGISTRY": staging,
        "IORI_BOOTSTRAP_REGISTRY_CA": "../../../../certs.d/172.18.0.1_30555_/ca.crt",
    }
    for key in ("IORI_ENVOY_GATEWAY_IMAGE", "KANAME_IMAGE"):
        refs = re.findall(r"^\| `" + key + r"` \| `(iori/[a-z-]+@sha256:[0-9a-f]{64})` \|$", prefix, re.MULTILINE)
        if len(refs) != 1:
            raise ValueError(f"expected one Kind registry reference for {key}")
        values[key] = staging + "/" + refs[0]
    for key, name in KIND_IMAGES.items():
        if name != "iori-launch-init":
            values[key] = f"docker.io/prorobotech/{name}@" + components[name]["digest"]
    values["IORI_CARRIER_DIGEST"] = components["iori-launch-init"]["digest"]
    values["IORI_NOTES_DIGEST"] = components["iori-notes"]["digest"]
    lines = "\n".join(f"{key}={value}" for key, value in values.items())
    return (prefix + start + "\nЗначения для каталога `deploy/kind-mvp/prerequisites` распакованного комплекта. "
            "Путь к публичному CA отсчитывается от этого каталога.\n\n```text\n" + lines + "\n```\n" + end + suffix)


def kind_runbook(document, revision, components, version):
    """Bind the published Helm instructions to the actual images in this package.

    The checksum of SHA256SUMS and the results of a run are external evidence.
    Including them in their own input files would create a circular dependency.
    """
    start, end = "<!-- package:inputs -->", "<!-- package:end -->"
    if document.count(start) != 1 or document.count(end) != 1:
        raise ValueError("expected one Kind installation section")
    body, stop, _ = document.split(start, 1)[1].partition(end)
    commands = [line for line in body.splitlines() if line.startswith("helm ")
                and not (version >= 60 and line.startswith("helm test "))]
    if version >= 60:
        checks = [line for line in body.splitlines()
                  if re.match(r"[ \t]*(?:helm[ \t]+test\b|python3[ \t]+.*helm_service_checks\.py)", line)]
        expected = [
            'python3 -IB "$IORI_PACKAGE/deploy/platform/tests/helm_service_checks.py" --accept '
            '--kubeconfig "$KUBECONFIG" --kube-context kind-iori-rollout',
            'helm test iori-kyverno -n prt-kyverno --kube-context kind-iori-rollout',
        ]
        if checks != expected or not commands or body.index(checks[0]) <= body.index(commands[-1]):
            raise ValueError("expected OpenBao, Zot and Kyverno checks after the last Kind install")
    install_count = V60_KIND_INSTALL_COUNT if version >= 60 else V59_KIND_INSTALL_COUNT if version >= 59 else 43
    if not stop or len(commands) != install_count or any(
        not line.startswith("helm install --create-namespace --wait ") for line in commands
    ):
        raise ValueError(f"expected the {install_count} ordered Kind installs")
    if version >= 60:
        if kind_install_plan_sha256(document, version) != KIND_INSTALL_PLAN_SHA256[version]:
            raise ValueError("unexpected Kind Helm install plan digest")
    elif version >= 54:
        chart = kaname_installation_for_version(version).removeprefix(f"{PREREQUISITES}/")
        kaname_charts = [
            match[1] for command in commands if (match := re.search(r"(?<!\S)kaname\s+(helm/\S+)", command))
        ]
        if kaname_charts != [chart]:
            raise ValueError("Kind instructions must install the pinned Kaname chart")
    if version >= 58:
        clusters = re.findall(r"`kind create cluster --config kind-openbao\.yaml --name ([a-z0-9][-a-z0-9]*) --wait 180s`", body)
        if len(clusters) != 1 or (version >= 59 and clusters[0] != "iori-rollout"):
            raise ValueError("expected one Kind cluster for acceptance")
        invocation = 'python3 -B "$IORI_PACKAGE/deploy/iori/tests/accept_openbao_kind.py" '
        entry = (invocation +
                 f'--context kind-{clusters[0]} --package "$IORI_PACKAGE" --registry "$IORI_BOOTSTRAP_REGISTRY"')
        if version >= 59:
            acceptance = [line for line in body.splitlines()
                          if re.match(r"[ \t]*python3[ \t]+.*deploy/iori/tests/accept_openbao_kind\.py", line)]
            expected = [entry + " --scenario all"]
            # The first v83 archives predate the read-only image check.
            if version >= 84 or (version == 83 and any("--scenario platform-images" in line for line in acceptance)):
                preflight = entry + " --scenario platform-images"
                if preflight not in acceptance or not body.index(commands[-1]) < body.index(preflight) < body.index(checks[0]):
                    raise ValueError("verify running Kind images after install and before Helm tests")
                expected.insert(0, preflight)
        else:
            acceptance = [line for line in body.splitlines() if line.startswith(invocation)]
            expected = [entry + flag for flag in ("", " --scenario web", " --scenario promote", " --scenario catalog")]
        if acceptance != expected:
            raise ValueError("acceptance must use the installed Kind context and every ordered scenario")
        for service in (() if version >= 60 else ("openbao", "zot")):
            archive, = (name.removeprefix(f"{PREREQUISITES}/") for name in KIND_HOOK_CHARTS
                        if f"/acceptance/{service}-" in name)
            matches = [line for line in commands if f" {service} helm/" in line]
            if (len(matches) != 1 or f" {service} {archive} " not in matches[0]
                    or '--set-string ioriAdapterImage="$IORI_ADAPTER_IMAGE"' not in matches[0]
                    or (service == "zot" and '--set-string ioriCarrierImage="$IORI_CARRIER_IMAGE"' not in matches[0])):
                raise ValueError(f"Kind instructions must install the pinned {service} acceptance chart")
    body = bind_kind_image_table(body, components, version=version)
    if version >= 78:
        body = bind_kind_install_values(body, components)
    body, count = re.subn(r"kindApplication\.sourceRevision=[a-f0-9]{40}\b",
                          "kindApplication.sourceRevision=" + revision, body)
    if count != 1:
        raise ValueError("expected one Iori source revision in the Kind installation")
    return (f"# Iori и OpenBao на чистом Kind\n\nИсходники стенда закреплены на `{revision}`. "
            "Контрольная сумма всего комплекта указывается во внешней описи. "
            "После последнего релиза разрешена только приёмка.\n\n"
            f"## Входы установки\n\n{start}\n{body.strip()}\n\n{end}\n")


def kubelet_provider_config(carrier_digest):
    """Bind the kubelet to the same immutable launch image as the release."""
    registry = "zot.prt-zot.svc.cluster.local:5000"
    carrier = registry + "/iori/system/iori-launch-init"
    return {
        "apiVersion": "kubelet.config.k8s.io/v1", "kind": "CredentialProviderConfig",
        "providers": [{
            "name": "iori", "apiVersion": "credentialprovider.kubelet.k8s.io/v1",
            "defaultCacheDuration": "0s", "matchImages": [registry + "/iori/apps", carrier],
            "args": ["kubelet-credential-provider", "--registry", registry,
                     "--carrier-image", f"{carrier}@{carrier_digest}"],
            "tokenAttributes": {
                "serviceAccountTokenAudience": f"https://{registry}/runtime",
                "cacheType": "Token", "requireServiceAccount": True,
            },
        }],
    }


def verify_kaname_runtime_patch(builder, patch_sha256):
    """Check the builder's literal patch pin without executing the bundled script."""
    try:
        module = ast.parse(builder.read_bytes(), filename=str(builder))
    except SyntaxError as error:
        raise ValueError("invalid Kaname runtime builder syntax") from error
    pins = [
        statement.value for statement in module.body
        if isinstance(statement, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "PATCH_DIGEST" for target in statement.targets
        )
    ]
    if len(pins) != 1 or not isinstance(pins[0], ast.Constant) or pins[0].value != f"sha256:{patch_sha256}":
        raise ValueError("Kaname runtime patch does not match the builder's PATCH_DIGEST")


def _read_kaname_chart(path, root_name, wanted, dependency):
    files = {}
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            name = member.name.removeprefix(root_name + "/")
            if name not in wanted and not name.startswith(dependency):
                continue
            if (not member.name.startswith(root_name + "/") or not member.isfile()
                    or member.size > 4 * 1024 * 1024 or name in files
                    or any(part in ("", ".", "..") for part in name.split("/")) or "\\" in name):
                raise ValueError(f"invalid Kaname chart member: {member.name}")
            with archive.extractfile(member) as contents:
                files[name] = contents.read()
    if not wanted <= files.keys():
        raise ValueError(f"incomplete Kaname chart: {path.name}")
    return files


def verify_native_kaname(root, version):
    """Bind the installed chart and runbook to that release's pinned native runtime inputs."""
    digest, inputs = KANAME_NATIVE_RELEASES[version]
    dependency = kaname_installation_for_version(version)
    pins = {**inputs, dependency: KANAME_INSTALLATION_SHA256[dependency]}
    for name, expected in pins.items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"unexpected native Kaname input digest: {name}")
    if (root / KANAME_NATIVE_IMAGE).read_bytes() != (digest + "\n").encode("ascii"):
        raise ValueError("unexpected native Kaname OCI digest")
    dependency_name = dependency.rsplit("/", 1)[-1]
    installations = json.loads((root / PLATFORM_INSTALLATIONS).read_bytes())
    kaname = [entry for entry in installations if entry["namespace"] == "prt-kaname"]
    if (len(kaname) != 1 or kaname[0]["release"] != "kaname" or kaname[0]["chart"] != "iori-kaname"
            or kaname[0]["dependencies"] != {dependency_name: pins[dependency]}):
        raise ValueError("the namespace installation plan requires the pinned native Kaname dependency")

    lock = json.loads((root / KANAME_NATIVE_LOCK).read_bytes())
    migration = KANAME_NATIVE_MODEL_MIGRATION.split(b"_", 1)[0]
    patches = lock["patches"]
    if (lock["migrationHead"] != int(migration)
            or [entry["file"] for entry in patches] != list(KANAME_NATIVE_PATCHES)):
        raise ValueError("unexpected native Kaname runtime lock")
    migration_hunks = 0
    for entry in patches:
        name = f"{KANAME_RUNTIME_DIR}/patches/{entry['file']}"
        raw = (root / name).read_bytes()
        if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
            raise ValueError(f"unexpected native Kaname input digest: {name}")
        migration_hunks += raw.splitlines().count(b"+++ b/internal/migrations/" + KANAME_NATIVE_MODEL_MIGRATION)
    if migration_hunks != 1:
        raise ValueError("expected one native Kaname model publication migration")

    prefix = "charts/kaname/"
    head = "files/migration-version"
    provenance = "files/kaname/PROVENANCE"
    source = _read_kaname_chart(root / dependency, "kaname-installation", {head, "PROVENANCE"}, prefix)
    parent = _read_kaname_chart(root / f"{V60_PLATFORM}/helm/iori-kaname-0.2.0.tgz", "iori-kaname", {head, provenance}, prefix)
    if source[head] != migration + b"\n" or parent[head] != source[head]:
        raise ValueError("unexpected native Kaname migration head")
    lines = source["PROVENANCE"].decode("ascii").splitlines()
    expected = [
        f"Kaname revision {lock['upstream']}",
        f"Kaname runtime patch SHA-256 {pins[KANAME_RUNTIME_PATCH]}",
        f"Native publication and finite Goose patch SHA-256 {pins[KANAME_NATIVE_CHART_PATCH]}",
        *(f"Kaname {entry['file']} SHA-256 {entry['sha256']}" for entry in patches),
        f"Kaname native runtime lock SHA-256 {pins[KANAME_NATIVE_LOCK]}",
    ]
    if parent[provenance] != source["PROVENANCE"] or any(lines.count(line) != 1 for line in expected):
        raise ValueError("unexpected native Kaname chart provenance")
    if ({name: raw for name, raw in source.items() if name.startswith(prefix)}
            != {name: raw for name, raw in parent.items() if name.startswith(prefix)}):
        raise ValueError("the native Kaname subchart differs from its pinned dependency")

    runbook = (root / KIND_RUNBOOK).read_text(encoding="utf-8")
    inputs = runbook.partition("<!-- package:inputs -->")[2].partition("<!-- package:end -->")[0]
    image_rows = re.findall(r"^[ \t]*\|[ \t]*`KANAME_IMAGE`.*$", inputs, re.MULTILINE)
    if image_rows != [f"| `KANAME_IMAGE` | `iori/kaname@{digest}` |"]:
        raise ValueError("the Kind runbook requires the pinned native Kaname OCI image")


V52_HELM_REMOVALS = (
    V51_MAILBOX_FORWARD,
    f"{PREREQUISITES}/helm/kaname-auth-edge/templates/materials.yaml",
    *(f"{PREREQUISITES}/kaname/{name}" for name in (
        "files/prepare-database.sh", "files/publish-receipt.py", "files/publish.sh",
        "files/writer-seats.sql", "tests/test_publication_receipt.py",
    )),
)
KANAME_INSTALLATION_SHA256 = {
    V82_KANAME_INSTALLATION: "9f339007c0e654b970e0859b0cd65f4cc0930a5153db9d3ca5a2ea88eaa13805",
    V81_KANAME_INSTALLATION: "68dbae654167fcb4638c60759243115c9a6a7580707bc6239b5cb8196e2ae2f9",
    V78_KANAME_INSTALLATION: "38fd9cc2c08b382c1237f1c1d301dce5a2ace7b204417f4ed98a8bd6cded9e5d",
    V75_KANAME_INSTALLATION: "9ce6cd1a0defd7c5058990c45ae037c8ebb5a02a279dfce96dc6f8cd5a6185de",
    V73_KANAME_INSTALLATION: "0a2d0b76d4c5dc99efe671c78193f2cac654c334e1f4b31690242e1948871089",
    V59_KANAME_INSTALLATION: "f598ac58d0250c84cacc2b153fcfa61832370f10707f3a64c668b5050cd624dd",
    V44_KANAME_INSTALLATION: "9bf2f61d7cf56f02d37c8d91927b486aa3faca95085f7ad2db1cedf729b05839",
    V45_KANAME_INSTALLATION: "748153cc135f156ed4d4834d90a9a0ddc43950012a1ac558661629f622225bd4",
    V52_KANAME_INSTALLATION: "d9fb71f25665be5cf3d5fb2b1122d571a3906efdbde355553b0d183810506541",
    V54_KANAME_INSTALLATION: "4d5b2d3d94ce4fb10a4e84decb968dca732ef1179b5b66b0880970a88ddf1965",
    V55_KANAME_INSTALLATION: "643d5935979a4e3be10b658dae4ca7d3d671b0d9c8a606b45ba32810bd7b81c9",
    V56_KANAME_INSTALLATION: "e7c439538d59c5b7470457a87a06cbdddac7c0931e6058e1501e30261e2c5ac4",
    V57_KANAME_INSTALLATION: "59dc6f9b25a950af00205a5b9182ce067547cbf5ec0160cbca7a35e09c355a30",
}
V52_HELM_ADDITIONS = (
    KANAME_RUNTIME_BUILDER,
    "scripts/build-kind-envoy-oci.py",
    f"{PREREQUISITES}/envoy/patches/oidc-hmac-from-openbao-agent.patch",
    f"{PREREQUISITES}/iori-openbao.yaml",
    "deploy/iori/templates/_kind-application.tpl",
    "deploy/iori/templates/kind-application.yaml",
    *(f"deploy/iori/files/kind/{name}" for name in (
        "api.yaml", "assignment-controller.yaml",
        "controller-profiles.yaml", "helm-values.yaml", "kaname-registration.pb",
        "vault-projection-catalog.yaml", "vault-projection-proof.yaml", "vault-projection-reconcile.yaml",
        "vault-route.yaml", "workload-delivery.yaml", "workload-guard.yaml", "workload-observation.yaml",
    )),
    "deploy/iori/templates/_kind-runtime.tpl",
    "deploy/iori/templates/_openbao-agent.tpl",
    "deploy/iori/templates/_api-postgres.tpl",
    "deploy/iori/templates/_bao-api-materials.tpl",
    "deploy/iori/templates/_bao-oauth.tpl",
    "deploy/iori/templates/_assignment-bao-materials.tpl",
    "deploy/iori/templates/_bao-proxy.tpl",
    "deploy/iori/templates/bao-projection-controller.yaml",
    "deploy/iori/tests/bao_materials.py",
    "deploy/iori/tests/bao_oauth.py",
    "deploy/iori/tests/api_postgres.py",
    "deploy/iori/tests/bao_api.py",
    "deploy/iori/tests/bao_controller.py",
    "deploy/iori/tests/bao_install.py",
    "deploy/iori/tests/accept_openbao_kind.py",
    "deploy/iori/tests/test_accept_openbao_kind.py",
    "deploy/iori/tests/bao_delivery.py",
    "deploy/iori/tests/bao_projection.py",
    "deploy/iori/tests/bao_proxy.py",
    "deploy/iori/templates/_workload-observation.tpl",
    "deploy/iori/templates/workload-observation.yaml",
    "deploy/iori/tests/assignment_controller.py",
    "deploy/iori/tests/cnpg_certificates.py",
    "deploy/iori/tests/cnpg_mtls.py",
    "deploy/iori/tests/workload_observation.py",
    *(f"{PREREQUISITES}/{name}" for name in (
        "cert-manager.yaml",
        "kind-kaname.yaml",
        "helm/kind-identity/kaname-publication.yaml",
        "kaname/templates/_kind-bao.tpl",
        "kaname/templates/_postgres.tpl",
        "kaname/patches/postgres-mtls.patch",
        "kaname/patches/native-migration.patch",
        "kind-openbao.yaml",
        "node/hosts",
        "node/registries/zot.prt-zot.svc.cluster.local_5000_/hosts.toml",
        "helm/bao-certificates/templates/kind-zot.yaml",
        "helm/bao-certificates/tests/zot.py",
        "helm/bao-certificates/tests/render.py",
        "helm/kaname-auth-edge/templates/_trust.tpl",
        "helm/application-publisher/Chart.yaml",
        "helm/application-publisher/README.md",
        "helm/application-publisher/values.yaml",
        "helm/application-publisher/templates/publisher.yaml",
        "helm/application-publisher/tests/render.py",
        "helm/kaname-test-mailbox/values.schema.json",
        "helm/openbao-jwt-bootstrap/tests/render.py",
        "helm/provider-materials/templates/zot-public.yaml",
        "helm/provider-materials/tests/verify-zot-workload-identity.py",
        "helm/bao-cnpg-profile/Chart.yaml",
        "helm/bao-cnpg-profile/values.yaml",
        "helm/bao-cnpg-profile/templates/profile.yaml",
        "helm/bao-cnpg-profile/tests/render.py",
        "helm/bao-kyverno-profile/Chart.yaml",
        "helm/bao-kyverno-profile/values.yaml",
        "helm/bao-kyverno-profile/templates/profile.yaml",
        "helm/bao-kyverno-profile/tests/render.py",
        "kaname/templates/bao-agent.yaml",
        "kaname/tests/test_kind_bao.py",
        "kaname/tests/test_postgresql_tls.py",
        "release-zot.yaml",
        "helm/bao-platform-controller/.helmignore",
        "helm/bao-platform-controller/Chart.yaml",
        "helm/bao-platform-controller/values.yaml",
        "helm/bao-platform-controller/templates/controller.yaml",
        "helm/bao-platform-controller/tests/render.py",
        "helm/bao-agent-keys/.helmignore",
        "helm/bao-agent-keys/tests/render.py",
        "helm/bao-agent-keys/Chart.yaml",
        "helm/bao-agent-keys/README.md",
        "helm/bao-agent-keys/values.yaml",
        "helm/bao-agent-keys/templates/initializer.yaml",
        "helm/bao-certificates/Chart.yaml",
        "helm/bao-certificates/README.md",
        "helm/bao-certificates/values.yaml",
        "helm/bao-certificates/files/inventory.yaml",
        "helm/bao-certificates/templates/certificates.yaml",
        "helm/cert-manager-v1.21.3.tgz",
        "helm/cert-manager-v1.21.3.tgz.prov",
        "helm/cloudnative-pg-0.30.0.tgz",
        "helm/gateway-helm-v1.10.1.tgz",
        "helm/jetstack.gpg",
        "helm/kyverno-3.10.0.tgz",
        "helm/openbao-0.30.8.tgz",
        "helm/victoria-metrics-operator-0.69.0.tgz",
        "helm/zot-0.1.124.tgz",
        "helm/kind-certificates/files/inventory.yaml",
        "helm/kind-certificates/templates/certificates.yaml",
        "helm/kind-certificates/templates/readiness.yaml",
        "helm/kind-identity/templates/install.yaml",
        "helm/launch-publisher/templates/publish.yaml",
        "helm/release-authority/Chart.yaml",
        "helm/release-authority/templates/authority.yaml",
        "helm/release-authority/values.yaml",
    )),
    *(f"{PREREQUISITES}/helm/{chart}/{name}"
      for chart in ("kind-certificates", "kind-identity", "launch-publisher")
      for name in ("Chart.yaml", "README.md", "values.yaml", "tests/render.py")),
)
V51_HELM_ADDITIONS = (f"{PREREQUISITES}/kyverno-zot-workload-identity.yaml",)
V50_HELM_ADDITIONS = (
    "deploy/iori/templates/native-workload-runtime-class.yaml",
    "deploy/iori/templates/registry-kubelet-pull.yaml",
    f"{PREREQUISITES}/helm/provider-materials/templates/kyverno.yaml",
    f"{PREREQUISITES}/helm/provider-materials/tests/verify-kyverno.py",
    f"{PREREQUISITES}/zot-workload-identity.md",
    f"{PREREQUISITES}/zot-workload-identity.yaml",
)
V49_HELM_ADDITIONS = (
    "deploy/iori/templates/_workload-delivery.tpl",
    "deploy/iori/templates/_workload-guard.tpl",
)

V46_HELM_ADDITIONS = tuple(f"{PREREQUISITES}/helm/public-gateway/{name}" for name in (
    "Chart.yaml",
    "README.md",
    "values.yaml",
    "templates/gateway.yaml",
    "tests/render.py",
)) + (
    "deploy/iori/templates/image-admission.yaml",
    "deploy/iori/templates/internal-gateway.yaml",
    "deploy/iori/tests/internal_gateway.py",
)

V44_HELM_ADDITIONS = ("deploy/iori/tests/controller_installation_workload.py",)

V43_HELM_ADDITIONS = (
    "deploy/iori/templates/_vault-route.tpl",
    "deploy/iori/tests/cold_install_values.py",
    f"{PREREQUISITES}/iori-combined.yaml",
)

V42_HELM_ADDITIONS = (
    "deploy/iori/templates/wal/_database-clients.tpl",
    "deploy/iori/templates/wal/database-clients.yaml",
    "deploy/iori/tests/controller_cold_start.py",
)

V41_HELM_ADDITIONS = (
    "deploy/iori/templates/_portal-api.tpl",
    "deploy/iori/templates/admin.yaml",
    "deploy/iori/tests/proxy.py",
    f"{PREREQUISITES}/helm/provider-materials/templates/envoy.yaml",
    f"{PREREQUISITES}/helm/provider-materials/tests/verify-envoy.py",
)

V40_HELM_ADDITIONS = (
    "deploy/iori/templates/_portal-enrollment.tpl",
    "deploy/iori/templates/_vault-projection-readback.tpl",
    f"{PREREQUISITES}/kaname/patches/publication-lifecycle.patch",
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/files/verify_jwt_profile.py",
)
LEGACY_HELM_INSTALLATION_ASSETS = (
    "deploy/iori/templates/wal-bootstrap.yaml",
    "deploy/iori/templates/wal-genesis.yaml",
    *(f"{PREREQUISITES}/{name}" for name in (
        "helm/kaname-portal-enrollment/Chart.yaml",
        "helm/kaname-portal-enrollment/README.md",
        "helm/kaname-portal-enrollment/templates/enrollment.yaml",
        "helm/kaname-portal-enrollment/values.yaml",
        "helm/openbao-d5-bootstrap/templates/verify-projection.yaml",
        "helm/openbao-jwt-bootstrap/files/configure.py",
        "helm/openbao-jwt-bootstrap/templates/configure.yaml",
        "kaname/templates/authority-test.yaml",
    )),
)

HELM_EXECUTABLES = (
    "deploy/iori/render-values.py",
    f"{PREREQUISITES}/install.sh",
)

V38_HELM_ASSETS = (
    f"{PREREQUISITES}/helm/openbao-d5-bootstrap/templates/_subject.tpl",
)

HELM_ASSETS = (
    *HELM_EXECUTABLES,
    "deploy/iori/Chart.yaml",
    "deploy/iori/README.md",
    "deploy/iori/crds/wal-admission.yaml",
    "deploy/iori/templates/_kube-api.tpl",
    "deploy/iori/templates/_portal-client.tpl",
    "deploy/iori/templates/_private-adapter.tpl",
    "deploy/iori/templates/_vault-projection.tpl",
    "deploy/iori/templates/_kaname-publication.tpl",
    "deploy/iori/templates/api-materials.yaml",
    "deploy/iori/templates/api.yaml",
    "deploy/iori/templates/assignment-controller.yaml",
    "deploy/iori/templates/components.yaml",
    "deploy/iori/templates/database-credentials.yaml",
    "deploy/iori/templates/database-order-bootstrap.yaml",
    "deploy/iori/templates/database-order-install.yaml",
    "deploy/iori/templates/database-reference.yaml",
    "deploy/iori/templates/openbao-binding-enrollment.yaml",
    "deploy/iori/templates/openbao-binding-lease.yaml",
    "deploy/iori/templates/portal-edge.yaml",
    "deploy/iori/templates/portal.yaml",
    "deploy/iori/templates/postgresql.yaml",
    "deploy/iori/templates/registry-owner.yaml",
    "deploy/iori/templates/route-reference.yaml",
    "deploy/iori/templates/vault-projection-ledger-init.yaml",
    "deploy/iori/templates/vault-projection.yaml",
    "deploy/iori/templates/vault-route-ledger-init.yaml",
    "deploy/iori/templates/vault-route.yaml",
    "deploy/iori/templates/wal-owner.yaml",
    "deploy/iori/templates/wal/_genesis.tpl",
    "deploy/iori/templates/wal/admission.yaml",
    "deploy/iori/templates/wal/kind-database-ingress.yaml",
    "deploy/iori/templates/wal/rbac.yaml",
    "deploy/iori/values.yaml",
    "deploy/postgresql/openbao-binding-leases.sql",
    "deploy/postgresql/wal-admission-mvp.md",
    "deploy/postgresql/wal-genesis.sql",
    "deploy/postgresql/wal-observation.sql",
    "deploy/postgresql/wal-observation-functions.sql",
    "internal/dborderowner/effects.sql",
    "internal/dborderowner/qualification.sql",
    "internal/dborderowner/schema.sql",
    V37_KANAME_INSTALLATION,
    *(f"{PREREQUISITES}/{name}" for name in (
        "README.md",
        "artifacts.tsv",
        "cloudnative-pg.yaml",
        "envoy-gateway.yaml",
        "helm/envoy-class/Chart.yaml",
        "helm/envoy-class/templates/class.yaml",
        "helm/envoy-crds-1.10.1.tgz",
        "helm/gateway-api-crds-1.6.1.tgz",
        "helm/kaname-auth-edge/Chart.yaml",
        "helm/kaname-auth-edge/README.md",
        "helm/kaname-auth-edge/files/auth.js",
        "helm/kaname-auth-edge/files/form.html",
        "helm/kaname-auth-edge/templates/edge.yaml",
        "helm/kaname-auth-edge/templates/materials.yaml",
        "helm/kaname-auth-edge/tests/browser.cjs",
        "helm/kaname-auth-edge/tests/render.py",
        "helm/kaname-auth-edge/values.yaml",
        "helm/kaname-controller-enrollment/Chart.yaml",
        "helm/kaname-controller-enrollment/README.md",
        "helm/kaname-controller-enrollment/templates/_scope.tpl",
        "helm/kaname-controller-enrollment/templates/enroll.yaml",
        "helm/kaname-controller-enrollment/templates/seed.yaml",
        "helm/kaname-controller-enrollment/values.yaml",
        "helm/kaname-test-mailbox/Chart.yaml",
        "helm/kaname-test-mailbox/README.md",
        "helm/kaname-test-mailbox/templates/mailbox.yaml",
        "helm/kaname-test-mailbox/templates/port-forward.yaml",
        "helm/kaname-test-mailbox/values.yaml",
        "helm/kyverno-admission-rbac/Chart.yaml",
        "helm/kyverno-admission-rbac/README.md",
        "helm/kyverno-admission-rbac/templates/_helpers.tpl",
        "helm/kyverno-admission-rbac/templates/aggregated-roles.yaml",
        "helm/kyverno-admission-rbac/templates/rbac.yaml",
        "helm/openbao-d5-bootstrap/Chart.yaml",
        "helm/openbao-d5-bootstrap/README.md",
        "helm/openbao-d5-bootstrap/files/verify-projection.py",
        "helm/openbao-d5-bootstrap/openbao-values.yaml",
        "helm/openbao-d5-bootstrap/templates/_projection.tpl",
        "helm/openbao-d5-bootstrap/templates/initialize.yaml",
        "helm/openbao-d5-bootstrap/tests/render.py",
        "helm/openbao-d5-bootstrap/values.yaml",
        "helm/openbao-jwt-bootstrap/Chart.yaml",
        "helm/openbao-jwt-bootstrap/README.md",
        "helm/openbao-jwt-bootstrap/templates/prepare.yaml",
        "helm/openbao-jwt-bootstrap/templates/validate.yaml",
        "helm/openbao-jwt-bootstrap/values.yaml",
        "helm/provider-materials/Chart.yaml",
        "helm/provider-materials/README.md",
        "helm/provider-materials/templates/materials.yaml",
        "helm/provider-materials/values.schema.json",
        "helm/provider-materials/values.yaml",
        "iori-postgres.yaml",
        "kaname/Chart.yaml",
        "kaname/README.md",
        "kaname/assemble-chart.py",
        "kaname/files/prepare-database.sh",
        "kaname/files/publish-receipt.py",
        "kaname/files/publish.sh",
        "kaname/files/writer-seats.sql",
        "kaname/patches/migration-sidecar.patch",
        "kaname/patches/postgres-ca.patch",
        "kaname/templates/_helpers.tpl",
        "kaname/templates/authority-delivery.yaml",
        "kaname/templates/authority-publication.yaml",
        "kaname/templates/material.yaml",
        "kaname/templates/postgresql.yaml",
        "kaname/tests/test_publication_receipt.py",
        "kaname/tests/test_registration_writer_config.py",
        "kaname/values.yaml",
        "kyverno.yaml",
        "migration/openbao-existing-pvc.yaml",
        "migration/zot-existing-pvc.yaml",
        "observability.yaml",
        "openbao-kind.yaml",
        "openbao.yaml",
        "victoria-operator.yaml",
        "zot.yaml",
    )),
)


def kaname_installation_for_version(version):
    if version >= 82:
        return V82_KANAME_INSTALLATION
    if version >= 81:
        return V81_KANAME_INSTALLATION
    if version >= 78:
        return V78_KANAME_INSTALLATION
    if version >= 75:
        return V75_KANAME_INSTALLATION
    if version >= 73:
        return V73_KANAME_INSTALLATION
    if version >= 59:
        return V59_KANAME_INSTALLATION
    if version >= 57:
        return V57_KANAME_INSTALLATION
    if version >= 56:
        return V56_KANAME_INSTALLATION
    if version >= 55:
        return V55_KANAME_INSTALLATION
    if version >= 54:
        return V54_KANAME_INSTALLATION
    if version >= 52:
        return V52_KANAME_INSTALLATION
    if version >= 45:
        return V45_KANAME_INSTALLATION
    if version >= 44:
        return V44_KANAME_INSTALLATION
    if version >= 40:
        return V40_KANAME_INSTALLATION
    if version >= 39:
        return V39_KANAME_INSTALLATION
    return V37_KANAME_INSTALLATION


V77_HELM_ADDITIONS = (
    "deploy/iori/files/kind/cnpg-material-grants-policy.json",
    "deploy/iori/files/kind/cnpg-runtime-password-policy.json",
    "deploy/iori/files/kind/cnpg-workload-ingress-policy.json",
    "deploy/iori/files/kind/cnpg-writer-fence-policy.json",
    "deploy/iori/templates/_cnpg-qualification-capture.tpl",
    "deploy/iori/templates/_database-order-status.tpl",
    "deploy/iori/templates/_database-qualification.tpl",
    "deploy/iori/templates/_kind-cnpg-order-audit.tpl",
    "deploy/iori/templates/_kind-cnpg-qualification-runtime.tpl",
    "deploy/iori/templates/_kind-cnpg-server-ca.tpl",
    "deploy/iori/templates/_kind-cnpg-tenant-tls.tpl",
    "deploy/iori/templates/_kind-native-database.tpl",
    "deploy/iori/templates/_managed-cnpg-qualification.tpl",
    "deploy/iori/templates/_openbao-database-v2.tpl",
    "deploy/iori/templates/cnpg-kind-writer-fence.yaml",
    "deploy/iori/templates/cnpg-material-grants.yaml",
    "deploy/iori/templates/cnpg-runtime-password-writer.yaml",
    "deploy/iori/templates/cnpg-workload-ingress.yaml",
    "deploy/iori/templates/cnpg-writer-rbac.yaml",
    "deploy/iori/templates/managed-cnpg-qualification.yaml",
    "internal/dborderowner/scope_directory.sql",
    "internal/dborderowner/scope_provider.sql",
    "internal/dborderowner/scope_enrollment_grants.sql",
)


# Public PKI inventories remain inputs to the namespace charts. Previous
# standalone installers must not be executable from a current package.
V78_HELM_REMOVALS = tuple(
    f"{PREREQUISITES}/helm/{name}" for name in (
        "bao-agent-keys/.helmignore",
        "bao-agent-keys/Chart.yaml",
        "bao-agent-keys/values.yaml",
        "bao-agent-keys/templates/initializer.yaml",
        "bao-agent-keys/tests/render.py",
        "bao-certificates/Chart.yaml",
        "bao-certificates/values.yaml",
        "bao-certificates/templates/certificates.yaml",
        "bao-certificates/templates/kind-zot.yaml",
        "bao-certificates/tests/render.py",
        "bao-certificates/tests/zot.py",
        *(f"{chart}/{entry}" for chart, template in (
            ("application-publisher", "publisher.yaml"), ("launch-publisher", "publish.yaml"),
        ) for entry in ("Chart.yaml", "README.md", "values.yaml", f"templates/{template}", "tests/render.py")),
    )
) + STANDALONE_HTTPS_ISSUER_ASSETS + ("deploy/iori/templates/openbao-binding-enrollment.yaml",)

V78_HELM_ADDITIONS = (
    *KANAME_NATIVE_ASSETS,
    "deploy/iori/files/kind/cnpg-migration-ingress.cel",
    "deploy/iori/files/kind/sql/publication-activator.sql",
    "deploy/iori/templates/_api-cnpg-writer-fence.tpl",
    "deploy/iori/templates/_api-database-migration.tpl",
    "deploy/iori/templates/_api-fixed-slot-readback.tpl",
    "deploy/iori/templates/_job-storage.tpl",
    "deploy/iori/templates/_kind-cnpg-migration-proof.tpl",
    "deploy/iori/templates/_kind-cnpg-migration.tpl",
    "deploy/iori/templates/_kind-cnpg-tenant-tls-v3.tpl",
    "deploy/iori/templates/_native-job-admission.tpl",
    "deploy/iori/templates/_native-job-migration.tpl",
    "deploy/iori/templates/_native-job-runtime.tpl",
    "deploy/iori/templates/_native-job-signing.tpl",
    "deploy/iori/templates/_openbao-database-admission.tpl",
    "deploy/iori/templates/_workload-observation-readers.tpl",
    "deploy/database-qualification/README.md",
    "deploy/kaname/README.md",
    "deploy/kind-mvp/prerequisites/node/openbao-runtime.json",
    "deploy/kind-mvp/prerequisites/upstream/vmagent-reloader.index.json",
    "deploy/kind-mvp/prerequisites/upstream/vmagent-reloader.manifest.json",
    "deploy/kind-mvp/prerequisites/upstream/vmagent.index.json",
    "deploy/kind-mvp/prerequisites/upstream/vmagent.manifest.json",
    "deploy/postgresql/20261205130000_job_ledger.sql",
    "deploy/postgresql/20261205140000_job_outcomes.sql",
    "deploy/postgresql/20261207020000_job_plans.sql",
    "deploy/postgresql/20261213010000_job_issuance.sql",
    "deploy/postgresql/20261213020000_job_fence_dispatch.sql",
    "deploy/postgresql/20261213030000_job_pod_attempts.sql",
    "deploy/postgresql/20261220060000_kind_job_activation.sql",
    "deploy/postgresql/20261220070000_job_migration_leases.sql",
    "deploy/postgresql/20261220080000_kind_job_native_issuance.sql",
    "deploy/postgresql/20261220090000_kind_job_native_issuance_readback.sql",
    "deploy/postgresql/20261220100000_kind_job_outcome_readback.sql",
    "deploy/postgresql/20261220120000_kind_job_admitted_pod_readback.sql",
    "deploy/postgresql/20261220180000_job_migration_approvals.sql",
    "deploy/postgresql/20261220190000_kind_job_activation_expiry.sql",
    "deploy/postgresql/20261220191000_job_migration_network.sql",
    "deploy/postgresql/20261220234000_job_migration_api_readback.sql",
    "deploy/postgresql/20261220234100_job_migration_job_observations.sql",
    "deploy/postgresql/20261220234200_job_migration_broker_work.sql",
    "docs/deployment/api.md",
    "docs/deployment/cnpg-writer-fence.md",
    "docs/deployment/kaname-cli-quickstart.md",
    "docs/deployment/kind-certificates.md",
    "docs/product/production/api-contract.md",
    "docs/product/production/integration-contracts.md",
    "docs/product/production/kaname-adapter.md",
    "docs/product/production/openapi-v1.yaml",
    "docs/product/production/release-design.md",
    "docs/product/production/vault-contract.md",
    "examples/config-secret-postgres/Dockerfile",
    "examples/config-secret-postgres/README.md",
    "examples/config-secret-postgres/config.go",
    "examples/config-secret-postgres/go.mod",
    "examples/config-secret-postgres/go.sum",
    "examples/config-secret-postgres/iori.yaml",
    "examples/config-secret-postgres/main.go",
    "examples/config-secret-postgres/migrate.go",
    "examples/config-secret-postgres/migrate_test.go",
    "examples/config-secret-postgres/migrations/001_notes.sql",
    "examples/config-secret-postgres/notes.go",
    "internal/dborderowner/scope_directory_enrollment.sql",
    "internal/dborderowner/scope_directory_enrollment_witness.sql",
    "proto/kacho/cloud/iori/v1/iori_service.proto",
    "proto/kacho/cloud/iori/v1/resources.proto",
)

V83_HELM_ADDITIONS = (
    "deploy/iori/templates/_metrics-registry-readers.tpl",
    "deploy/iori/templates/_metrics-registry.tpl",
)

V87_HELM_ADDITIONS = ("docs/deployment/browser.md",)


def kind_chart_pins(version):
    if version < 78:
        return KIND_HOOK_CHARTS
    return {path: pin for path, pin in KIND_HOOK_CHARTS.items() if path not in V78_ARCHIVED_ASSETS}


def helm_assets_for_version(version):
    archive = kaname_installation_for_version(version)
    if version >= 40:
        assets = HELM_ASSETS + V40_HELM_ADDITIONS
    else:
        assets = HELM_ASSETS + LEGACY_HELM_INSTALLATION_ASSETS
    assets = tuple(archive if asset == V37_KANAME_INSTALLATION else asset for asset in assets)
    if version >= 38:
        assets += V38_HELM_ASSETS
    if version >= 41:
        assets += V41_HELM_ADDITIONS
    if version >= 42:
        assets += V42_HELM_ADDITIONS
    if version >= 43:
        assets += V43_HELM_ADDITIONS
    if version >= 44:
        assets += V44_HELM_ADDITIONS
    if version >= 46:
        assets += V46_HELM_ADDITIONS
    if version >= 49:
        assets += V49_HELM_ADDITIONS
    if version >= 50:
        assets += V50_HELM_ADDITIONS
    if version >= 51:
        assets += V51_HELM_ADDITIONS
    if version >= 52:
        assets = tuple(asset for asset in assets if asset not in V52_HELM_REMOVALS)
        assets += V52_HELM_ADDITIONS + (KIND_KUBELET_CONFIG,)
    if version >= 53:
        assets += V53_HELM_ADDITIONS
    if version >= 54:
        assets += V54_HELM_ADDITIONS
    if version >= 56:
        assets = tuple(asset for asset in assets if asset not in V56_HELM_REMOVALS)
    if version >= 57:
        assets = tuple(asset for asset in assets if asset not in V57_HELM_REMOVALS) + V57_HELM_ADDITIONS
    if version >= 58:
        assets += V58_HELM_ADDITIONS
    if version >= 59:
        assets += V59_HELM_ADDITIONS
    if version >= 60:
        assets += V60_HELM_ADDITIONS + tuple(PLATFORM_CHARTS_SHA256[version])
    if version >= 61:
        assets += V61_HELM_ADDITIONS
    if version >= 69:
        assets += (KIND_CNPG_AUDIT_POLICY,)
    if version >= 71:
        assets += (DATABASE_WORKLOAD_TEMPLATE,)
    if version >= 74:
        assets += (DATABASE_ORDER_OPENBAO_GENERATION_SQL,)
    if version >= 77:
        assets += V77_HELM_ADDITIONS
    if version >= 78:
        assets = tuple(asset for asset in assets if asset not in V78_HELM_REMOVALS + V78_ARCHIVED_ASSETS) + V78_HELM_ADDITIONS
    if version >= 83:
        assets += V83_HELM_ADDITIONS
    if version >= 87:
        assets += V87_HELM_ADDITIONS
    if version >= 53 and len(assets) != len(set(assets)):
        raise ValueError("duplicate release Helm asset")
    return assets
