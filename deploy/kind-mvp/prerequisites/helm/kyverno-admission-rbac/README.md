# RBAC admission controller Kyverno

Для чистого Kind установите оба Helm-релиза в `prt-kyverno`. Chart `kyverno-admission-rbac` владеет ServiceAccount и RBAC admission controller, а также стандартными правилами агрегации Kyverno для `admin` и `view`. Штатный Kyverno 3.10.0 использует этот ServiceAccount через `admissionController.rbac.create=false` и `admissionController.rbac.serviceAccount.name=kyverno-admission-controller`.

```bash
prereq="$PWD/deploy/kind-mvp/prerequisites"
kyverno_chart=/absolute/verified-cache/kyverno-3.10.0.tgz
printf '%s  %s\n' 55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301 "$kyverno_chart" |
  sha256sum --check
helm install iori-kyverno-rbac "$prereq/helm/kyverno-admission-rbac" \
  --namespace prt-kyverno --create-namespace --wait
helm install iori-kyverno "$kyverno_chart" --namespace prt-kyverno \
  --create-namespace --values "$prereq/kyverno.yaml" --wait
```

В правилах Kyverno 3.10.0 удалено одно разрешение admission ServiceAccount, `deletecollection` для `validatingwebhookconfigurations.admissionregistration.k8s.io`. Удаление webhook по имени и остальные разрешения сохранены. В `kyverno.yaml` отключён pre-delete hook очистки webhook.

До открытия записи workload дождитесь сходимости ClusterRole и проверьте фактический результат авторизации.

```bash
identity=(
  --as=system:serviceaccount:prt-kyverno:kyverno-admission-controller
  --as-group=system:authenticated --as-group=system:serviceaccounts
  --as-group=system:serviceaccounts:prt-kyverno
)
resource=validatingwebhookconfigurations.admissionregistration.k8s.io
test "$(kubectl "${identity[@]}" auth can-i deletecollection "$resource" || true)" = no
kubectl "${identity[@]}" auth can-i delete "$resource/ivpol.validate.prt-kyverno.svc-fail"
```

ClusterRole и ClusterRoleBinding сохраняют имена релиза `iori-kyverno`. При переходе с предыдущей установки сначала сверяйте владельцев этих объектов и передавайте допуск по регламенту контролируемого вывода. Для удаления с чистой установки сначала выполните этот регламент, затем удалите Helm-релиз Kyverno и его RBAC. [Регламент Kyverno](../../../../kyverno-admission/README.md#снятие-с-эксплуатации)
