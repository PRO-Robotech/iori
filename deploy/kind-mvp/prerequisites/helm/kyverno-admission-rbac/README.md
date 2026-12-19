# RBAC admission controller Kyverno

В [порядке установки Kind](../../../../../docs/deployment/openbao-kind.md#последовательность-установки) родительский чарт `iori-kyverno` устанавливает штатный Kyverno 3.10.0, ServiceAccount, правила RBAC и их привязки одним релизом в `prt-kyverno`. Вложенный чарт использует `admissionController.rbac.create=false` и `admissionController.rbac.serviceAccount.name=kyverno-admission-controller`.

В правилах Kyverno 3.10.0 удалено одно разрешение admission ServiceAccount, `deletecollection` для `validatingwebhookconfigurations.admissionregistration.k8s.io`. Удаление webhook по имени и остальные разрешения сохранены. В профиле установки отключён pre-delete hook очистки webhook.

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

ClusterRole и ClusterRoleBinding сохраняют имена релиза `iori-kyverno`. При переходе с предыдущей установки сначала сверяйте владельцев этих объектов и передавайте допуск по регламенту контролируемого вывода. Для удаления с чистой установки сначала выполните этот регламент, затем удалите родительский релиз с его RBAC. [Регламент Kyverno](../../../../kyverno-admission/README.md#снятие-с-эксплуатации)
