# CNPG qualification admission

This installation gives one dedicated ServiceAccount in the database infrastructure namespace access to the three CNPG API collections used to qualify the `postgres-small` profile. Kubernetes RBAC grants collection `create`, including for dry-run. A `ValidatingAdmissionPolicy` with a `Deny` binding constrains that grant to `CREATE` with `dryRun=All`, `fieldValidation=Strict`, and the qualifier's exact `fieldManager` format. The policy also checks the ServiceAccount username and UID, the active namespace's UID, the original CNPG v1 kind and resource, and the deterministic order object name. It matches the enrolled username or UID so that a recreated service account with the same name fails validation. [Kubernetes dry-run authorization](https://kubernetes.io/docs/reference/using-api/api-concepts/#dry-run-authorization), [ValidatingAdmissionPolicy](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/)

Use a Kubernetes release supported by the installed CNPG operator with `admissionregistration.k8s.io/v1` ValidatingAdmissionPolicy and webhook match conditions enabled on every API server. Install and verify CNPG's own v1 schema, mutators and validators before qualification. The Iori live-effects webhook uses `failurePolicy: Fail`, `matchPolicy: Exact`, `sideEffects: NoneOnDryRun` and AdmissionReview v1. It covers `CREATE` on `clusters`, `databases` and `databaseroles` at `/validate-cnpg-create`. Select the dedicated database namespace by its immutable `kubernetes.io/metadata.name` label. Leave the object selector empty. The native writer uses a separate ServiceAccount and UID. [Dynamic Admission Control](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#matching-requests-matchconditions) · [Namespace labels](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/#automatic-labelling) · [CNPG releases](https://cloudnative-pg.io/docs/1.31/supported_releases/)

## Managed installation

With the `iori-database` certificate profile, enable `managedQualification.enabled` on the CNPG chart and supply the `managedQualification.orderPlan` PostgreSQL image, storage and resource settings. The chart creates the dedicated qualifier ServiceAccount and the immutable `iori-cnpg-qualification-profile` ConfigMap in `prt-cnpg`. It can install these inputs before the Iori release and before the qualification audit source is available.

Enable `databaseOrder.managedQualification` in the Iori chart. Its `iori.managedCNPGQualification` helper reads the live Helm-owned objects and returns the managed fields of the CNPG runtime's `kubernetes` configuration. Add the existing pinned API origin, CA, serving SPKI, credential path and timeout. The controller's `cnpg.json` also supplies `qualificationActivation` with `writerTokenFile` and the deployed cert-manager admission pair's public `caFile` and `certificateFile`. Keep the writer's existing CNPG CREATE authority on all three resources in `prt-cnpg`. The activation role grants one additional operation, a patch of the exact qualification RoleBinding. The proxy and qualification capture can use the same managed readback coordinates with their own read credentials.

The qualifier starts with an empty binding. During the order runtime bind, the controller verifies the live namespace, actor and profile UIDs, active guard, exact Role, and Iori admission service and CA. The API must return exact admission decisions for a negative CNPG dry-run and a negative dry-run of the binding transition. The controller rereads the same objects, then publishes one subject and the enrollment digest in a resource-version-checked patch. A retry reads the installed binding against the same enrolled object lifetimes. The native Iori webhook always covers persistent CREATE requests from the qualification actor.

## Operator-managed installation

`render.py` takes local JSON inputs and emits JSON. An installation operator applies the manifests and collects authenticated readbacks from the same Kubernetes context. Keep the approval/capture reader and the qualification actor separate. The Role grants the actor only `create` on these three namespaced resources. Use an explicitly issued short-lived credential with the API server audience for the qualifier and its separate, enrolled read authority for namespace/profile and audit evidence.

## Install in order

Set `context`, `namespace` and `qualifier` to the enrolled names. Set `webhook_configuration` to the existing `ValidatingWebhookConfiguration` object name and `webhook_name` to the Iori handler entry within it. Run the following from this directory with Python 3.9 or later, `kubectl` and `jq`.

```bash
set -eu
umask 077
stage=$(mktemp -d)
k() { kubectl --context "$context" "$@"; }

python3 render.py account "$namespace" "$qualifier" > "$stage/account.json"
k apply -f "$stage/account.json"
k get namespace "$namespace" -o json > "$stage/namespace.json"
k -n "$namespace" get serviceaccount "$qualifier" -o json > "$stage/sa.json"

jq -n --arg namespace "$namespace" \
  --arg namespace_uid "$(jq -er .metadata.uid "$stage/namespace.json")" \
  --arg service_account "$qualifier" \
  --arg service_account_uid "$(jq -er .metadata.uid "$stage/sa.json")" \
  --arg webhook_configuration "$webhook_configuration" \
  --arg webhook_name "$webhook_name" \
  '{$namespace,$namespace_uid,$service_account,$service_account_uid,$webhook_configuration,$webhook_name}' \
  > "$stage/enrollment.json"

name=$(python3 render.py names "$stage/enrollment.json" | jq -er .guard)
python3 render.py guard "$stage/enrollment.json" > "$stage/guard.json"
k apply -f "$stage/guard.json"

read_guard() {
  k get namespace "$namespace" -o json > "$stage/namespace.json"
  k -n "$namespace" get serviceaccount "$qualifier" -o json > "$stage/sa.json"
  k get validatingadmissionpolicy "$name" -o json > "$stage/policy.json"
  k get validatingadmissionpolicybinding "$name" -o json > "$stage/policy-binding.json"
}

render_verified() {
  python3 render.py "$1" "$stage/enrollment.json" \
    --namespace-readback "$stage/namespace.json" \
    --service-account-readback "$stage/sa.json" \
    --policy-readback "$stage/policy.json" \
    --policy-binding-readback "$stage/policy-binding.json" "${@:2}"
}
```

After Kubernetes reports `status.observedGeneration` equal to the policy generation and a populated `status.typeChecking` with no warnings, render and apply access. Kubernetes's asynchronous CEL type checking has limitations for CRDs and wildcard matches. Verify enforcement from a fresh, deliberately denied Kubernetes server dry-run while the original Iori webhook remains in place. Kubernetes runs native ValidatingAdmissionPolicy before validating admission webhooks in the standard admission chain. [CEL type checking](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/#type-checking), [Kubernetes admission order](https://github.com/kubernetes/kubernetes/blob/v1.36.7/pkg/kubeapiserver/options/plugins.go#L106-L110)

```bash
read_guard
render_verified access > "$stage/access.json"
k apply -f "$stage/access.json"

python3 render.py probe "$stage/enrollment.json" > "$stage/probe.json"
nonce=$(python3 -c 'import uuid; print(uuid.uuid4())')
if kubectl --kubeconfig "$qualifier_kubeconfig" create -f "$stage/probe.json" \
  --dry-run=server --validate=strict --field-manager="iori-db-guard-probe-v1-$nonce"; then
  exit 1
fi
```

Use the scope-pinned qualification credential in `qualifier_kubeconfig`. Collect the unique `RequestResponse` audit event at `ResponseComplete` for the probe nonce through the installation's trusted audit collector. Save the authenticated event as `$stage/probe-audit.json`. The renderer verifies the dry-run options, actor and target, the `Forbidden` decision, and confirms that the named policy and binding rejected the probe field manager alone. This also exercises the namespace UID and exact-request checks. A current policy and binding readback and a fresh probe are both required.

```bash
read_guard
k -n "$namespace" get role "$name" -o json > "$stage/role.json"
k -n "$namespace" get rolebinding "$name" -o json > "$stage/role-binding.json"
k get validatingwebhookconfiguration "$webhook_configuration" -o json > "$stage/webhook.json"
render_verified webhook-patch \
  --role-readback "$stage/role.json" \
  --role-binding-readback "$stage/role-binding.json" \
  --webhook-readback "$stage/webhook.json" \
  --guard-probe-audit "$stage/probe-audit.json" > "$stage/webhook-patch.json"
if jq -e 'length > 0' "$stage/webhook-patch.json" >/dev/null; then
  k patch validatingwebhookconfiguration "$webhook_configuration" \
    --type=json --patch-file "$stage/webhook-patch.json"
fi
```

The JSON Patch tests the webhook UID and resourceVersion and preserves its rules and TLS settings. It accepts an empty list of match conditions or the exact qualification condition. That condition skips Iori only for an exact native dry-run from the enrolled actor. A live request from that actor remains in scope of the original webhook and triggers native denial. Keep the policy and binding installed while the qualification RoleBinding and exception exist, and restrict modification of all four to the installation operator. Give the qualifier no additional modifying roles. To rotate or retire the actor, remove its RoleBinding and exact webhook exception before retiring its policy. After namespace or ServiceAccount recreation, use new UID readbacks and install a fresh enrollment.

The writer requires a separate, short-lived signed admission lease and a current
read of the selected webhook on the same API server that receives its writes.
The lease concerns the writer's own authenticated dry-run denial. Before
rotating the webhook TLS, API route, admission policy or writer identity,
the operator disables new writer attempts, revokes the writer's CREATE
authorization and drains in-flight writes. Keep the historical reader and
original audit enrollment available until the previous profile's pending
dispatches have been resolved.

For native acceptance, use the enrolled qualifier's exact dry-run client and check its successful `ResponseComplete` audit event for `$(python3 render.py names "$stage/enrollment.json" | jq -er .auditAnnotation)` with the enrolled ServiceAccount UID as the value. This marker comes from the successfully evaluated policy and can be pinned by the trusted capture adapter alongside the owner request and response evidence. Verify a wrong resource name remains denied using Kubernetes dry-run. Preserve the policy readback and native audit from the selected cluster separately from local renderer checks. [Admission policy audit annotations](https://kubernetes.io/docs/reference/access-authn-authz/validating-admission-policy/#audit-annotations)

## Install a signed approval

Apply `qualification.sql` from the external registry after `effects.sql`.
Enroll a separate login with the `iori_db_order_qualification` role and the
exact Installation, Account, Project, Application and Environment. The
installer uses that login to read the accepted order, the frozen plan state
and the close state in one WAL-confirmed snapshot. Give the controller and
WAL connections separate mTLS identities. [Registry enrollment](../../internal/dborderowner/README.md)

Use [the installer configuration](installer.example.json) as a template. Pin
the direct Kubernetes API serving key and the UID of an immutable ConfigMap in
the CNPG infrastructure namespace. Its `profile.json` contains the enrolled
`CNPGOrderPlanProfile`. The installer derives the admission profile digest
from the active namespace and actual installed Kubernetes objects. Give its
read-only credential named `get` on the namespace, ConfigMap, qualifier and
writer ServiceAccounts, guard Policy, Binding, Role and RoleBinding, the
configured Iori and CNPG webhooks, the three CNPG CRDs and the enrolled
operator Deployment. The installation operator owns the complete set of
admission rules that can modify or deny the qualified requests.

The qualification signer produces the canonical signed artifact. Deliver it
as an owner-only file. Install with the approval and capture public keys,
encoded as unpadded base64url Ed25519 keys. Run as the owner of the private
approval directory. The native writer mounts the directory read-only.

```bash
iori admin database-qualification install \
  --config /etc/iori/qualification/installer.json \
  --evidence /run/iori/qualification/signed-order-approval.json
```

The installer rereads the live target, profile and registry and checks the
capture and approval signatures. A successful run records the evidence and
then makes the corresponding approval available to the native writer. A
retry uses the same signed artifact.

## Install the native writer guard

Set `GuardConfigFile` on the external provider's
`apiconfig.NativeDatabaseOrderRuntime` to the absolute path of a trusted JSON
file. The installed provider supplies the direct API origin, CA and serving key
pin, namespace UID, writer identity and observed webhook name. Enroll the
selected API-server lifetime UUID separately. Use a dedicated, short-lived
credential with `list` on `validatingwebhookconfigurations` for the complete
live inventory check. Restrict the native writer's credential to its exact
CREATE role.

```json
{
  "version": 1,
  "apiServerUid": "REPLACE_ENROLLED_API_SERVER_LIFETIME_UUID",
  "validatingWebhookConfiguration": "iori-cnpg-create",
  "timeout": "5s",
  "endpoint": {
    "serviceNamespace": "db-infra",
    "serviceName": "iori-cnpg-admission",
    "servicePort": 443,
    "caBundleSha256": "REPLACE_SHA256_OF_DECODED_ADMISSION_CA_BUNDLE"
  },
  "qualifier": {
    "username": "system:serviceaccount:db-infra:cnpg-qualifier",
    "uid": "REPLACE_QUALIFIER_UID"
  },
  "vwcReadTokenFile": "/run/iori/database-order/vwc-reader.token",
  "leaseFile": "/run/iori/database-order/writer-guard.lease.json",
  "leasePublicKey": "REPLACE_LEASE_SIGNER_ED25519_PUBLIC_KEY_BASE64URL"
}
```

For a URL-based webhook, use `endpoint.url` with the exact HTTPS
`/validate-cnpg-create` URL and keep `endpoint.caBundleSha256`. Use lowercase
hex for the SHA-256 digest. The provider can start the webhook while the lease
is absent. Polling and native CREATE require current signed evidence.

Call `apiconfig.CollectCNPGWriterGuardLease` inside the protected installation
operator. Supply the exact writer probe configuration, an independent
namespace reader, the live webhook inventory reader and the operator's
challenged `ReadFence` port. Enroll the separate audit authority with a trusted
JSON file.

```json
{
  "version": 1,
  "auditFile": "/var/lib/iori/audit/cnpg-writer-probe.jsonl",
  "cutPublicKey": "REPLACE_AUDIT_CUT_ED25519_PUBLIC_KEY_BASE64URL"
}
```

Use distinct unpadded base64url Ed25519 public keys for the fence, audit cut and
lease roles. The audit authority's external `ReadCut` port signs each fresh
challenge only after it establishes complete native `RequestResponse` audit
coverage on the selected API-server lifetime. The collector verifies its
signature and reads the signed prefix of the protected JSONL. Restrict that
audit file to the enrolled probe coverage and protect it as sensitive
material. On success, publish the returned signed lease atomically to the
provider's enrolled file path through a trusted installer. The provider mounts
the lease read-only and rereads the lease and live webhook inventory before it
allows a native CREATE.

Live acceptance requires the installed direct API-server path, its invocation
of the protected mTLS webhook, the independent audit authority and proof of the
operator's disable, revoke and drain sequence during reconfiguration.

## Offline checks

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy/database-qualification -p 'test_render.py'
```

Run this from the repository root. The checks verify the rendered authorization and match boundaries, stale or mismatched readback rejection, and the scoped JSON Patch. Native CEL type checking and admission behavior are verified on the enrolled Kubernetes API server during installation and acceptance.
