# CNPG audit enrollment for Kind

The `cnpg` namespace chart can run one `iori-cnpg-qualification-capture` Deployment in `prt-cnpg` with `cnpgNativeAudit.enabled=true`. It uses TLS server certificates and proof keys issued by the existing `iori-database` OpenBao certificate profile. It serves the native audit webhook alongside the reader and the independent lifecycle listener. The installation needs a control-plane owner that can fence and drain the actual apiserver. See the [lifecycle protocol](../cnpg-native-audit-cut.md#lifecycle-exchange).

## Deployment inputs

Set `cnpgNativeAudit.controlPlaneNode` to the enrolled Kind control-plane node, `apiserverCIDR` to its audit webhook source IPv4 address with `/32`, and `lifecycleCIDR` to the separately enrolled owner's source IPv4 address with `/32`. Set `qualificationGuardName` to the observed `iori-cnpg-qualify-<hash>` and `liveWebhookConfiguration` to the Iori CREATE validating webhook configuration name. The capture Pod runs as the enrolled `system:serviceaccount:prt-cnpg:iori-cnpg-qualification-capture`. The chart supplies a separate `iori-cnpg-qualification-profile-reader` ServiceAccount with named `get` permissions. Supply its current, independently issued short-lived Kubernetes token in `prt-cnpg/iori-cnpg-qualification-profile-reader` Secret under `token`. The mounted qualifier token comes from the Pod's own projected ServiceAccount token.

Enroll the exact namespace and qualifier ServiceAccount lifetimes with the existing [CNPG qualification guard](../render.py). Apply the qualification-only CREATE binding after verifying that the installed policy and binding enforce the exact `dryRun=All` boundary. The native audit chart grants profile readback only. Set `cnpgNativeAudit.orderPlan` fields `postgresImage`, `storageClass`, `storageGiB`, `cpuRequestMilli`, `cpuLimitMilli`, `memoryRequestMiB` and `memoryLimitMiB`. The chart combines them with the actual pinned CNPG operator image in immutable ConfigMap `prt-cnpg/iori-cnpg-qualification-profile` under `installation-profile.json`. Use its observed UID, the observed qualifier ServiceAccount UID and the observed `prt-cnpg` namespace UID in `cnpg.json`. The authenticated order supplies the Environment scope.

Provide immutable `prt-cnpg/iori-cnpg-native-audit-epoch` with `authority.json` and the audited API process, serving SPKI, namespace UID and configuration digest. This is the JSON in the [authority contract](../cnpg-native-audit-cut.md#installation-inputs) with the following chart paths. In the table, `M` is `/var/run/iori/cnpg-native-audit`.

| Field | Installed value |
| --- | --- |
| `auditFile` | `/var/log/iori-cnpg-audit/private/events.jsonl` |
| `cutKeyFile` | `M/tls/cut.key` |
| `ops.address` | `:18081` |
| `reader.listen.address` | `:18447` |
| `lifecycle.listen.address` | `:18448` |
| `events.listen.address` | `:18449` |
| `*.listen.certificateFile`, `*.listen.keyFile` | `M/tls/<reader,lifecycle,events>.crt`, `M/tls/<reader,lifecycle,events>.key` |
| `*.listen.clientCAFile` | `M/tls/client-ca.crt`, the existing `proxy-client` CA |
| `lifecycle.peerUri` | `spiffe://iori-kind.local/control-plane/cnpg-audit-lifecycle` |
| `events.peerUri` | `spiffe://iori-kind.local/ns/kube-system/sa/kube-apiserver-audit-events` |

Record all peer SPKIs from the verified certificate leaves. The reader, lifecycle, event sender and qualification issuer use distinct client keys. The read and qualification peers use `https://iori-cnpg-qualification-capture.prt-cnpg.svc.cluster.local:18447` and check `spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture` and its reader-server SPKI. Use `POST /internal/iori/v1/cnpg-native-audit-armed` with `{"version":1,"epoch":<enrolled epoch>}` on the reader lane, or `NewCNPGNativeAuditArmProbe` in Iori. `/readyz` is a local intake check. Arming requires the independent lifecycle proof and an empty original file.

Add `qualificationCapture` to `authority.json` to open qualification on the reader listener. It references the runtime file in `prt-cnpg/iori-cnpg-qualification-runtime` under `cnpg.json`. The chart can mount it after starting audit intake. `cnpg.json` uses the assignment CNPG settings, the actual profile UID and guard from enrollment and `operatorNamespace: prt-cnpg`, `operatorDeployment: cnpg`, `operatorContainer: manager`. Bind its read token to `M/qualification/profile-reader.token`, Kube CA to `M/qualifier/ca.crt` and approval verification key to `M/qualification/approval.ed25519`. Keep the API origin, API SPKI, namespace UID and webhook name identical to the native audit epoch. Use the original directory mount for the Iori controller's independent CREATE audit reader. Its non-root identity needs a protected read-only group grant on the original file and directory before arming.

| Capture configuration | Installed value |
| --- | --- |
| `cnpgFile` | `M/qualification/cnpg.json` |
| `dryRunTokenFile` | `M/qualifier/token` |
| `captureSeedFile` | `M/tls/capture.key` |
| `read.capturePublicKeyFile` | `M/qualification/capture.ed25519` |
| `read.sql.clientCommonName` | `iori_database_qualification_capture` |
| `read.sql.directory.dsnFile` | `M/qualification/directory.dsn` |
| `read.sql.connection.dsnFile` | `M/qualification/postgres.dsn` |
| `read.sql.directory.caFile`, `read.sql.connection.caFile` | `M/tls/postgres-ca.crt` |
| `target.owner.origin` | `https://iori-api-projection.prt-iori.svc.cluster.local:11443` |
| `target.owner.peerUri` | `spiffe://iori-kind.local/owners/iori-api` |
| `target.owner.tls` | `M/tls/target.crt`, `M/tls/target.key`, `M/tls/backend-ca.crt` |
| `wal.owner.origin` | `https://iori-wal-owner.prt-iori.svc.cluster.local` |
| `wal.owner.peerUri` | `spiffe://iori-kind.local/owners/iori-proxy` |
| `wal.owner.tls` | `M/tls/wal.crt`, `M/tls/wal.key`, `M/tls/backend-ca.crt` |
| `wal.profile` | `kind-single-node` |

The qualification profile also needs the fixed installation `controllerId`, `homeAccountId`, `vaultAudience`, `vaultProfileDigest` and `workload` binding, the Iori API leaf SPKI in `target.peerSpkiSha256`, an independent issuer in `caller` and the read and WAL budgets. Place the public keys and verified pins in the enrolled `iori-cnpg-qualification-public` ConfigMap. `capture.ed25519` and `approval.ed25519` are unpadded base64url public keys. The Iori release consumes the independently enrolled `reader-server.spki.sha256`, `target-client.spki.sha256`, `wal-client.spki.sha256`, `cut.ed25519` and `capture.ed25519`. The first three values are lowercase SHA-256 of DER SPKI. Feed `wal-client.spki.sha256` to `databaseOrder.qualificationCapture.walClientSpkiSha256` in the Iori chart. This enables the exact WAL caller and cert-only SQL authentication, with network reachability published after WAL admission.

## Native second sink and startup order

Use [apiserver.yaml](apiserver.yaml) as the complete audit portion of the selected Kind kubeadm `ClusterConfiguration` patch. The webhook uses the fixed Service IP `10.96.0.49` from the opted-in CNPG chart and verifies the DNS SAN stated in [kubeconfig.yaml](kubeconfig.yaml). The protected control-plane directory `/etc/kubernetes/iori-cnpg-audit-webhook` contains that kubeconfig, the existing backend CA, and the separately issued event client's certificate and key. The workload receives only the event server's private key. A verified lifecycle owner controls the event client enrollment, static apiserver configuration and both native sinks. Keep scoped ingress fenced until the epoch is armed with a fresh protected audit file and the zero-event process baseline.

In a clean Kind installation where OpenBao starts inside Kind, this requires staged control-plane enrollment. The first apiserver process makes OpenBao and cert-manager available. The final audited process can start after TLS issuance and protected webhook material staging. The lifecycle owner must reconcile the final process identity, certificate pins and native audit configuration, start collection before scoped traffic and confirm both sinks at each challenged barrier. Helm readiness can confirm local intake before the Iori release creates its SQL database, WAL listener or target API. The native CREATE and qualification reads require armed coverage and a fresh independent barrier.

The current Kind bootstrap needs an owner for that staging, verified public enrollment and the complete ingress fence and drain. The packaged overlay gives the native sender its fixed TLS contract. It requires real operator enrollment before it can be selected and does not alter the default Kind bootstrap.
