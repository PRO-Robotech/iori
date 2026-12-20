# CNPG native audit cut authority

`iori-adapter cnpg-audit-cut` serves one enrolled kube-apiserver process and one namespace lifetime. It signs the exact file prefix returned by `CNPGNativeAuditCoverage.VerifyPrefix`. Verification reconciles the original Kubernetes JSONL file, both stages received from the independent audit webhook, and an authenticated checkpoint supplied while ingress is fenced and admitted handlers have drained.

## Installation inputs

Use the pinned adapter image with `iori-adapter cnpg-audit-cut --config /run/iori/audit/authority.json` in the protected operator environment. Give the Pod three distinct TCP ports with end-to-end TLS. Restrict reachability to the enrolled consumer, independent lifecycle controller, and kube-apiserver audit webhook respectively. Each connection requires TLS 1.3, a verified client certificate, the exact URI SAN and the pinned leaf SPKI. Give each role its own credentials and enroll a separate serving identity per port.

Mount the active, original apiserver JSONL file read-only in the authority and assignment controller. Their paths can differ, but both must resolve to the same stream from byte zero. Mount the signing key in the authority only. Use a protected Ed25519 seed of 32 raw bytes or an Ed25519 PKCS#8 PEM key. Enroll its unpadded base64url public key as `databaseOrderAudit.cutPublicKey` in the assignment controller. Give that controller `databaseOrderAudit.owner` for the reader port and `databaseOrderAudit.auditFile` for its read-only view of the file.

The installed kube-apiserver needs the dedicated CNPG CREATE `RequestResponse` policy for `clusters`, `databases` and `databaseroles` in the enrolled namespace. Configure both native `audit.k8s.io/v1` sinks in `blocking-strict` mode with `RequestReceived` and `ResponseComplete`, untruncated bodies, and the event sink targeting `POST /internal/iori/v1/cnpg-native-audit-events`. Keep the original file active for the epoch and have the lifecycle owner account for both backends and all ways requests can enter the pinned process. The example below uses installation-wide `prt-cnpg` coverage. For an Environment-scoped namespace, supply all four namespace scope IDs as well.

```json
{
  "version": 1,
  "timeout": "10s",
  "auditFile": "/var/log/iori-audit/events.jsonl",
  "cutKeyFile": "/run/iori/audit/cut.key",
  "createWebhookName": "create.iori.example",
  "configurationSha256": "<lowercase SHA-256 of the enrolled native audit configuration>",
  "apiServer": {
    "origin": "https://apiserver.example:6443",
    "uid": "<pinned kube-apiserver lifetime UID>",
    "spkiSha256": "<lowercase SHA-256 of apiserver serving SPKI>"
  },
  "namespace": {
    "installationId": "example-installation",
    "clusterId": "example-cluster",
    "name": "prt-cnpg",
    "uid": "<namespace UID>"
  },
  "reader": {
    "listen": {
      "address": "0.0.0.0:8443",
      "certificateFile": "/run/iori/audit/reader-server.crt",
      "keyFile": "/run/iori/audit/reader-server.key",
      "clientCAFile": "/run/iori/audit/reader-ca.crt"
    },
    "peerUri": "spiffe://example/assignment-audit-reader",
    "peerSpkiSha256": "<lowercase SHA-256 of reader client SPKI>"
  },
  "lifecycle": {
    "listen": {
      "address": "0.0.0.0:8444",
      "certificateFile": "/run/iori/audit/lifecycle-server.crt",
      "keyFile": "/run/iori/audit/lifecycle-server.key",
      "clientCAFile": "/run/iori/audit/lifecycle-ca.crt"
    },
    "peerUri": "spiffe://example/apiserver-lifecycle",
    "peerSpkiSha256": "<lowercase SHA-256 of lifecycle client SPKI>"
  },
  "events": {
    "listen": {
      "address": "0.0.0.0:8445",
      "certificateFile": "/run/iori/audit/events-server.crt",
      "keyFile": "/run/iori/audit/events-server.key",
      "clientCAFile": "/run/iori/audit/events-ca.crt"
    },
    "peerUri": "spiffe://example/apiserver-audit-webhook",
    "peerSpkiSha256": "<lowercase SHA-256 of webhook client SPKI>"
  }
}
```

## Lifecycle exchange

The separately operated lifecycle controller owns the process epoch, ingress fence, drain and metrics. The audit authority verifies its mTLS identity and the actual audit prefix. The controller verifies the installed policy, synchronous sinks, process lifetime and namespace UID before arming. Any change of those inputs, dropped evidence, metrics reset, rotation, or truncation requires treating the epoch as lost. The authority loses its webhook receipts on restart, so a new armed epoch requires an independently established empty audit stream and baseline before protected traffic resumes.

On the lifecycle listener, use literal origin-form POST paths and compact JSON with `Content-Type: application/json` and `Content-Length`. JSON packets use the field names and ordering emitted by Go `encoding/json` for the structures below. Times use UTC. `Epoch` holds `APIServer`, `Namespace`, and `ConfigurationSHA256`, with the digest arrays encoded as arrays of 32 bytes. Encode the nested values using `dbordereffect.CNPGNativeAuditCheckpoint` and `dbordereffect.CNPGNativeAuditBarrier`.

1. With ingress closed, the empty audit file openable and counters at baseline, POST `/internal/iori/v1/cnpg-native-audit-arm` with `{"version":1,"checkpoint":<checkpoint>}`. The checkpoint fields are `Epoch`, `DrainedAt`, `Metrics`, and `Discontinuity`. `Metrics` has `Events`, `SinkErrors` and `RejectedRequests` as process-lifetime totals. Count `apiserver_audit_event_total`, sum every series of `apiserver_audit_error_total`, and count `apiserver_audit_requests_rejected_total` for the enrolled process. Open ingress only after HTTP 204.
2. Poll `/internal/iori/v1/cnpg-native-audit-challenge` with `{"version":1}` within the allowed request budget. HTTP 204 means there is no new challenge. HTTP 200 supplies `version`, `exchangeId`, `challenge`, `epoch` and `deadline`. The operator should use one worker for this process and serialize all actions touching the fence.
3. Validate the assigned epoch, close every scoped ingress path, and drain all relevant handlers through both synchronous sinks, including handlers whose callers timed out. While the fence is closed, read the full process metrics and check continuous file, sink and process identity. Mark any continuity fault with `Discontinuity: true`. POST `/internal/iori/v1/cnpg-native-audit-barrier` with `{"version":1,"exchangeId":"<exchangeId>","barrier":<barrier>}`. `barrier` is the fresh checkpoint followed by `Challenge` from the offer. Supply a `DrainedAt` obtained after the offer and maintain a common clock between authority and controller. Use the offered deadline for the exchange and allow time within it for verification.
4. Hold the fence through verification and signing. HTTP 204 acknowledges a verified barrier. On a failed or lost exchange, keep the fence until the owner can independently establish the verification has ended and the process can safely resume. For a lost offer or expired reader, the next read obtains a new exchange ID.

The assignment reader uses `POST /internal/iori/v1/cnpg-native-audit-cut` with its existing v1 CREATE query. A successful reply includes the same full query, the signed times, prefix size and SHA-256, and the Ed25519 signature. The reader independently verifies the signature and the read-only prefix. The authority allows one lifecycle exchange at a time for this process. Requests and replies on the read and lifecycle ports have an 8 KiB limit. Select the configured budget, at most 30 seconds, to accommodate fencing, drain and verification within the assignment client's deadline.

## Writer guard and remaining installation work

`CollectCNPGWriterGuardLease` also needs a separately enrolled `ReadCNPGWriterGuardAuditCut`. Its probe cut is available from `CNPGNativeAuditVerifiedPrefix.WriterGuardCut`, with `CNPGWriterGuardAuditCutProofBody` and the exact probe target, request URI, timing window and challenge. Its coverage must reach `FinishedAt` plus the clock-skew allowance. It needs a dedicated authorized exchange for those probes, a separately provisioned key as required by the collector, and the existing independent `ReadFence` evidence. The assignment CREATE listener serves the assignment wire contract only.

The opt-in [Kind enrollment](kind-audit-webhook/README.md) wires the three TLS listeners and the read-only original audit stream through the CNPG namespace chart. The control-plane owner must still supply the verified enrollment and execute the real ingress fence, drain, metrics and continuity checks. Installed verification must demonstrate those properties on the pinned API server before enabling the assignment audit reader or relying on writer-guard lease collection.
