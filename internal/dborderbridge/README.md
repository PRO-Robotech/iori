# External database order bridge

The bridge reads one configured Environment through the existing private controller `GetTarget`. The exact controller credential is bound to the installation and Account. The bridge verifies an `active` and `usable` target, its canonical inventory digest, and the saved declaration. `Discover` returns candidates. A candidate requires an independent decision from `AdmissionAuthority` before the registry accepts it. For the first acceptance the bridge checks that the source scope, generation, revision and digests still match after it receives the signed decision. The registry verifies the signature, freshness, and exact stable decision through its installed verifier.

## Admission modes

`NewAdmittedOrderCoordinator` explicitly selects durable order admission. The deployment authorizes its database owner to complete an accepted immutable order. The controller provides the declaration, and the external effect authority grants each physical operation. An assignment or revision can advance without changing the original recorded order admission. Reconciliation still starts with a current view containing the same order. The database owner must reject stale, revoked, or conflicting physical permits at the write boundary.

Installations that require the current controller assignment itself to remain effective through each physical write need a database effect fence coupled to assignment transitions. In that mode an old generation's commands must close or resolve before the new generation can open. A closing `GetTarget` read establishes what the bridge observed. Serialization with actual Kubernetes and Vault writes belongs to the fence. This package implements only the durable order admission model.

## Native write-side composition

`OpenNativeOwner` opens the external registry under the enrolled writer login and attaches the independent WAL authority. It builds the native CNPG admission handler and both reconcilers around one effect fence. It checks that CNPG uses the same Environment and namespace lifetime as the resource registry. The OpenBao broker, original-token issuer, local enrollment reader, and active-source read-back agree on the installed audit source and pinned server key. The separate database metadata listener uses `OpenMetadataReader` and a distinct login.

The deployment supplies the verified controller target client, order admission, frozen provider plan, Kubernetes audit and read-back authorities, OpenBao credential and audit authorities, and the isolated signing roles. Install the CNPG validating webhook on a listener with the enrolled kube-apiserver mTLS trust. Feed only the publication metadata from the registry into the approved workload-plan flow.

## Physical authorities and retries

`NewNativeEffectAuthority` joins the provider's CNPG reconciler and OpenBao binding reconciler to the coordinator. The binding reconciler receives the exact registry destination. The publication signer receives the pinned Kubernetes resources and the independent, WAL-confirmed OpenBao write observation for the same order. `EffectRegistry.Publish` separately checks all five applied effects and the installed plan under the order lock before exposing the binding.

`EffectAuthority` owns reconciliation against the exact accepted order and scope. It obtains a provider permit before any Kubernetes or Vault write, verifies it at the write boundary, and independently observes the resulting resource UIDs and binding. On lost responses it resolves existing effects through the original operation and authoritative reads. A matching Kubernetes name or coincidentally equal Vault values requires corroborating ownership evidence before adoption.

The registry checks the independently verifiable resource proof before pinning UIDs. The binding request uses those exact pinned UIDs and the initial logical ID, Vault path, and physical version `1` from `ExpectedBinding`. The provider verifies PostgreSQL and the actual CAS0 creation or its proven prior result at that version. The registry separately verifies the publication proof. An uncertain result stops the current pass. A later pass recovers confirmed registry stages before it selects an effect. A published registry record remains historical attachment metadata. Current availability and authorization for attachment are checked independently by the installed owners.
