# External database order bridge

The bridge reads one configured Environment through the existing private controller `GetTarget`. The exact controller credential is bound to the installation and Account. The bridge verifies an `active` and `usable` target, its canonical inventory digest, and the saved declaration. `Discover` returns candidates. A candidate requires an independent decision from `AdmissionAuthority` before the registry accepts it. For the first acceptance the bridge checks that the source scope, generation, revision and digests still match after it receives the signed decision. The registry verifies the signature, freshness, and exact stable decision through its installed verifier.

## Admission modes

`NewAdmittedOrderCoordinator` explicitly selects durable order admission. The deployment authorizes its database owner to complete an accepted immutable order. The controller provides the declaration, and the external effect authority grants each physical operation. An assignment or revision can advance without changing the original recorded order admission. Reconciliation still starts with a current view containing the same order. The database owner must reject stale, revoked, or conflicting physical permits at the write boundary.

Installations that require the current controller assignment itself to remain effective through each physical write need a database effect fence coupled to assignment transitions. In that mode an old generation's commands must close or resolve before the new generation can open. A closing `GetTarget` read establishes what the bridge observed. Serialization with actual Kubernetes and Vault writes belongs to the fence. This package implements only the durable order admission model.

## Physical authorities and retries

`EffectAuthority` owns reconciliation against the exact accepted order and scope. It obtains a provider permit before any Kubernetes or Vault write, verifies it at the write boundary, and independently observes the resulting resource UIDs and binding. On lost responses it resolves existing effects through the original operation and authoritative reads. A matching Kubernetes name or coincidentally equal Vault values requires corroborating ownership evidence before adoption.

The registry checks the independently verifiable resource proof before pinning UIDs. The binding request uses those exact pinned UIDs and the initial logical ID, Vault path, and physical version `1` from `ExpectedBinding`. The provider verifies PostgreSQL and the actual CAS0 creation or its proven prior result at that version. The registry separately verifies the publication proof. An uncertain result stops the current pass. A later pass recovers confirmed registry stages before it selects an effect. A published registry record remains historical attachment metadata. Current availability and authorization for attachment are checked independently by the installed owners.
