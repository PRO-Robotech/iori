// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// OpenBaoDatabaseDataLeaseOwner reads and signs data enrollments for one
// installed database order owner using the existing signer-only login.
type OpenBaoDatabaseDataLeaseOwner struct {
	signer *OpenBaoBindingLeaseSigner
	scope  Scope
}

// DatabaseData binds the lease ports to the authenticated owner's installed
// scope. The caller must obtain owner from its trusted configuration.
func (s *OpenBaoBindingLeaseSigner) DatabaseData(owner Scope) (*OpenBaoDatabaseDataLeaseOwner, error) {
	if s == nil || s.registry == nil || len(s.key) != ed25519.PrivateKeySize || !owner.valid() {
		return nil, ErrInvalid
	}
	return &OpenBaoDatabaseDataLeaseOwner{signer: s, scope: owner}, nil
}

// ActivateDatabaseData seals one profile after the installer configures and
// verifies it. The scoped reader independently confirms the exact immutable
// publication. Metadata and data leases share the generation's drain deadline.
func (m *OpenBaoBindingLeaseManager) ActivateDatabaseData(ctx context.Context, owner *MetadataReader, key Key,
	signer string, request OpenBaoDatabaseDataFenceRequest,
) error {
	return m.activateDatabaseData(ctx, owner, key, signer, nil, request, nil)
}

func (m *OpenBaoBindingLeaseManager) activateDatabaseData(ctx context.Context, owner *MetadataReader, key Key,
	signer string, metadata *OpenBaoBindingFenceRequest, request OpenBaoDatabaseDataFenceRequest,
	guard *OpenBaoPublicationActivationGuard,
) error {
	if m == nil || m.registry == nil || owner == nil || owner.store == nil || ctx == nil ||
		!owner.store.config.EnvironmentScoped || !databaseidentity.ValidRequestID(key.RequestID) ||
		!leaseLoginName.MatchString(signer) || request.Challenge != ([sha256.Size]byte{}) {
		return ErrInvalid
	}
	pin := request.Pin
	if key.Scope != owner.store.config.Scope || pin.Scope != key.Scope {
		return ErrDenied
	}
	binding, err := sealOpenBaoDatabaseDataLeasePin(pin)
	if err != nil {
		return err
	}
	var pair openBaoPublicationLease
	if metadata != nil {
		pair, err = sealOpenBaoPublicationLease(*metadata, pin)
		if err != nil {
			return err
		}
	}
	var order Order
	var approval store.WALApproval
	if guard == nil {
		order, err = owner.store.Find(ctx, key)
	} else {
		order, approval, err = owner.store.readProviderOrder(ctx, key, publishedMetadata)
	}
	if err != nil {
		return err
	}
	publication := order.Publication
	if publication == nil || publication.Key != key || publication.Vault != pin.Vault ||
		publication.Binding.SourceID != pin.Enrollment.SourceID || publication.Binding.LogicalVersion != "initial" ||
		publication.Binding.Reference != (workloaddelivery.Reference{Path: pin.Path, Version: openBaoDatabaseDataVersion}) ||
		publication.Enrollment != pin.Enrollment.Enrollment {
		return ErrDenied
	}
	if guard != nil {
		if *publication != guard.Publication {
			return ErrDenied
		}
		if approval.Generation != guard.WALGeneration {
			return ErrUnavailable
		}
	}
	var expiry *time.Time
	if !pin.Enrollment.PolicyExpiresAt.IsZero() {
		// PostgreSQL represents timestamps with microsecond precision. Store
		// the earlier representable bound if the policy uses nanoseconds.
		bound := pin.Enrollment.PolicyExpiresAt.UTC().Truncate(time.Microsecond)
		expiry = &bound
	}
	publicationIdentity := sha256.Sum256([]byte("iori/database/openbao/data-publication/v1\x00" + publication.SourceDigest))
	role := sha256.Sum256([]byte("iori/database/openbao/role/v1\x00" + pin.Role))
	policy := sha256.Sum256([]byte("iori/database/openbao/policy/v1\x00" + pin.Role))
	apply := func(ctx context.Context, tx pgx.Tx) (bool, error) {
		if m.publicationOnly {
			if metadata == nil || guard == nil {
				return false, ErrDenied
			}
			if err := checkPublicationActivator(ctx, tx.Conn()); err != nil {
				return false, err
			}
		} else if err := checkOpenBaoDatabaseDataLeaseLogin(ctx, tx, true); err != nil {
			return false, err
		}
		var accepted bool
		if metadata != nil {
			const query = `SELECT iori_openbao_lease.activate_publication($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`
			err := tx.QueryRow(ctx, query, pin.Enrollment.Enrollment.Generation, signer, pair.provider[:],
				pair.metadata.enrollment[:], pair.metadata.role[:], pair.metadata.policy[:],
				binding.lookup[:], publicationIdentity[:], binding.digest[:], role[:], policy[:], binding.encoded, expiry).Scan(&accepted)
			return accepted, err
		}
		const query = `SELECT iori_openbao_lease.activate_data($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9)`
		err := tx.QueryRow(ctx, query, pin.Enrollment.Enrollment.Generation, signer, binding.lookup[:], publicationIdentity[:],
			binding.digest[:], role[:], policy[:], binding.encoded, expiry).Scan(&accepted)
		return accepted, err
	}
	var activated bool
	if guard == nil {
		activated, err = transact(ctx, m.registry, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) { return apply(ctx, tx) })
	} else {
		activated, err = activateConfirmedOpenBaoPublication(ctx, m.registry, approval, *guard, apply)
	}
	if err != nil {
		return err
	}
	if !activated {
		return ErrDenied
	}
	return nil
}

// ResolveEnrollment supplies the data issuer with current public profile
// coordinates. The issuer must independently authorize the workload and
// acquire and verify a signed lease before logging in to OpenBao.
func (o *OpenBaoDatabaseDataLeaseOwner) ResolveEnrollment(ctx context.Context, access OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataIssuerEnrollment, error) {
	var none OpenBaoDatabaseDataIssuerEnrollment
	if o == nil || o.signer == nil || ctx == nil || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	scope := access.Scope
	if o.scope != (Scope{InstallationID: scope.InstallationID, Address: store.Address{
		AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID,
	}}) {
		return none, ErrDenied
	}
	reference := workloaddelivery.Reference{Path: access.Path, Version: access.Version}
	lookup, err := openBaoDatabaseDataLeaseLookup(o.scope, access.Vault, reference, access.Selector.SourceID, access.Enrollment)
	if err != nil || !scope.Valid() {
		return none, ErrInvalid
	}
	entry, err := transact(ctx, o.signer.registry, pgx.ReadOnly, func(tx pgx.Tx) (OpenBaoDatabaseDataIssuerEnrollment, error) {
		if err := checkOpenBaoDatabaseDataLeaseLogin(ctx, tx, false); err != nil {
			return none, err
		}
		const query = `SELECT encoded_pin, pin_digest FROM iori_openbao_lease.read_data($1::text::uuid, $2)`
		var encoded []byte
		var storedDigest []byte
		if err := tx.QueryRow(ctx, query, access.Enrollment.Generation, lookup[:]).Scan(&encoded, &storedDigest); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return none, ErrNotFound
			}
			return none, err
		}
		var pin OpenBaoDatabaseDataFencePin
		if len(encoded) > maxOpenBaoMetadataBody || json.Unmarshal(encoded, &pin) != nil ||
			pin.Scope != o.scope || pin.Vault != access.Vault || pin.Path != access.Path || !pin.Enrollment.valid(access) {
			return none, ErrUnavailable
		}
		binding, err := sealOpenBaoDatabaseDataLeasePin(pin)
		if err != nil || binding.lookup != lookup || !bytes.Equal(binding.encoded, encoded) || !bytes.Equal(binding.digest[:], storedDigest) {
			return none, ErrUnavailable
		}
		return pin.Enrollment, nil
	})
	if err != nil {
		return none, err
	}
	if ctx.Err() != nil || !entry.valid(access) {
		return none, ErrUnavailable
	}
	return entry, nil
}

// Sign reserves the shared generation through the resulting lease deadline.
// It releases a signature only after the independent WAL confirmation.
func (o *OpenBaoDatabaseDataLeaseOwner) Sign(ctx context.Context, request OpenBaoDatabaseDataFenceRequest) (OpenBaoDatabaseDataSignedFenceLease, error) {
	var none OpenBaoDatabaseDataSignedFenceLease
	if o == nil || o.signer == nil || ctx == nil || ctx.Err() != nil {
		return none, ErrUnavailable
	}
	if request.Pin.Scope != o.scope {
		return none, ErrDenied
	}
	binding, err := sealOpenBaoDatabaseDataLeasePin(request.Pin)
	if err != nil || request.Challenge == ([sha256.Size]byte{}) {
		return none, ErrInvalid
	}
	lease, err := transact(ctx, o.signer.registry, pgx.ReadWrite, func(tx pgx.Tx) (OpenBaoDatabaseDataFenceLease, error) {
		result := OpenBaoDatabaseDataFenceLease{Request: request}
		if err := checkOpenBaoDatabaseDataLeaseLogin(ctx, tx, false); err != nil {
			return result, err
		}
		const query = `SELECT issued_at, valid_until FROM iori_openbao_lease.reserve_data($1::text::uuid, $2, $3, $4)`
		err := tx.QueryRow(ctx, query, request.Pin.Enrollment.Enrollment.Generation, binding.lookup[:], binding.digest[:],
			int32(maxOpenBaoBindingFenceLease/time.Second)).Scan(&result.IssuedAt, &result.ValidUntil)
		if errors.Is(err, pgx.ErrNoRows) {
			return result, ErrDenied
		}
		return result, err
	})
	if err != nil {
		return none, err
	}
	lease.IssuedAt, lease.ValidUntil = lease.IssuedAt.UTC(), lease.ValidUntil.UTC()
	expiry := request.Pin.Enrollment.PolicyExpiresAt
	now := time.Now()
	if ctx.Err() != nil || lease.IssuedAt.After(now) || !now.Before(lease.ValidUntil) || !lease.IssuedAt.Before(lease.ValidUntil) ||
		lease.ValidUntil.After(lease.IssuedAt.Add(maxOpenBaoBindingFenceLease)) || (!expiry.IsZero() && lease.ValidUntil.After(expiry)) {
		return none, ErrUnavailable
	}
	body, err := OpenBaoDatabaseDataFenceProofBody(lease)
	if err != nil {
		return none, err
	}
	return OpenBaoDatabaseDataSignedFenceLease{Lease: lease, Signature: ed25519.Sign(o.signer.key, body)}, nil
}

type openBaoDatabaseDataSealedPin struct {
	lookup, digest [sha256.Size]byte
	encoded        []byte
}

func sealOpenBaoDatabaseDataLeasePin(pin OpenBaoDatabaseDataFencePin) (openBaoDatabaseDataSealedPin, error) {
	var none openBaoDatabaseDataSealedPin
	entry := pin.Enrollment
	access := OpenBaoDatabaseDataAccess{Selector: referencemeta.DatabaseWorkloadSelector{SourceID: entry.SourceID}, Enrollment: entry.Enrollment}
	role, err := OpenBaoDatabaseDataRoleName(entry.Enrollment.Generation, entry.SourceID)
	if err != nil || pin.Role != role || pin.ServerSPKISHA256 == ([sha256.Size]byte{}) || !entry.valid(access) {
		return none, ErrInvalid
	}
	ref := workloaddelivery.Reference{Path: pin.Path, Version: openBaoDatabaseDataVersion}
	lookup, err := openBaoDatabaseDataLeaseLookup(pin.Scope, pin.Vault, ref, entry.SourceID, entry.Enrollment)
	if err != nil {
		return none, err
	}
	pin.Enrollment.PolicyExpiresAt = entry.PolicyExpiresAt.UTC()
	encoded, err := json.Marshal(pin)
	if err != nil || len(encoded) > maxOpenBaoMetadataBody {
		return none, ErrInvalid
	}
	return openBaoDatabaseDataSealedPin{lookup: lookup, encoded: encoded,
		digest: sha256.Sum256(append([]byte("iori/database/openbao/data-enrollment/v1\x00"), encoded...)),
	}, nil
}

func openBaoDatabaseDataLeaseLookup(scope Scope, vault vaultkv.Endpoint, ref workloaddelivery.Reference, source string,
	enrollment databaseidentity.OpenBaoEnrollment,
) ([sha256.Size]byte, error) {
	var none [sha256.Size]byte
	origin, err := ioriclient.NormalizeOrigin(vault.Origin)
	mount := vault.KVMount + "/data/"
	relative, underMount := strings.CutPrefix(ref.Path, mount)
	prefix, withSource := strings.CutSuffix(relative, "/"+source)
	first, _, _ := strings.Cut(vault.KVMount, "/")
	if !scope.valid() || err != nil || origin != vault.Origin || vault.Validate() != nil || vault.AuthMode != vaultkv.AuthProtectedOAuth ||
		!validOpenBaoEnrollment(scope, vault, true, enrollment) || !databaseidentity.ValidSourceID(source) ||
		!underMount || !withSource || prefix == "" || first == "identity" || first == "cubbyhole" ||
		strings.Contains(vault.KVMount+"/", "/data/") || ref.Version != openBaoDatabaseDataVersion ||
		!(Config{Vault: vault}).validReference(ref) {
		return none, ErrInvalid
	}
	encoded, err := json.Marshal(struct {
		Scope      Scope
		Vault      vaultkv.Endpoint
		Reference  workloaddelivery.Reference
		SourceID   string
		Enrollment databaseidentity.OpenBaoEnrollment
	}{scope, vault, ref, source, enrollment})
	if err != nil {
		return none, ErrInvalid
	}
	return sha256.Sum256(append([]byte("iori/database/openbao/data-route/v1\x00"), encoded...)), nil
}

func checkOpenBaoDatabaseDataLeaseLogin(ctx context.Context, tx pgx.Tx, manager bool) error {
	const query = `SELECT current_user = session_user
		AND pg_catalog.pg_has_role(session_user, (CASE WHEN $1::boolean THEN 'iori_openbao_lease_manager' ELSE 'iori_openbao_lease_signer' END)::name, 'USAGE')
		AND pg_catalog.has_function_privilege(session_user, 'iori_openbao_lease.activate_data(uuid,name,bytea,bytea,bytea,bytea,bytea,bytea,timestamptz)', 'EXECUTE') = $1
		AND pg_catalog.has_function_privilege(session_user, 'iori_openbao_lease.activate_publication(uuid,name,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,timestamptz)', 'EXECUTE') = $1
		AND pg_catalog.has_function_privilege(session_user, 'iori_openbao_lease.read_data(uuid,bytea)', 'EXECUTE') = (NOT $1)
		AND pg_catalog.has_function_privilege(session_user, 'iori_openbao_lease.reserve_data(uuid,bytea,bytea,integer)', 'EXECUTE') = (NOT $1)
		AND NOT EXISTS (SELECT FROM pg_catalog.pg_roles r WHERE pg_catalog.pg_has_role(session_user, r.oid, 'MEMBER')
			AND (CASE WHEN $1 THEN r.rolname IN ('iori_db_order_runtime', 'iori_db_order_metadata', 'iori_db_order_effect_runtime')
				OR pg_catalog.has_function_privilege(r.oid, 'iori_openbao_lease.read_data(uuid,bytea)', 'EXECUTE')
				OR pg_catalog.has_function_privilege(r.oid, 'iori_openbao_lease.reserve_data(uuid,bytea,bytea,integer)', 'EXECUTE')
			ELSE pg_catalog.has_function_privilege(r.oid, 'iori_openbao_lease.activate_data(uuid,name,bytea,bytea,bytea,bytea,bytea,bytea,timestamptz)', 'EXECUTE')
				OR pg_catalog.has_function_privilege(r.oid, 'iori_openbao_lease.activate_publication(uuid,name,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,timestamptz)', 'EXECUTE') END))`
	var allowed bool
	if err := tx.QueryRow(ctx, query, manager).Scan(&allowed); err != nil || !allowed {
		return ErrUnavailable
	}
	return nil
}
