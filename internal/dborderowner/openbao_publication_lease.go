// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// OpenBaoDatabaseMetadataRoleName is separate from both the initial write
// role and the data reader. It is immutable within an Environment generation.
func OpenBaoDatabaseMetadataRoleName(scope Scope, generation, sourceID string) (string, error) {
	namespace := scope.openBaoNamespace()
	if !scope.valid() || namespace == "" || !jwsv1.ValidJTI(generation) || !databaseidentity.ValidSourceID(sourceID) {
		return "", ErrInvalid
	}
	input := strings.Join([]string{"iori/database/openbao/metadata-role/v1", namespace, generation, sourceID}, "\x00")
	digest := sha256.Sum256([]byte(input))
	return "iori-db-meta-" + hex.EncodeToString(digest[:]), nil
}

// ActivateDatabasePublication atomically enrolls both halves of a new
// publication. Concurrent retries can only reassert the identical pair.
// A legacy fixed generation cannot be extended using this method.
func (m *OpenBaoBindingLeaseManager) ActivateDatabasePublication(ctx context.Context, owner *MetadataReader, key Key,
	signer string, metadata OpenBaoBindingFenceRequest, data OpenBaoDatabaseDataFenceRequest,
	guards ...OpenBaoPublicationActivationGuard,
) error {
	if len(guards) == 0 {
		return m.activateDatabaseData(ctx, owner, key, signer, &metadata, data, nil)
	}
	guard := guards[0]
	if len(guards) != 1 || ctx == nil || guard.Confirm == nil || guard.Publication.Key != key ||
		!workloaddelivery.ValidMaterialDigest(guard.Publication.SourceDigest) || guard.WALGeneration == 0 ||
		!validTime(guard.ValidUntil) {
		return ErrInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, guard.ValidUntil)
	defer cancel()
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	return m.activateDatabaseData(ctx, owner, key, signer, &metadata, data, &guard)
}

// OpenBaoPublicationActivationGuard pins the immutable order and WAL generation
// observed by the active writer. Confirm rechecks the same writer session and
// provider and returns their current deadline. It reads independently of the
// manager transaction and must honor cancellation.
type OpenBaoPublicationActivationGuard struct {
	Publication   Publication
	WALGeneration uint64
	ValidUntil    time.Time
	Confirm       func(context.Context) (time.Time, error)
}

func (g OpenBaoPublicationActivationGuard) confirm(ctx context.Context) (time.Time, error) {
	until, err := g.Confirm(ctx)
	if err != nil || ctx.Err() != nil || !validTime(until) || !time.Now().Before(until) {
		return time.Time{}, ErrUnavailable
	}
	return until, nil
}

func activateConfirmedOpenBaoPublication(ctx context.Context, manager *Store, approval store.WALApproval,
	guard OpenBaoPublicationActivationGuard, apply func(context.Context, pgx.Tx) (bool, error),
) (bool, error) {
	before, err := guard.confirm(ctx)
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithDeadline(ctx, before)
	defer cancel()
	registry := *manager
	registry.wal = openBaoPublicationWAL{WALAuthority: registry.wal, approval: approval}
	var expiry *time.Timer
	defer func() {
		if expiry != nil {
			expiry.Stop()
		}
	}()
	accepted, err := transact(ctx, &registry, pgx.ReadWrite, func(tx pgx.Tx) (bool, error) {
		accepted, err := apply(ctx, tx)
		if err != nil || !accepted {
			return accepted, err
		}
		// SQL may have waited for the generation lock. Recheck under
		// that lock while the pair is still invisible to other sessions.
		current, err := guard.confirm(ctx)
		if err != nil {
			return false, err
		}
		deadline, _ := ctx.Deadline()
		if current.Before(deadline) {
			deadline = current
			expiry = time.AfterFunc(time.Until(deadline), cancel)
		}
		var live bool
		if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp() < $1::timestamptz`, deadline.UTC()).Scan(&live); err != nil ||
			!live || !time.Now().Before(deadline) {
			return false, ErrUnavailable
		}
		return true, nil
	})
	if err != nil || !accepted {
		return accepted, err
	}
	// COMMIT and WAL confirmation may outlast the writer session. Return
	// an unavailable result if the caller must recover by exact replay.
	_, err = guard.confirm(ctx)
	return err == nil, err
}

// The reader and manager must serve the same primary, standby and approval
// epoch. The manager still opens and confirms against its live WAL authority.
type openBaoPublicationWAL struct {
	store.WALAuthority
	approval store.WALApproval
}

func (w openBaoPublicationWAL) Open(ctx context.Context, primary store.Primary) (store.WALApproval, error) {
	if primary != w.approval.Primary || w.approval.Generation == 0 || w.approval.Standby == "" {
		return store.WALApproval{}, ErrUnavailable
	}
	current, err := w.WALAuthority.Open(ctx, primary)
	if err != nil || current != w.approval {
		return store.WALApproval{}, ErrUnavailable
	}
	return current, nil
}

type openBaoPublicationLease struct {
	provider [sha256.Size]byte
	metadata openBaoLeaseBinding
}

// ValidateOpenBaoPublicationPins checks the public pair's exact shape before
// recording an activation intent. The writer still verifies live authority.
func ValidateOpenBaoPublicationPins(key Key, metadata OpenBaoBindingFenceRequest, data OpenBaoDatabaseDataFenceRequest) error {
	a := key.Scope.Address
	source := databaseidentity.SourceID(key.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, key.RequestID)
	if source == "" || data.Pin.Scope != key.Scope || data.Pin.Enrollment.SourceID != source || data.Challenge != ([sha256.Size]byte{}) ||
		!data.Pin.Enrollment.PolicyExpiresAt.IsZero() || data.Pin.Enrollment.TokenTTL != OpenBaoDatabaseDataMaxTokenTTL {
		return ErrDenied
	}
	if _, err := sealOpenBaoPublicationLease(metadata, data.Pin); err != nil {
		return err
	}
	_, err := sealOpenBaoDatabaseDataLeasePin(data.Pin)
	return err
}

func sealOpenBaoPublicationLease(metadata OpenBaoBindingFenceRequest, data OpenBaoDatabaseDataFencePin) (openBaoPublicationLease, error) {
	var none openBaoPublicationLease
	expected := data.Enrollment.Enrollment
	role, err := OpenBaoDatabaseMetadataRoleName(data.Scope, expected.Generation, data.Enrollment.SourceID)
	relative, underMount := strings.CutPrefix(data.Path, data.Vault.KVMount+"/data/")
	prefix, exact := strings.CutSuffix(relative, "/"+data.Enrollment.SourceID)
	entry := metadata.Enrollment.Enrollment
	read := OpenBaoBindingRead{Scope: data.Scope, Vault: data.Vault, Path: data.Vault.KVMount + "/subkeys/" + relative, Version: openBaoDatabaseDataVersion}
	if err != nil || !underMount || !exact || prefix == "" || metadata.Challenge != ([sha256.Size]byte{}) ||
		metadata.ServerSPKISHA256 != data.ServerSPKISHA256 || metadata.Generation != expected.Generation ||
		metadata.MountAccessor != expected.MountAccessor || metadata.NamespaceID != expected.NamespaceID ||
		metadata.Enrollment.PolicyVersion != 1 || !metadata.Enrollment.PolicyExpiresAt.IsZero() ||
		metadata.Enrollment.TokenExplicitMaxTTL != OpenBaoScopedBindingMetadataTokenTTL ||
		entry.Read != read || entry.Role != role || entry.Policy != role {
		return none, ErrDenied
	}
	sealed, err := leaseBinding(metadata)
	if err != nil {
		return none, err
	}
	bound, err := json.Marshal(struct {
		Scope      Scope
		Vault      vaultkv.Endpoint
		Prefix     string
		Enrollment databaseidentity.OpenBaoEnrollment
		Server     [sha256.Size]byte
	}{data.Scope, data.Vault, prefix, expected, data.ServerSPKISHA256})
	if err != nil {
		return none, ErrInvalid
	}
	return openBaoPublicationLease{provider: sha256.Sum256(append([]byte("iori/database/openbao/publication-scope/v1\x00"), bound...)), metadata: sealed}, nil
}
