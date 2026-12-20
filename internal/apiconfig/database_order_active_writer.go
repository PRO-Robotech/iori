// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// One slot follows the installation admission's one active writer. A caller
// that only receives resolve cannot publish or change the active writer.
type activeDatabaseWriterSessions struct {
	installationID   string
	activation       *assignmentDatabasePublicationActivation
	activationClient func(context.Context) (kindidentity.DatabasePublicationActivationPull, kindidentity.DatabasePublicationActivationComplete, error)
	enrollments      *databaseEnrollmentDirectory
	mu               sync.Mutex
	current          *activeDatabaseWriterSession
}

type readInitialDatabaseOrder func(context.Context, dborderowner.Key) (dborderbridge.NativeInitialBindingObservation, error)

type activeDatabaseWriterSession struct {
	readStatus      dborderstatus.Reader
	migration       scopedMigrationDatabaseReads
	readInitial     readInitialDatabaseOrder
	profile         dborderbridge.NativeDatabaseProviderProfileSession
	readPublication func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error)
	activate        activateScopedDatabasePublication
	publicationID   string
	lifetime        context.Context
	cancel          context.CancelFunc
	until           time.Time
	reads           sync.WaitGroup
}

type activeDatabaseWriterRegistration struct {
	sessions      *activeDatabaseWriterSessions
	probe         dborderbridge.NativeDatabaseProviderProbeConfig
	vaultAudience string
	publication   bool
	status        bool
	migration     *assignmentCNPGMigrationDatabaseAuthority
	enrollment    dborderowner.ScopeEnrollment
}

func newActiveDatabaseWriterSessions(installationID string) (*activeDatabaseWriterSessions, error) {
	if !jwsv1.ValidID(installationID) {
		return nil, dborderowner.ErrInvalid
	}
	return &activeDatabaseWriterSessions{installationID: installationID}, nil
}

func (r *activeDatabaseWriterRegistration) register(ctx context.Context, owner *dborderbridge.NativeOwner,
	config dborderbridge.NativeOwnerConfig,
) (func(), error) {
	if r.publication {
		authority, err := owner.PublicationAuthority(config, r.probe, r.vaultAudience)
		if err != nil {
			return nil, err
		}
		var activate activateScopedDatabasePublication
		if r.sessions.activation != nil {
			activate, err = r.sessions.activation.bind(config, r.enrollment)
			if err != nil {
				return nil, err
			}
		}
		var status dborderstatus.Reader
		if r.status {
			status, err = owner.DatabaseOrderStatusReader(config, r.probe, r.vaultAudience)
			if err != nil {
				return nil, err
			}
		}
		if r.migration == nil || !config.CNPG.Plan.Profile.MigrationBootstrap {
			return r.sessions.registerOwner(ctx, authority.ProviderProfile(), authority.Read, authority.ReadInitialBinding, activate, status)
		}
		migration, closeMigration, err := r.migration.open(owner, config, r.probe, r.vaultAudience)
		if err != nil {
			return nil, err
		}
		unregister, err := r.sessions.registerWithMigration(ctx, authority.ProviderProfile(),
			authority.Read, authority.ReadInitialBinding, activate, status, migration)
		if err != nil {
			closeMigration()
			return nil, err
		}
		return sync.OnceFunc(func() {
			unregister()
			closeMigration()
		}), nil
	}
	if r.status {
		return nil, dborderowner.ErrDenied
	}
	session, err := owner.ProviderProfileSession(config, r.probe, r.vaultAudience)
	if err != nil {
		return nil, err
	}
	return r.sessions.register(ctx, session)
}

func (s *activeDatabaseWriterSessions) register(ctx context.Context, profile dborderbridge.NativeDatabaseProviderProfileSession) (func(), error) {
	return s.registerWithPublication(ctx, profile, nil)
}

func (s *activeDatabaseWriterSessions) registerWithPublication(ctx context.Context, profile dborderbridge.NativeDatabaseProviderProfileSession,
	readPublication func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error),
) (func(), error) {
	return s.registerWriter(ctx, profile, readPublication, nil)
}

func (s *activeDatabaseWriterSessions) registerWriter(ctx context.Context, profile dborderbridge.NativeDatabaseProviderProfileSession,
	readPublication func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error), activate activateScopedDatabasePublication,
) (func(), error) {
	return s.registerOwner(ctx, profile, readPublication, nil, activate, nil)
}

func (s *activeDatabaseWriterSessions) registerOwner(ctx context.Context, profile dborderbridge.NativeDatabaseProviderProfileSession,
	readPublication func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error),
	readInitial readInitialDatabaseOrder, activate activateScopedDatabasePublication, status dborderstatus.Reader,
) (func(), error) {
	return s.registerWithMigration(ctx, profile, readPublication, readInitial, activate, status, scopedMigrationDatabaseReads{})
}

func (s *activeDatabaseWriterSessions) registerWithMigration(ctx context.Context, profile dborderbridge.NativeDatabaseProviderProfileSession,
	readPublication func(context.Context, dborderowner.Key) (dborderbridge.NativePublicationObservation, error),
	readInitial readInitialDatabaseOrder, activate activateScopedDatabasePublication, status dborderstatus.Reader,
	migration scopedMigrationDatabaseReads,
) (func(), error) {
	if s == nil || ctx == nil || !validDatabaseMetadataScope(profile.Scope) || !jwsv1.ValidID(profile.TargetID) ||
		!spec.ValidComponentID(profile.ComponentID) || !jwsv1.ValidID(profile.ClusterID) || profile.VaultAudience == "" ||
		!jwsv1.ValidJTI(profile.ProviderNamespaceUID) || profile.Vault.Validate() != nil ||
		profile.ReadTarget == nil || profile.ConfirmWriter == nil || profile.ReadProvider == nil {
		return nil, dborderowner.ErrInvalid
	}
	if profile.Scope.InstallationID != s.installationID ||
		((activate != nil || readInitial != nil || status != nil || migration.order != nil || migration.preview != nil) && readPublication == nil) {
		return nil, dborderowner.ErrDenied
	}
	until, bounded := ctx.Deadline()
	if !bounded {
		return nil, dborderowner.ErrInvalid
	}
	var publicationID string
	if readPublication != nil {
		id, err := uuid.NewRandom()
		if err != nil {
			return nil, dborderowner.ErrUnavailable
		}
		publicationID = id.String()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil || !time.Now().Before(until) {
		return nil, dborderowner.ErrUnavailable
	}
	if s.current != nil {
		return nil, dborderowner.ErrConflict
	}
	lifetime, cancel := context.WithCancel(ctx)
	entry := &activeDatabaseWriterSession{profile: profile, readPublication: readPublication, readInitial: readInitial, activate: activate,
		readStatus: status, migration: migration, publicationID: publicationID,
		lifetime: lifetime, cancel: cancel, until: until}
	s.current = entry
	return sync.OnceFunc(func() {
		// Stop new reads under the same lock used to count in-flight reads.
		// Keep the slot reserved until those reads release the writer.
		s.mu.Lock()
		entry.cancel()
		s.mu.Unlock()
		entry.reads.Wait()
		s.mu.Lock()
		s.current = nil
		s.mu.Unlock()
	}), nil
}

func (s *activeDatabaseWriterSessions) resolve(ctx context.Context, scope dborderowner.Scope) (dborderbridge.NativeDatabaseProviderProfileSession, error) {
	entry, err := s.lookup(ctx, scope)
	if err != nil {
		return dborderbridge.NativeDatabaseProviderProfileSession{}, err
	}
	profile := entry.profile
	profile.ReadTarget = func(ctx context.Context, asked dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
		if asked != scope {
			return nil, dborderowner.ErrDenied
		}
		return readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (*ioriv1.ControllerTarget, error) {
			return entry.profile.ReadTarget(read, scope)
		})
	}
	profile.ConfirmWriter = func(ctx context.Context, asked dborderowner.Scope) error {
		if asked != scope {
			return dborderowner.ErrDenied
		}
		_, err := readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (struct{}, error) {
			return struct{}{}, entry.profile.ConfirmWriter(read, scope)
		})
		return err
	}
	profile.ReadProvider = func(ctx context.Context) (dborderbridge.NativeDatabaseProviderObservation, error) {
		return readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (dborderbridge.NativeDatabaseProviderObservation, error) {
			observation, err := entry.profile.ReadProvider(read)
			if entry.until.Before(observation.ValidUntil) {
				observation.ValidUntil = entry.until
			}
			return observation, err
		})
	}
	return profile, nil
}

func (s *activeDatabaseWriterSessions) lookup(ctx context.Context, scope dborderowner.Scope) (*activeDatabaseWriterSession, error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	if !validDatabaseMetadataScope(scope) || scope.InstallationID != s.installationID {
		return nil, dborderowner.ErrDenied
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.current
	if entry == nil || entry.profile.Scope != scope {
		return nil, dborderowner.ErrNotFound
	}
	if !entry.active() || ctx.Err() != nil {
		return nil, dborderowner.ErrUnavailable
	}
	return entry, nil
}

func (s *activeDatabaseWriterSessions) readPublication(ctx context.Context, key dborderowner.Key,
	respond func(context.Context, string, dborderbridge.NativePublicationObservation) error,
) error {
	return s.usePublication(ctx, key, func(read context.Context, entry *activeDatabaseWriterSession, fact dborderbridge.NativePublicationObservation) error {
		// Serialize committing the bounded response with withdrawing the slot.
		// The read stays counted until the response has been flushed.
		s.mu.Lock()
		defer s.mu.Unlock()
		if read.Err() != nil || !entry.active() || !time.Now().Before(fact.ValidUntil) {
			return dborderowner.ErrUnavailable
		}
		return respond(read, entry.publicationID, fact)
	})
}

// confirmPublication is the in-process view of the same authority used by the
// publication directory. Every call acquires the current writer lifetime anew.
func (s *activeDatabaseWriterSessions) confirmPublication(ctx context.Context, key dborderowner.Key) (kindidentity.BaoDatabaseDataPKIConfirmation, error) {
	started := time.Now()
	var result kindidentity.BaoDatabaseDataPKIConfirmation
	err := s.usePublication(ctx, key, func(_ context.Context, entry *activeDatabaseWriterSession, fact dborderbridge.NativePublicationObservation) error {
		var err error
		result, err = kindidentity.ConfirmObservedBaoDatabasePublication(key, entry.publicationID, fact, started)
		return err
	})
	if err != nil {
		return kindidentity.BaoDatabaseDataPKIConfirmation{}, err
	}
	if !time.Now().Before(result.Assignment.ValidUntil) {
		return kindidentity.BaoDatabaseDataPKIConfirmation{}, dborderowner.ErrUnavailable
	}
	return result, nil
}

func (s *activeDatabaseWriterSessions) activatePublication(ctx context.Context, receipt kindidentity.BaoDatabasePublicationReceipt,
	respond func(context.Context) error,
) error {
	if ctx == nil || respond == nil || !jwsv1.ValidJTI(receipt.Assignment.WriterSessionID) || receipt.Assignment.Scope != receipt.Key.Scope {
		return dborderowner.ErrInvalid
	}
	entry, err := s.lookup(ctx, receipt.Key.Scope)
	if err != nil {
		return err
	}
	if receipt.Assignment.WriterSessionID != entry.publicationID {
		return dborderowner.ErrDenied
	}
	if entry.activate == nil {
		return dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, receipt.Assignment.ValidUntil)
	defer cancel()
	_, err = readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (struct{}, error) {
		if err := entry.activate(read, receipt, s.confirmPublication); err != nil {
			return struct{}{}, err
		}
		// Hold the session lock only while sending the bounded reply. A
		// withdrawing writer can cancel any of the SQL and authority calls.
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.current != entry || !entry.active() || read.Err() != nil {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		return struct{}{}, respond(read)
	})
	return err
}

func (s *activeDatabaseWriterSessions) usePublication(ctx context.Context, key dborderowner.Key,
	use func(context.Context, *activeDatabaseWriterSession, dborderbridge.NativePublicationObservation) error,
) error {
	entry, err := s.lookup(ctx, key.Scope)
	if err != nil {
		return err
	}
	if entry.readPublication == nil {
		return dborderowner.ErrUnavailable
	}
	_, err = readActiveDatabaseWriter(ctx, s, entry, func(read context.Context) (struct{}, error) {
		fact, err := entry.readPublication(read, key)
		if err != nil {
			return struct{}{}, err
		}
		deadline, _ := read.Deadline()
		if deadline.Before(fact.ValidUntil) {
			fact.ValidUntil = deadline.UTC()
		}
		if read.Err() != nil || !time.Now().Before(fact.ValidUntil) {
			return struct{}{}, dborderowner.ErrUnavailable
		}
		return struct{}{}, use(read, entry, fact)
	})
	return err
}

func (s *activeDatabaseWriterSession) active() bool {
	return s.lifetime.Err() == nil && time.Now().Before(s.until)
}

func readActiveDatabaseWriter[T any](ctx context.Context, sessions *activeDatabaseWriterSessions, entry *activeDatabaseWriterSession,
	read func(context.Context) (T, error),
) (T, error) {
	var none T
	if ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	sessions.mu.Lock()
	if sessions.current != entry || !entry.active() {
		sessions.mu.Unlock()
		return none, dborderowner.ErrUnavailable
	}
	entry.reads.Add(1)
	sessions.mu.Unlock()
	defer entry.reads.Done()

	deadline := time.Now().Add(dborderowner.DatabaseProviderProbeLifetime)
	if entry.until.Before(deadline) {
		deadline = entry.until
	}
	bounded, cancel := context.WithDeadline(ctx, deadline)
	stop := context.AfterFunc(entry.lifetime, cancel)
	defer stop()
	defer cancel()
	if bounded.Err() != nil || !entry.active() {
		return none, dborderowner.ErrUnavailable
	}
	result, err := read(bounded)
	if bounded.Err() != nil || !entry.active() {
		return none, dborderowner.ErrUnavailable
	}
	if err != nil {
		return none, err
	}
	return result, nil
}
