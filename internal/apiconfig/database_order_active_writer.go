// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"sync"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// One slot follows the installation admission's one active writer. A caller
// that only receives resolve cannot publish or change the active writer.
type activeDatabaseWriterSessions struct {
	installationID string
	mu             sync.Mutex
	current        *activeDatabaseWriterSession
}

type activeDatabaseWriterSession struct {
	profile  dborderbridge.NativeDatabaseProviderProfileSession
	lifetime context.Context
	cancel   context.CancelFunc
	until    time.Time
	reads    sync.WaitGroup
}

type activeDatabaseWriterRegistration struct {
	sessions      *activeDatabaseWriterSessions
	probe         dborderbridge.NativeDatabaseProviderProbeConfig
	vaultAudience string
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
	session, err := owner.ProviderProfileSession(config, r.probe, r.vaultAudience)
	if err != nil {
		return nil, err
	}
	return r.sessions.register(ctx, session)
}

func (s *activeDatabaseWriterSessions) register(ctx context.Context, profile dborderbridge.NativeDatabaseProviderProfileSession) (func(), error) {
	if s == nil || ctx == nil || !validDatabaseMetadataScope(profile.Scope) || !jwsv1.ValidID(profile.TargetID) ||
		!spec.ValidComponentID(profile.ComponentID) || !jwsv1.ValidID(profile.ClusterID) || profile.VaultAudience == "" ||
		!jwsv1.ValidJTI(profile.ProviderNamespaceUID) || profile.Vault.Validate() != nil ||
		profile.ReadTarget == nil || profile.ConfirmWriter == nil || profile.ReadProvider == nil {
		return nil, dborderowner.ErrInvalid
	}
	if profile.Scope.InstallationID != s.installationID {
		return nil, dborderowner.ErrDenied
	}
	until, bounded := ctx.Deadline()
	if !bounded {
		return nil, dborderowner.ErrInvalid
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
	entry := &activeDatabaseWriterSession{profile: profile, lifetime: lifetime, cancel: cancel, until: until}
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
	var none dborderbridge.NativeDatabaseProviderProfileSession
	if s == nil || ctx == nil || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
	}
	if !validDatabaseMetadataScope(scope) || scope.InstallationID != s.installationID {
		return none, dborderowner.ErrDenied
	}
	s.mu.Lock()
	entry := s.current
	s.mu.Unlock()
	if entry == nil || entry.profile.Scope != scope {
		return none, dborderowner.ErrNotFound
	}
	if !entry.active() || ctx.Err() != nil {
		return none, dborderowner.ErrUnavailable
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
