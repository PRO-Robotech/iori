// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"errors"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// CheckDatabaseRegistration compares the native Kaname child and its full
// parent chain with the version issued to the caller at registration.
type CheckDatabaseRegistration func(context.Context, store.Address, string, time.Time) (bool, error)

// DatabaseSubjectCheck must read current IAM authority at higher consistency.
type DatabaseSubjectCheck func(context.Context, string, string, string) (bool, error)

// DatabaseProviderProbe checks the live, scoped writer, CNPG and OpenBao
// enrollment. A zero expiry without an error means no such offer is active.
type DatabaseProviderProbe func(context.Context, Scope, string) (time.Time, error)

type RegisteredDatabaseConfig struct {
	DeclarationPeers []referencemeta.DatabaseOwnerPeer
	Registration     CheckDatabaseRegistration
	CheckSubject     DatabaseSubjectCheck
	Probe            DatabaseProviderProbe
	MetadataOptions  MetadataOptions
}

// RegisteredMetadata composes a single Environment's authenticated offer,
// declaration and workload paths. Only native registration versions can
// select an initial publication. OpenBao sees the unmodified registry row.
func (r *MetadataReader) RegisteredMetadata(cfg RegisteredDatabaseConfig, workload ApproveDatabaseWorkload,
	observe ObserveDatabaseBinding) (*MetadataAuthority, referencemeta.DatabaseOfferAuthority, error) {
	if r == nil || r.store == nil || cfg.Registration == nil || cfg.Probe == nil || workload == nil {
		return nil, nil, ErrInvalid
	}
	policy, err := newDatabaseDeclarationIAM(DatabaseDeclarationIAMConfig{Scope: r.store.config.Scope, Peers: cfg.DeclarationPeers, CheckSubject: cfg.CheckSubject}, true)
	if err != nil {
		return nil, nil, err
	}
	a, err := r.Metadata(policy, workload, observe, cfg.MetadataOptions)
	if err != nil {
		return nil, nil, err
	}
	a.registered, a.checkSubject = cfg.Registration, cfg.CheckSubject
	probe := withMetadataOfferReadiness(r.ConfirmReadiness, cfg.Probe)
	return a, &databaseOffers{policy: policy, probe: probe}, nil
}

func withMetadataOfferReadiness(confirm func(context.Context) error, probe DatabaseProviderProbe) DatabaseProviderProbe {
	return func(ctx context.Context, scope Scope, class string) (time.Time, error) {
		if err := confirm(ctx); err != nil || ctx.Err() != nil {
			return time.Time{}, ErrUnavailable
		}
		return probe(ctx, scope, class)
	}
}

type databaseOffers struct {
	policy      *DatabaseDeclarationIAM
	probe       DatabaseProviderProbe
	environment func(context.Context, store.Address, time.Time) (bool, error)
}

const databaseOfferWindow = 3 * time.Second

func (o *databaseOffers) CheckDatabaseOffer(ctx context.Context, q referencemeta.DatabaseOfferCheck) (referencemeta.DatabaseOfferObservation, error) {
	var result referencemeta.DatabaseOfferObservation
	if o == nil || o.policy == nil || o.probe == nil || ctx == nil || ctx.Err() != nil {
		return result, ErrUnavailable
	}
	p := o.policy
	_, peer := p.peers[q.Peer]
	if !p.registered || p.checkSubject == nil || !peer || q.InstallationID != p.scope.InstallationID || q.Address != p.scope.Address ||
		!validDatabaseDeclarationActor(q.Actor) || (q.RPC != ioriv1.EnvironmentService_ValidateSpec_FullMethodName && q.RPC != ioriv1.EnvironmentService_ReplaceSpec_FullMethodName) {
		return result, ErrUnavailable
	}
	if q.Class != spec.DatabaseClassPostgresSmall || (q.Actor.AccountID != "" && q.Actor.AccountID != q.Address.AccountID) {
		return result, nil
	}
	if !time.Now().Before(q.Actor.ExpiresAt) {
		return result, access.ErrUnauthenticated
	}
	ctx, cancel := context.WithDeadline(ctx, earliestDatabaseOfferExpiry(q.Actor.ExpiresAt, time.Now().Add(databaseOfferWindow)))
	defer cancel()
	until, _ := ctx.Deadline()
	if allowed, err := o.checkRights(ctx, q); err != nil || !allowed {
		return result, err
	}
	expiry, err := o.probe(ctx, p.scope, q.Class)
	if err != nil || ctx.Err() != nil {
		return result, ErrUnavailable
	}
	if expiry.IsZero() {
		return result, nil
	}
	until = earliestDatabaseOfferExpiry(until, expiry)
	if !time.Now().Before(until) {
		return result, ErrUnavailable
	}
	closing, stop := context.WithDeadline(ctx, until)
	defer stop()
	if allowed, err := o.checkRights(closing, q); err != nil || !allowed {
		return result, err
	}
	if !time.Now().Before(until) || closing.Err() != nil {
		return result, ErrUnavailable
	}
	return referencemeta.DatabaseOfferObservation{Available: true, ExpiresAt: until.UTC()}, nil
}

func earliestDatabaseOfferExpiry(authority, observation time.Time) time.Time {
	if observation.Before(authority) {
		return observation
	}
	return authority
}

func (o *databaseOffers) checkRights(ctx context.Context, q referencemeta.DatabaseOfferCheck) (bool, error) {
	actor := q.Actor
	if o.environment != nil {
		confirmed, err := o.environment(ctx, q.Address, q.EnvironmentVersion)
		if err != nil || ctx.Err() != nil {
			return false, ErrUnavailable
		}
		if !confirmed {
			return false, nil
		}
	}
	object := "iori_environment:" + o.policy.scope.Address.EnvironmentID
	for _, relation := range []string{"v_writespec", "v_requestdatabase"} {
		allowed, err := o.policy.checkSubject(ctx, actor.SubjectID, object, relation)
		switch {
		case errors.Is(err, access.ErrUnauthenticated), !time.Now().Before(actor.ExpiresAt):
			return false, access.ErrUnauthenticated
		case err != nil || ctx.Err() != nil:
			return false, ErrUnavailable
		case !allowed:
			return false, nil
		}
	}
	return true, nil
}

// CheckDatabaseUse asks once per distinct object in this decision. No
// result survives the request. Conflicting versions for one source are
// rejected before the first IAM call.
func CheckDatabaseUse(ctx context.Context, check DatabaseSubjectCheck, account string, selectors []referencemeta.DatabaseWorkloadSelector) (bool, error) {
	if ctx == nil || ctx.Err() != nil || check == nil || !ids.IsValid(account, "sva") || len(selectors) == 0 || len(selectors) > 32 {
		return false, ErrUnavailable
	}
	versions := make(map[string]string)
	slots := make(map[string]bool)
	var sources []string
	for _, s := range selectors {
		_, valid := databaseidentity.RegistrationTime(s.Version)
		if !databaseidentity.ValidSourceID(s.SourceID) || !valid || (s.Key != "ca" && s.Key != "dsn") || !databaseDeclarationEnvName.MatchString(s.Slot) || slots[s.Slot] {
			return false, nil
		}
		slots[s.Slot] = true
		if version, found := versions[s.SourceID]; found {
			if version != s.Version {
				return false, nil
			}
			continue
		}
		sources = append(sources, s.SourceID)
		versions[s.SourceID] = s.Version
	}
	if len(sources) > spec.MaxDatabaseRequests {
		return false, nil
	}
	for _, source := range sources {
		allowed, err := check(ctx, "service_account:"+account, "iori_database:"+source, "v_usedatabase")
		if err != nil || ctx.Err() != nil {
			return false, ErrUnavailable
		}
		if !allowed {
			return false, nil
		}
	}
	return true, nil
}

func (a *MetadataAuthority) checkRegistration(ctx context.Context, source, version string) (bool, error) {
	stamp, ok := databaseidentity.RegistrationTime(version)
	if !ok || !databaseidentity.ValidSourceID(source) {
		return false, nil
	}
	matched, err := a.registered(ctx, a.scope.Address, source, stamp)
	if err != nil || ctx.Err() != nil {
		return false, ErrUnavailable
	}
	return matched, nil
}

func (a *MetadataAuthority) closeRegistration(ctx context.Context, checked map[[2]string]bool, source, version string) (bool, error) {
	key := [2]string{source, version}
	if current, ok := checked[key]; ok {
		return current, nil
	}
	current, err := a.checkRegistration(ctx, source, version)
	if err == nil {
		checked[key] = current
	}
	return current, err
}

func registeredSource(key Key, source string) bool {
	a := key.Scope.Address
	return source == databaseidentity.SourceID(key.Scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, key.RequestID)
}
