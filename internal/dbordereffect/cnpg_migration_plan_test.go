// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobledger"
)

type cnpgMigrationFixture struct {
	verifier  *CNPGMigrationVerifier
	approval  CNPGMigrationApproval
	current   CNPGMigrationState
	key       ed25519.PrivateKey
	readError error
	reads     int
}

func newCNPGMigrationFixture(t *testing.T) *cnpgMigrationFixture {
	t.Helper()
	ns := fixtureTarget().NamespaceTarget
	scope := ns.Scope
	a := scope.Address
	now := time.Now().UTC().Truncate(time.Second)
	job := CNPGMigrationJob{
		Key: jobledger.Key{InstallationID: scope.InstallationID, Address: a, ComponentID: "migrate", RunKey: "migration.1"},
		Gate: jobledger.Gate{Scope: jobledger.Scope{InstallationID: scope.InstallationID, OwnerID: "owner", TargetID: "target", Address: a},
			Pair:         jobledger.Pair{Generation: 2, Revision: 3, TargetsDigest: domainDigest("fixture", []byte("targets"))},
			ControllerID: "controller", Open: true},
		SpecDigest: domainDigest("fixture", []byte("spec")), DefinitionDigest: domainDigest("fixture", []byte("definition")),
		ImageDigest: domainDigest("fixture", []byte("image")),
	}
	db := CNPGMigrationDatabase{
		Order:     dborderowner.EffectOrder{Key: dborderowner.Key{Scope: scope, RequestID: "postgres"}, AttemptID: uid(41), DecisionID: uid(42)},
		Namespace: ns,
		Resources: dborderowner.Resources{ClusterID: ns.ClusterID, NamespaceUID: ns.NamespaceUID,
			DatabaseClusterUID: uid(43), DatabaseUID: uid(44), RuntimeRoleUID: uid(45)},
		SourceID:          databaseidentity.SourceID(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID, "postgres"),
		RegisteredVersion: databaseidentity.RegisteredVersion(now.Add(-time.Minute)), SourceRevision: "1",
		SourceDigest: domainDigest("fixture", []byte("source")), ProviderPlanDigest: domainDigest("fixture", []byte("frozen")),
	}
	target := CNPGMigrationTarget{Job: job, Database: db}
	f := &cnpgMigrationFixture{
		approval: CNPGMigrationApproval{Target: target, SubjectID: "user:usr" + strings.Repeat("0", 16) + "1",
			DecisionID: uid(46), IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(2 * time.Minute)},
		current: CNPGMigrationState{Target: target, ServerLeafDERSHA256: domainDigest("fixture", []byte("primary leaf")),
			ValidUntil: now.Add(3 * time.Minute)},
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.key = private
	f.verifier, err = NewCNPGMigrationVerifier(public,
		func(_ context.Context, subject string, key jobledger.Key, order dborderowner.EffectOrder, version string) (CNPGMigrationState, error) {
			f.reads++
			if subject != f.approval.SubjectID || key != f.approval.Target.Job.Key || order != f.approval.Target.Database.Order ||
				version != f.approval.Target.Database.RegisteredVersion {
				t.Fatal("unexpected migration lookup")
			}
			state := f.current
			state.ObservedAt = time.Now()
			state.FreshUntil = state.ObservedAt.Add(time.Second)
			if state.ValidUntil.Before(state.FreshUntil) {
				state.FreshUntil = state.ValidUntil
			}
			return state, f.readError
		})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCNPGMigrationVerifierRequiresAFreshObservation(t *testing.T) {
	for _, name := range []string{"earlier observation", "expired observation", "too long", "future observation"} {
		t.Run(name, func(t *testing.T) {
			f := newCNPGMigrationFixture(t)
			live := f.verifier.readState
			f.verifier.readState = func(ctx context.Context, subject string, key jobledger.Key, order dborderowner.EffectOrder, version string) (CNPGMigrationState, error) {
				state, err := live(ctx, subject, key, order, version)
				switch name {
				case "earlier observation":
					state.ObservedAt = state.ObservedAt.Add(-100 * time.Millisecond)
				case "expired observation":
					state.FreshUntil = state.ObservedAt
				case "too long":
					state.FreshUntil = state.ObservedAt.Add(time.Minute)
				case "future observation":
					state.ObservedAt = state.ObservedAt.Add(time.Second)
				}
				return state, err
			}
			plan, err := f.verifier.Verify(t.Context(), f.approval, f.sign(t, f.approval))
			if plan.Login() != "" || !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatalf("invalid observation released a migration login: %v", err)
			}
		})
	}
}

func (f *cnpgMigrationFixture) sign(t *testing.T, approval CNPGMigrationApproval) []byte {
	t.Helper()
	message, err := CNPGMigrationApprovalMessage(approval)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.Sign(f.key, message)
}

func TestCNPGMigrationApprovalPinsExactJobAndDatabase(t *testing.T) {
	for _, test := range []struct {
		name  string
		amend func(*CNPGMigrationTarget)
	}{
		{"source", func(t *CNPGMigrationTarget) { t.Database.SourceID = "db-" + strings.Repeat("1", 64) }},
		{"source registration", func(t *CNPGMigrationTarget) {
			t.Database.RegisteredVersion = databaseidentity.RegisteredVersion(time.Now().UTC().Truncate(time.Second))
		}},
		{"source revision", func(t *CNPGMigrationTarget) { t.Database.SourceRevision = "2" }},
		{"source digest", func(t *CNPGMigrationTarget) { t.Database.SourceDigest = domainDigest("fixture", nil) }},
		{"Cluster UID", func(t *CNPGMigrationTarget) { t.Database.Resources.DatabaseClusterUID = uid(71) }},
		{"Database UID", func(t *CNPGMigrationTarget) { t.Database.Resources.DatabaseUID = uid(72) }},
		{"job generation", func(t *CNPGMigrationTarget) { t.Job.Gate.Pair.Generation++ }},
		{"job revision", func(t *CNPGMigrationTarget) { t.Job.Gate.Pair.Revision++ }},
		{"job definition", func(t *CNPGMigrationTarget) { t.Job.DefinitionDigest = domainDigest("fixture", nil) }},
		{"job image", func(t *CNPGMigrationTarget) { t.Job.ImageDigest = domainDigest("fixture", nil) }},
		{"job run", func(t *CNPGMigrationTarget) { t.Job.Key.RunKey = "other-run" }},
		{"job fence", func(t *CNPGMigrationTarget) { t.Job.Gate.Open = false }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newCNPGMigrationFixture(t)
			signature := f.sign(t, f.approval)
			altered := f.approval
			test.amend(&altered.Target)
			if plan, err := f.verifier.Verify(t.Context(), altered, signature); !errors.Is(err, dborderowner.ErrDenied) || plan.Login() != "" || f.reads != 0 {
				t.Fatalf("changed signed target reached the live authority: %v", err)
			}
			f.current.Target = altered.Target
			if plan, err := f.verifier.Verify(t.Context(), f.approval, signature); !errors.Is(err, dborderowner.ErrDenied) || plan.Login() != "" || f.reads != 1 {
				t.Fatalf("changed current target survived approval verification: %v", err)
			}
		})
	}
}

func TestCNPGMigrationApprovalPinsSeparateJobAndDatabaseEnvironments(t *testing.T) {
	f := newCNPGMigrationFixture(t)
	job := &f.approval.Target.Job
	job.Key.Address.EnvironmentID = "ien-00000000000000002"
	job.Gate.Scope.Address = job.Key.Address
	f.current.Target = f.approval.Target
	if _, err := f.verifier.Verify(t.Context(), f.approval, f.sign(t, f.approval)); err != nil {
		t.Fatalf("separately confirmed Environment in the same application was refused: %v", err)
	}
	foreign := f.approval
	foreign.Target.Job.Key.Address.ApplicationID = "iap-00000000000000002"
	foreign.Target.Job.Gate.Scope.Address = foreign.Target.Job.Key.Address
	if _, err := CNPGMigrationApprovalMessage(foreign); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("foreign application acquired migration authorization: %v", err)
	}
}

func TestCNPGMigrationApprovalBindsHumanGrantAndLifetime(t *testing.T) {
	f := newCNPGMigrationFixture(t)
	signature := f.sign(t, f.approval)
	plan, err := f.verifier.Verify(t.Context(), f.approval, signature)
	if err != nil || !strings.HasPrefix(plan.Login(), cnpgMigrationLoginPrefix) || !cnpgSQLName.MatchString(plan.Login()) ||
		plan.Approval() != f.approval || plan.Digest() == "" {
		t.Fatalf("valid independent approval did not produce an exact plan: %v", err)
	}
	reauthorized := f.approval
	reauthorized.DecisionID = uid(47)
	retry, err := f.verifier.Verify(t.Context(), reauthorized, f.sign(t, reauthorized))
	if err != nil || retry.Login() != plan.Login() || retry.Digest() == plan.Digest() {
		t.Fatalf("changed approval did not retain the run's stable role: %v", err)
	}
	f.readError = dborderowner.ErrDenied
	if _, err := f.verifier.Verify(t.Context(), f.approval, signature); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("a revoked human grant remained valid: %v", err)
	}
	f.readError = dborderowner.ErrUnavailable
	if _, err := f.verifier.Verify(t.Context(), f.approval, signature); !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("unconfirmed state was authorized: %v", err)
	}
	f.readError = nil
	f.current.ValidUntil = f.approval.ExpiresAt.Add(-time.Second)
	if _, err := f.verifier.Verify(t.Context(), f.approval, signature); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("authorization exceeded the live evidence horizon: %v", err)
	}

	expired := f.approval
	expired.IssuedAt = expired.IssuedAt.Add(-2 * time.Minute)
	expired.ExpiresAt = expired.ExpiresAt.Add(-3 * time.Minute)
	reads := f.reads
	if _, err := f.verifier.Verify(t.Context(), expired, f.sign(t, expired)); !errors.Is(err, dborderowner.ErrDenied) || f.reads != reads {
		t.Fatalf("expired authorization reached the live authority: %v", err)
	}
	tooLong := f.approval
	tooLong.ExpiresAt = tooLong.IssuedAt.Add(MaxCNPGMigrationLoginLifetime + time.Second)
	if _, err := CNPGMigrationApprovalMessage(tooLong); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("unbounded migration authorization was signed: %v", err)
	}
	machine := f.approval
	machine.SubjectID = "service_account:sva" + strings.Repeat("0", 16) + "1"
	if _, err := CNPGMigrationApprovalMessage(machine); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("ordinary workload authority acquired a migration approval: %v", err)
	}
}
