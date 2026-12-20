// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGMigrationApprovalAuthorityChecksHumanAndSeparateJob(t *testing.T) {
	f := newCNPGMigrationFixture(t)
	f.approval.Target.Job.Key.Address.EnvironmentID = "ien-00000000000000002"
	f.approval.Target.Job.Gate.Scope.Address = f.approval.Target.Job.Key.Address
	f.current.Target = f.approval.Target
	target := f.current.Target
	actor := access.Actor{SubjectID: f.approval.SubjectID, AccountID: target.Job.Key.Address.AccountID,
		ExpiresAt: time.Now().UTC().Add(time.Minute)}
	digest, err := CNPGMigrationTargetDigest(target)
	if err != nil {
		t.Fatal(err)
	}
	selection := CNPGMigrationApprovalSelection{Job: target.Job.Key, DatabaseOrder: target.Database.Order,
		RegisteredVersion: target.Database.RegisteredVersion, TargetDigest: digest, DecisionID: f.approval.DecisionID}
	want := []string{"iori_environment:" + target.Job.Key.Address.EnvironmentID + "#v_writespec",
		"iori_database:" + target.Database.SourceID + "#v_migratedatabase"}
	for _, name := range []string{"accepted", "foreign account", "unscoped different accounts", "database grant denied", "Job write denied", "workload service account", "invalid registration version", "stale confirmation"} {
		t.Run(name, func(t *testing.T) {
			var checks []string
			authority, err := NewCNPGMigrationApprovalAuthority(f.key, migrationApprovalAccess(func(_ context.Context, received access.Actor, object, relation string) (bool, error) {
				if received.SubjectID != actor.SubjectID {
					t.Fatal("the human principal changed")
				}
				checks = append(checks, object+"#"+relation)
				return !(name == "database grant denied" && relation == "v_migratedatabase" ||
					name == "Job write denied" && relation == "v_writespec"), nil
			}), f.verifier.readState)
			if err != nil {
				t.Fatal(err)
			}
			request, subject := selection, actor
			switch name {
			case "foreign account":
				subject.AccountID = "foreign"
			case "unscoped different accounts":
				subject.AccountID = ""
				request.DatabaseOrder.Key.Scope.Address.AccountID = "foreign"
			case "workload service account":
				subject.SubjectID = "service_account:sva00000000000000001"
			case "invalid registration version":
				request.RegisteredVersion = "initial"
			case "stale confirmation":
				request.TargetDigest = domainDigest("fixture", []byte("stale"))
			}
			approval, signature, err := authority.Approve(t.Context(), subject, request)
			if name == "accepted" {
				if err != nil || !slices.Equal(checks, want) || !actor.ExpiresAt.Truncate(time.Second).Equal(approval.ExpiresAt) {
					t.Fatalf("approval did not preserve the exact human and 2 permissions: %v, %v", checks, err)
				}
				plan, err := f.verifier.Verify(t.Context(), approval, signature)
				if err != nil || plan.Approval().Target != target {
					t.Fatalf("approved target did not verify: %v", err)
				}
				return
			}
			if !errors.Is(err, dborderowner.ErrDenied) || len(signature) != 0 || approval != (CNPGMigrationApproval{}) {
				t.Fatalf("unconfirmed migration yielded a signature: %v", err)
			}
			if (name == "foreign account" || name == "unscoped different accounts" || name == "workload service account" || name == "invalid registration version" || name == "stale confirmation") && len(checks) != 0 {
				t.Fatal("incompatible input reached IAM")
			}
		})
	}
}

type migrationApprovalAccess func(context.Context, access.Actor, string, string) (bool, error)

func (migrationApprovalAccess) Authenticate(context.Context, string) (access.Actor, error) {
	return access.Actor{}, access.ErrUnauthenticated
}

func (a migrationApprovalAccess) Check(ctx context.Context, actor access.Actor, object, relation string) (bool, error) {
	return a(ctx, actor, object, relation)
}
