// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestCNPGMigrationCoordinatorRequiresAllDurableStepsBeforeRelease(t *testing.T) {
	f := newCNPGMigrationFixture(t)
	plan, err := f.verifier.Verify(t.Context(), f.approval, f.sign(t, f.approval))
	if err != nil {
		t.Fatal(err)
	}
	record := testCNPGMigrationLeaseRecord(t)
	record.Request.Key.Database, record.Request.Key.Login = f.approval.Target.Database, plan.Login()
	record.Request.Key.ApprovalDigest = plan.Digest()
	record.Request.ExpiresAt = f.approval.ExpiresAt
	pod := CNPGMigrationPod{Name: "fixture", UID: record.Request.Key.PodUID}
	for _, name := range []string{"completed", "control commit uncertain", "lease fenced", "foreign reservation", "store unavailable", "grant revoked during issue"} {
		t.Run(name, func(t *testing.T) {
			j := &migrationCoordinatorFixture{record: record, mode: name}
			owner := &CNPGMigrationCoordinator{broker: j, journal: j, stage: j}
			credential, err := owner.Issue(t.Context(), f.approval, f.sign(t, f.approval), pod)
			if name == "completed" {
				if err != nil || credential.Lease != record.Request.Key || credential.Identity.LoginOID != 19001 ||
					!slices.Equal(j.events, []string{"prepare", "reserve", "stage", "tenant", "confirm"}) {
					t.Fatalf("incomplete issuance: %v, %v", j.events, err)
				}
				return
			}
			if err == nil || credential.DSN != "" || credential.CA != nil {
				t.Fatalf("uncertain or fenced lease yielded a credential: %v, %v", j.events, err)
			}
			if name == "lease fenced" || name == "foreign reservation" {
				if !slices.Equal(j.events, []string{"prepare", "reserve"}) {
					t.Fatalf("invalid control lease allowed a side effect: %v", j.events)
				}
			}
			if name == "store unavailable" && !slices.Equal(j.events, []string{"prepare", "reserve", "stage"}) {
				t.Fatalf("failed staging entered tenant SQL: %v", j.events)
			}
			if name == "grant revoked during issue" && (!errors.Is(err, dborderowner.ErrDenied) || j.record.Phase != CNPGMigrationClosing ||
				!slices.Equal(j.events, []string{"prepare", "reserve", "stage", "tenant", "begin revoke"})) {
				t.Fatalf("revoked grant left the lease open after tenant dispatch: %v, %v", j.events, err)
			}
		})
	}
}

func TestCNPGMigrationCoordinatorReconcilesClosingLeaseAfterRestart(t *testing.T) {
	record := testCNPGMigrationLeaseRecord(t)
	j := &migrationCoordinatorFixture{record: record, mode: "destroy uncertain"}
	c := &CNPGMigrationCoordinator{broker: j, journal: j, stage: j}
	if err := c.Revoke(t.Context(), record.Request); !errors.Is(err, dborderowner.ErrUnavailable) ||
		j.record.Phase != CNPGMigrationClosing || !slices.Equal(j.events, []string{"begin revoke", "drain", "destroy"}) {
		t.Fatalf("uncertain destroy advanced the durable fence: %v, %v", j.events, err)
	}
	j.mode, j.events = "tenant unavailable", nil
	if err := c.Revoke(t.Context(), record.Request); !errors.Is(err, dborderowner.ErrUnavailable) ||
		j.record.Phase != CNPGMigrationClosing || !slices.Equal(j.events, []string{"begin revoke", "drain", "destroy"}) {
		t.Fatalf("tenant loss prevented cleanup or advanced the journal without a drain: %v, %v", j.events, err)
	}
	j.mode, j.events = "", nil
	restarted := &CNPGMigrationCoordinator{broker: j, journal: j, stage: j}
	if err := restarted.ReconcileRevocations(t.Context(), 8); err != nil ||
		j.record.Phase != CNPGMigrationRetired || !slices.Equal(j.events, []string{"scan", "begin revoke", "drain", "destroy", "finish revoke"}) {
		t.Fatalf("restart did not recover the exact closing lease: %v, %v", j.events, err)
	}
}

func TestCNPGMigrationHolderDeliversOnlyAfterAcknowledgementAndConsumesBeforeDrain(t *testing.T) {
	f := newCNPGMigrationFixture(t)
	signature := f.sign(t, f.approval)
	plan, err := f.verifier.Verify(t.Context(), f.approval, signature)
	if err != nil {
		t.Fatal(err)
	}
	record := testCNPGMigrationLeaseRecord(t)
	record.Request.Key.Database, record.Request.Key.Login, record.Request.Key.ApprovalDigest = f.approval.Target.Database, plan.Login(), plan.Digest()
	record.Request.ExpiresAt = f.approval.ExpiresAt
	pod := CNPGMigrationPod{Name: "fixture", UID: record.Request.Key.PodUID}
	j := &migrationCoordinatorFixture{record: record, mode: "control commit uncertain"}
	ca, cert, _ := testMaterialRoot(t, time.Now().Add(time.Hour))
	holder := &CNPGMigrationHolderExecution{ServerCA: ca, ServerCASHA256: cnpgCertificateDigest(cert),
		Issue: func(_ context.Context, got CNPGMigrationLeaseRecord, decision CNPGMigrationApprovalReceipt, requested CNPGMigrationPod) (CNPGMigrationSQLIdentity, error) {
			j.events = append(j.events, "holder")
			if got != record || requested != pod || decision.Approval != f.approval || !slices.Equal(decision.Signature, signature) {
				t.Fatal("holder received a different lease or permit")
			}
			return CNPGMigrationSQLIdentity{DatabaseOID: 1, SchemaOID: 2, SchemaOwnerOID: 3, MigrationRoleOID: 4,
				LoginOID: 19001, ValidUntil: record.Request.ExpiresAt}, nil
		},
		Drain: func(_ context.Context, got CNPGMigrationLeaseRecord) error {
			j.events = append(j.events, "holder drain")
			if got != j.record || got.Phase != CNPGMigrationClosing {
				t.Fatal("holder drain did not obtain an irreversible lease fence")
			}
			if j.mode == "tenant unavailable" {
				return dborderowner.ErrUnavailable
			}
			return nil
		},
	}
	owner := CNPGMigrationCoordinator{broker: j, journal: j, stage: j, holder: holder}
	if result, err := owner.Issue(t.Context(), f.approval, signature, pod); !errors.Is(err, dborderowner.ErrUnavailable) || result.DSN != "" || result.CA != nil {
		t.Fatal("holder acknowledgment alone released a credential", err)
	}
	j.mode, j.events = "", nil
	result, err := owner.Issue(t.Context(), f.approval, signature, pod)
	dsn, parseErr := url.Parse(result.DSN)
	target, targetErr := CNPGMaterialTargetForOrder(record.Request.Key.Database.Namespace, record.Request.Key.Database.Order)
	if err != nil || parseErr != nil || targetErr != nil || dsn.User == nil || dsn.User.Username() != plan.Login() ||
		dsn.Hostname() != target.ClusterName+"-rw."+record.Request.Key.Database.Namespace.Namespace+".svc" ||
		dsn.Query().Get("sslmode") != "verify-full" || !slices.Equal(j.events, []string{"prepare", "reserve", "stage", "holder", "confirm"}) {
		t.Fatal("authenticated receipt did not recover the exact local delivery", err)
	}
	j.mode, j.events = "tenant unavailable", nil
	if err := owner.Revoke(t.Context(), record.Request); !errors.Is(err, dborderowner.ErrUnavailable) ||
		j.record.Phase != CNPGMigrationClosing || !slices.Equal(j.events, []string{"begin revoke", "destroy", "holder drain"}) {
		t.Fatal("a remote drain failure prevented early destruction", err)
	}
	j.mode, j.events = "", nil
	if err := owner.Revoke(t.Context(), record.Request); err != nil || j.record.Phase != CNPGMigrationRetired ||
		!slices.Equal(j.events, []string{"begin revoke", "destroy", "holder drain", "finish revoke"}) {
		t.Fatal("exact closing replay did not finish after confirmed drain", err)
	}
}

type migrationCoordinatorFixture struct {
	record CNPGMigrationLeaseRecord
	mode   string
	events []string
}

func (f *migrationCoordinatorFixture) Prepare(context.Context, CNPGMigrationApproval, []byte, CNPGMigrationPod) (CNPGMigrationLeaseKey, error) {
	f.events = append(f.events, "prepare")
	return f.record.Request.Key, nil
}

func (f *migrationCoordinatorFixture) Reserve(_ context.Context, request CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
	f.events = append(f.events, "reserve")
	if request != f.record.Request {
		return CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
	}
	r := f.record
	switch f.mode {
	case "lease fenced":
		r.Phase = CNPGMigrationClosing
	case "foreign reservation":
		r.Request.Key.PodUID = uid(91)
	}
	return r, nil
}

func (f *migrationCoordinatorFixture) Stage(context.Context, CNPGMigrationLeaseRecord) ([]byte, error) {
	f.events = append(f.events, "stage")
	if f.mode == "store unavailable" {
		return nil, dborderowner.ErrUnavailable
	}
	return []byte(strings.Repeat("A", 43)), nil
}

func (f *migrationCoordinatorFixture) Issue(_ context.Context, key CNPGMigrationLeaseKey, _ CNPGMigrationApproval,
	_ []byte, _ CNPGMigrationPod, secret []byte,
) (CNPGMigrationCredential, error) {
	f.events = append(f.events, "tenant")
	if key != f.record.Request.Key || !validMigrationPassword(secret) || f.mode == "grant revoked during issue" {
		return CNPGMigrationCredential{}, dborderowner.ErrDenied
	}
	return CNPGMigrationCredential{Lease: key, Identity: CNPGMigrationSQLIdentity{
		LoginOID: 19001, ValidUntil: f.record.Request.ExpiresAt}, DSN: "fixture", CA: []byte("fixture")}, nil
}

func (f *migrationCoordinatorFixture) ConfirmIssued(_ context.Context, record CNPGMigrationLeaseRecord, oid uint32) (CNPGMigrationLeaseRecord, error) {
	f.events = append(f.events, "confirm")
	if f.mode == "control commit uncertain" || record != f.record {
		return CNPGMigrationLeaseRecord{}, dborderowner.ErrUnavailable
	}
	f.record.Phase, f.record.LoginOID, f.record.Version = CNPGMigrationIssued, oid, record.Version+1
	return f.record, nil
}

func (f *migrationCoordinatorFixture) BeginRevoke(_ context.Context, request CNPGMigrationLeaseRequest) (CNPGMigrationLeaseRecord, error) {
	f.events = append(f.events, "begin revoke")
	if request != f.record.Request {
		return CNPGMigrationLeaseRecord{}, dborderowner.ErrDenied
	}
	if f.record.Phase != CNPGMigrationClosing {
		f.record.Phase, f.record.Version = CNPGMigrationClosing, f.record.Version+1
	}
	return f.record, nil
}

func (f *migrationCoordinatorFixture) Retire(context.Context, CNPGMigrationLeaseKey) (bool, error) {
	f.events = append(f.events, "drain")
	if f.mode == "tenant unavailable" {
		return false, dborderowner.ErrUnavailable
	}
	return f.record.Phase == CNPGMigrationClosing, nil
}

func (f *migrationCoordinatorFixture) Destroy(context.Context, CNPGMigrationLeaseRecord) error {
	f.events = append(f.events, "destroy")
	if f.mode == "destroy uncertain" {
		return dborderowner.ErrUnavailable
	}
	return nil
}

func (f *migrationCoordinatorFixture) FinishRevoke(_ context.Context, record CNPGMigrationLeaseRecord) error {
	f.events = append(f.events, "finish revoke")
	if record != f.record || record.Phase != CNPGMigrationClosing {
		return dborderowner.ErrDenied
	}
	f.record.Phase, f.record.Version = CNPGMigrationRetired, f.record.Version+1
	return nil
}

func (f *migrationCoordinatorFixture) FindRevocable(context.Context, int) ([]CNPGMigrationLeaseRequest, error) {
	f.events = append(f.events, "scan")
	return []CNPGMigrationLeaseRequest{f.record.Request}, nil
}
