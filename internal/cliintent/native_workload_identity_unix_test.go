//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliintent

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ioriclient"
)

const (
	workloadTestKeyOperation = "iop0123456789abcdefh"
	workloadTestClient       = "soc0123456789abcdefg"
	workloadTestReplacement  = "iop0123456789abcdefj"
	workloadTestNewClient    = "soc0123456789abcdefh"
	workloadTestExpiry       = "2027-01-01T00:00:00Z"
)

func TestWorkloadIdentitySaveCannotInventAbortHistory(t *testing.T) {
	journal := newWorkloadJournal(t)
	original := journal.Record().NativeRegistration.WorkloadIdentity
	confirmed := original
	confirmed.ExpiresAt = workloadTestExpiry

	forged := confirmed
	forged.AbortedKeyOperationID, forged.AbortedClientID = workloadTestReplacement, workloadTestNewClient
	if err := journal.SaveWorkloadIdentity(forged); !errors.Is(err, ErrInvalidReceipt) {
		t.Errorf("saving progress with invented abort history returned %v, want ErrInvalidReceipt", err)
	}
	if got := journal.Record().NativeRegistration.WorkloadIdentity; got != original {
		t.Errorf("failed save changed progress to %+v", got)
	}
	if err := journal.SaveWorkloadIdentity(confirmed); err != nil {
		t.Fatalf("saving confirmation without abort history: %v", err)
	}
}

func TestWorkloadIdentityReplacementRequiresConfirmedAbort(t *testing.T) {
	journal := newWorkloadJournal(t)
	original := journal.Record().NativeRegistration.WorkloadIdentity
	for _, proof := range []*ioriclient.WorkloadFederationAbort{nil, {}} {
		if err := journal.BeginWorkloadKeyReplacement(proof); !errors.Is(err, ErrInvalidReceipt) {
			t.Errorf("replacing a key without confirmed rollback returned %v, want ErrInvalidReceipt", err)
		}
	}
	if got := journal.Record().NativeRegistration.WorkloadIdentity; got != original {
		t.Fatalf("failed replacement changed progress to %+v", got)
	}
}

func TestWorkloadIdentityDeniedReplacementRestoresOriginalTicket(t *testing.T) {
	journal := newWorkloadJournal(t)
	original := journal.Record().NativeRegistration.WorkloadIdentity
	pending := pendingWorkloadReplacement(original)
	// This fixture starts from a pending replacement written before the POST.
	saveWorkloadFixture(t, journal, pending)
	resumed := reopenWorkloadJournal(t, journal)
	if got := resumed.Record().NativeRegistration.WorkloadIdentity; got != pending {
		t.Fatalf("pending state after reopening = %+v, want %+v", got, pending)
	}
	if err := resumed.ClearDeniedWorkloadSubmission(); err != nil {
		t.Fatalf("clearing explicit denial of the replacement: %v", err)
	}
	resumed = reopenWorkloadJournal(t, resumed)
	if got := resumed.Record().NativeRegistration.WorkloadIdentity; got != original {
		t.Fatalf("progress after clearing denial = %+v, want original ticket %+v", got, original)
	}
}

func TestWorkloadIdentityReplacementHistorySurvivesProgress(t *testing.T) {
	journal := newWorkloadJournal(t)
	pending := pendingWorkloadReplacement(journal.Record().NativeRegistration.WorkloadIdentity)
	saveWorkloadFixture(t, journal, pending)
	journal = reopenWorkloadJournal(t, journal)

	replacement := pending
	replacement.KeyOperationID, replacement.ClientID = workloadTestReplacement, workloadTestNewClient
	for _, tc := range []struct {
		name   string
		change func(*WorkloadIdentityProgress)
	}{
		{"removed abort history", func(p *WorkloadIdentityProgress) { p.AbortedKeyOperationID, p.AbortedClientID = "", "" }},
		{"rewritten aborted operation", func(p *WorkloadIdentityProgress) { p.AbortedKeyOperationID = "iop0123456789abcdefk" }},
		{"rewritten aborted client", func(p *WorkloadIdentityProgress) { p.AbortedClientID = "soc0123456789abcdefj" }},
		{"reused aborted operation", func(p *WorkloadIdentityProgress) { p.KeyOperationID = p.AbortedKeyOperationID }},
		{"reused aborted client", func(p *WorkloadIdentityProgress) { p.ClientID = p.AbortedClientID }},
		{"cleared key intent", func(p *WorkloadIdentityProgress) { p.KeyIntentDigest = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			progress := replacement
			tc.change(&progress)
			if err := journal.SaveWorkloadIdentity(progress); !errors.Is(err, ErrInvalidReceipt) {
				t.Errorf("SaveWorkloadIdentity returned %v, want ErrInvalidReceipt", err)
			}
			if got := journal.Record().NativeRegistration.WorkloadIdentity; got != pending {
				t.Errorf("failed save changed pending progress to %+v", got)
			}
		})
	}
	if err := journal.SaveWorkloadIdentity(replacement); err != nil {
		t.Fatalf("saving accepted replacement: %v", err)
	}
	if err := journal.ClearDeniedWorkloadSubmission(); !errors.Is(err, ErrInvalidReceipt) {
		t.Fatalf("clearing accepted replacement returned %v, want ErrInvalidReceipt", err)
	}
	replacement.ExpiresAt = workloadTestExpiry
	if err := journal.SaveWorkloadIdentity(replacement); err != nil {
		t.Fatalf("saving confirmed replacement: %v", err)
	}
	journal = reopenWorkloadJournal(t, journal)
	if got := journal.Record().NativeRegistration.WorkloadIdentity; got != replacement {
		t.Fatalf("progress after reopening = %+v, want confirmed replacement %+v", got, replacement)
	}
}

func TestWorkloadIdentityJournalValidatesPendingReplacement(t *testing.T) {
	journal := newWorkloadJournal(t)
	record := journal.Record()
	pending := pendingWorkloadReplacement(record.NativeRegistration.WorkloadIdentity)
	record.NativeRegistration.WorkloadIdentity = pending
	raw, err := encode(record)
	if err != nil {
		t.Fatal(err)
	}
	var fields struct {
		NativeRegistration struct {
			WorkloadIdentity map[string]any
		}
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	wire := fields.NativeRegistration.WorkloadIdentity
	if wire["abortedKeyOperationId"] != workloadTestKeyOperation || wire["abortedClientId"] != workloadTestClient ||
		wire["keyIntentDigest"] != pending.KeyIntentDigest || wire["keyOperationId"] != nil || wire["clientId"] != nil {
		t.Fatalf("pending replacement did not preserve the abort history and intent: %v", wire)
	}

	for _, tc := range []struct {
		name   string
		change func(*WorkloadIdentityProgress)
	}{
		{"missing aborted operation", func(p *WorkloadIdentityProgress) { p.AbortedKeyOperationID = "" }},
		{"missing aborted client", func(p *WorkloadIdentityProgress) { p.AbortedClientID = "" }},
		{"invalid aborted operation", func(p *WorkloadIdentityProgress) { p.AbortedKeyOperationID = p.ServiceAccountID }},
		{"invalid aborted client", func(p *WorkloadIdentityProgress) { p.AbortedClientID = p.ServiceAccountID }},
		{"reused account operation", func(p *WorkloadIdentityProgress) { p.AbortedKeyOperationID = p.AccountOperationID }},
		{"unconfirmed account", func(p *WorkloadIdentityProgress) { p.AccountConfirmed = false }},
		{"missing key intent", func(p *WorkloadIdentityProgress) { p.KeyIntentDigest = "" }},
		{"active operation without client", func(p *WorkloadIdentityProgress) { p.KeyOperationID = workloadTestReplacement }},
		{"active client without operation", func(p *WorkloadIdentityProgress) { p.ClientID = workloadTestNewClient }},
		{"expiry before acceptance", func(p *WorkloadIdentityProgress) { p.ExpiresAt = workloadTestExpiry }},
		{"enrollment before confirmation", func(p *WorkloadIdentityProgress) { p.EnrollmentOperationID = "ior0123456789abcdefk" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			progress := pending
			tc.change(&progress)
			record.NativeRegistration.WorkloadIdentity = progress
			if _, err := encode(record); !errors.Is(err, ErrInvalidRecord) {
				t.Errorf("encode returned %v, want ErrInvalidRecord", err)
			}
		})
	}
}

func pendingWorkloadReplacement(progress WorkloadIdentityProgress) WorkloadIdentityProgress {
	progress.AbortedKeyOperationID, progress.AbortedClientID = progress.KeyOperationID, progress.ClientID
	progress.KeyOperationID, progress.ClientID = "", ""
	return progress
}

func newWorkloadJournal(t *testing.T) *Journal {
	t.Helper()
	actor := Actor{SubjectID: "user:usr_subject", ClientID: "iori-client"}
	target := Target{AccountID: "acc_account", ProjectID: "prj_project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg"}
	reservation, err := ioriclient.PrepareReservation(ioriclient.ReservationInput{ProjectID: target.ProjectID})
	if err != nil {
		t.Fatal(err)
	}
	journal, err := CreateReservation(t.Context(), filepath.Join(protectedFixtureDir(t), "intent.json"), testOrigin, actor, reservation)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	pin := NativeRegistrationPin{
		Origin: "https://kaname.example", ClientID: "kaname-client",
		WorkloadTrustDigest: "sha256:" + strings.Repeat("a", 64), WorkloadClusterID: "test-cluster",
	}
	if err := journal.PinNativeRegistration(pin); err != nil {
		t.Fatal(err)
	}
	if err := journal.SaveReceipt(Receipt{OperationID: testOperation, ReservationTarget: target}); err != nil {
		t.Fatal(err)
	}
	version := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if err := journal.SaveNativeRegistrationVersion(NativeApplication, version); err != nil {
		t.Fatal(err)
	}
	if err := journal.SaveNativeRegistrationConfirmation(NativeApplication, "ior0123456789abcdefh", ""); err != nil {
		t.Fatal(err)
	}
	if err := journal.SaveNativeRegistrationVersion(NativeEnvironment, version); err != nil {
		t.Fatal(err)
	}
	if err := journal.SaveNativeRegistrationConfirmation(NativeEnvironment, "ior0123456789abcdefj", ""); err != nil {
		t.Fatal(err)
	}
	progress := WorkloadIdentityProgress{
		AccountStarted: true, AccountOperationID: "iop0123456789abcdefg", ServiceAccountID: "sva0123456789abcdefg",
		AccountConfirmed: true, KeyIntentDigest: "sha256:" + strings.Repeat("b", 64),
		KeyOperationID: workloadTestKeyOperation, ClientID: workloadTestClient,
	}
	if err := journal.SaveWorkloadIdentity(progress); err != nil {
		t.Fatal(err)
	}
	return journal
}

func saveWorkloadFixture(t *testing.T, journal *Journal, progress WorkloadIdentityProgress) {
	t.Helper()
	next := journal.Record()
	next.NativeRegistration.WorkloadIdentity = progress
	if err := journal.save(next); err != nil {
		t.Fatalf("save workload fixture: %v", err)
	}
}

func reopenWorkloadJournal(t *testing.T, journal *Journal) *Journal {
	t.Helper()
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(t.Context(), journal.Path())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	return reopened
}
