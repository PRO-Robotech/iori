// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobissuance

import (
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func issuanceLookup(t *testing.T, approval workloadgrant.Approval, bindings []workloaddelivery.Binding) (Attempt, ReceiptLookup) {
	t.Helper()
	attempt, err := NewAttempt(issuanceUUID("7"), approval.Job.TargetID, approval, bindings)
	if err != nil {
		t.Fatal(err)
	}
	return attempt, ReceiptLookup{
		Scope: approval.Scope, Job: approval.Job, Pod: approval.Query, AuditID: approval.AuditID,
		ProtectedTargetsDigest: approval.ProtectedTargetsDigest, ACLDigest: approval.ACLDigest, Bindings: bindings,
		Marker: workloaddelivery.PrepareMarker{
			Version: workloaddelivery.PrepareWireVersion, AttemptID: attempt.attemptID, Pod: approval.Query,
			ReceiptDigest: attempt.Digest(),
		},
	}
}

func TestConfirmReceiptRequiresOriginalBinding(t *testing.T) {
	bindings := []workloaddelivery.Binding{{FileName: "config", Kind: "config", Key: "level",
		Reference: workloaddelivery.Reference{Path: "kv/data/config", Version: "1"}}}
	attempt, lookup := issuanceLookup(t, receiptApproval("account-a"), bindings)
	expectedBindings, err := projectBindings(lookup.Scope.VaultNamespace, lookup.Bindings)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(attempt.CanonicalMetadata())
	if !lookup.valid() || !lookup.matches(raw, expectedBindings) {
		t.Fatal("exact mounted issuance was rejected")
	}
	for _, test := range []struct {
		name   string
		change func(*ReceiptLookup)
	}{
		{"other attempt", func(q *ReceiptLookup) { q.Marker.AttemptID = issuanceUUID("8") }},
		{"other pod", func(q *ReceiptLookup) { q.Marker.Pod.PodUID = issuanceUUID("8") }},
		{"other audit event", func(q *ReceiptLookup) { q.AuditID = issuanceUUID("8") }},
		{"other namespace lifetime", func(q *ReceiptLookup) { q.Scope.NamespaceUID = issuanceUUID("8") }},
		{"other service account lifetime", func(q *ReceiptLookup) { q.Scope.ServiceAccountUID = issuanceUUID("8") }},
		{"other job", func(q *ReceiptLookup) { q.Job.UID = issuanceUUID("8") }},
		{"other job owner", func(q *ReceiptLookup) { q.Job.OwnerID = "other-owner" }},
		{"other original assignment", func(q *ReceiptLookup) { q.Scope.AssignmentGeneration = "8" }},
		{"other revision", func(q *ReceiptLookup) { q.Scope.Revision = "13" }},
		{"other vault namespace", func(q *ReceiptLookup) { q.Scope.VaultNamespace = "another/namespace" }},
		{"other binding", func(q *ReceiptLookup) { q.Bindings = []workloaddelivery.Binding{} }},
		{"other approved material", func(q *ReceiptLookup) { q.Marker.Pod.MaterialDigest = "sha256:" + strings.Repeat("b", 64) }},
		{"other expected sealed material", func(q *ReceiptLookup) { q.Pod.MaterialDigest = "sha256:" + strings.Repeat("c", 64) }},
		{"other confirmed receipt", func(q *ReceiptLookup) { q.Marker.ReceiptDigest = "sha256:" + strings.Repeat("b", 64) }},
		{"unversioned deployment marker", func(q *ReceiptLookup) { q.Marker.ReceiptDigest = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			altered := lookup
			test.change(&altered)
			projection, err := projectBindings(altered.Scope.VaultNamespace, altered.Bindings)
			if err == nil && altered.valid() && altered.matches(raw, projection) {
				t.Fatal("the altered request confirmed another attempt")
			}
		})
	}

	padded := append([]byte(" "), raw...)
	lookup.Marker.ReceiptDigest = digest("iori-job-issuance-receipt-v1", padded)
	if lookup.matches(padded, expectedBindings) {
		t.Fatal("confirmation accepted noncanonical metadata with a matching digest")
	}
}

func TestDatabaseReceiptCommitsToApprovedProviderMapping(t *testing.T) {
	binding := workloaddelivery.Binding{FileName: "postgres", Kind: "database", Key: "dsn",
		Reference:             workloaddelivery.Reference{Path: "postgres/data/workload", Version: "17"},
		DatabaseBindingDigest: "sha256:" + strings.Repeat("b", 64)}
	approval := receiptApproval("account-a")
	attempt, lookup := issuanceLookup(t, approval, []workloaddelivery.Binding{binding})
	raw := []byte(attempt.CanonicalMetadata())
	if strings.Contains(string(raw), binding.DatabaseBindingDigest) {
		t.Fatal("issuance retained the raw database binding digest")
	}
	binding.DatabaseBindingDigest = "sha256:" + strings.Repeat("c", 64)
	altered, err := NewAttempt(attempt.attemptID, approval.Job.TargetID, approval, []workloaddelivery.Binding{binding})
	if err != nil || altered.Digest() == attempt.Digest() {
		t.Fatalf("an altered provider mapping reused the issuance receipt: %v", err)
	}
	lookup.Bindings = []workloaddelivery.Binding{binding}
	expected, err := projectBindings(lookup.Scope.VaultNamespace, lookup.Bindings)
	if err != nil || lookup.matches(raw, expected) {
		t.Fatalf("receipt matched a different mapping with the same physical locator: %v", err)
	}
}

func TestJobIssuancePostgresConfirm(t *testing.T) {
	attempt, lookup := issuanceLookup(t, receiptApproval("account-a"), []workloaddelivery.Binding{})
	other, foreign := issuanceLookup(t, receiptApproval("account-b"), []workloaddelivery.Binding{})
	admin, logins := issuancePostgresFixture(t, attempt.slot, other.slot)
	wal := &issuanceFixtureWAL{}
	repo, err := OpenPostgres(t.Context(), logins[0], wal, attempt.slot)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	if got, err := repo.ConfirmReceipt(t.Context(), lookup); err != ErrUnavailable || got != (Receipt{}) {
		t.Fatalf("unissued attempt was confirmed: %+v, %v", got, err)
	}
	initial, err := repo.Record(t.Context(), attempt)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := repo.ConfirmReceipt(t.Context(), lookup); err != nil || got != initial {
		t.Fatalf("exact issued receipt not confirmed: %+v, %v", got, err)
	}
	if got, err := repo.ConfirmReceipt(t.Context(), foreign); err != ErrUnavailable || got != (Receipt{}) {
		t.Fatalf("foreign slot exposed a receipt: %+v, %v", got, err)
	}
	changed := lookup
	changed.Scope.Revision = "13"
	if got, err := repo.ConfirmReceipt(t.Context(), changed); err != ErrUnavailable || got != (Receipt{}) {
		t.Fatalf("a mismatched original revision was confirmed: %+v, %v", got, err)
	}
	wal.reject.Store(true)
	if got, err := repo.ConfirmReceipt(t.Context(), lookup); err != ErrUnavailable || got != (Receipt{}) {
		t.Fatalf("missing WAL confirmation leaked the receipt: %+v, %v", got, err)
	}
	if count := wal.confirms.Load(); count != 3 {
		t.Fatalf("expected one write confirmation and two attempted read confirmations, got %d", count)
	}
	var rows int
	if err := admin.QueryRow(t.Context(), "SELECT count(*) FROM iori_job_issuance.receipts").Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("readback changed issuance storage: rows %d, %v", rows, err)
	}
}
