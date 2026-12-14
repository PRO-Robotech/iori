// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

func effectTestIssuance(permit EffectPermit) BindingIssuance {
	now := time.Now().UTC().Truncate(time.Microsecond)
	expiresAt := now.Add(maxBindingIssuanceLifetime)
	if permit.ExpiresAt.Before(expiresAt) {
		expiresAt = permit.ExpiresAt
	}
	return BindingIssuance{Intent: permit.Intent, RequestID: permit.RequestID, PermitID: permit.ID,
		PermitProofDigest: digest(fixtureProof("permit", permit)), SourceDigest: digest([]byte("enrolled audit source")),
		AccessorHash:    "hmac-" + digest([]byte("accessor "+permit.RequestID)),
		CorrelationHash: "hmac-" + digest([]byte("correlation "+permit.RequestID)),
		IssuedAt:        now, ExpiresAt: expiresAt}
}

func TestBindingIssuanceShapeAndUseWindow(t *testing.T) {
	order := EffectOrder{
		Key: Key{Scope: Scope{InstallationID: "installation", Address: store.Address{
			AccountID: "account", ProjectID: "project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
		}}, RequestID: "ordered"},
		AttemptID: effectTestUID(1), DecisionID: effectTestUID(2),
	}
	permit := effectPermit(order, CreateBinding, 3)
	proof := fixtureProof("permit", permit)
	record := effectTestIssuance(permit)
	if !record.valid() {
		t.Fatal("valid binding issuance rejected")
	}
	for _, tc := range []struct {
		name   string
		change func(*BindingIssuance)
	}{
		{"other operation", func(i *BindingIssuance) { i.Intent.Operation = CreateCluster }},
		{"uncommitted payload", func(i *BindingIssuance) { i.Intent.BindingPayloadDigest = "" }},
		{"unbound permit", func(i *BindingIssuance) { i.PermitID = "" }},
		{"unbound proof", func(i *BindingIssuance) { i.PermitProofDigest = "" }},
		{"unregistered source shape", func(i *BindingIssuance) { i.SourceDigest = "openbao.example/audit" }},
		{"raw token accessor", func(i *BindingIssuance) { i.AccessorHash = "accessor-fixture" }},
		{"raw correlation", func(i *BindingIssuance) { i.CorrelationHash = permit.RequestID }},
		{"uppercase hash", func(i *BindingIssuance) { i.AccessorHash = "hmac-sha256:" + strings.Repeat("A", 64) }},
		{"sub-microsecond expiry", func(i *BindingIssuance) { i.ExpiresAt = i.ExpiresAt.Add(-time.Nanosecond) }},
		{"future lifetime", func(i *BindingIssuance) { i.ExpiresAt = i.ExpiresAt.Add(time.Microsecond) }},
		{"non-positive lifetime", func(i *BindingIssuance) { i.ExpiresAt = i.IssuedAt }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := record
			tc.change(&invalid)
			if invalid.valid() {
				t.Fatal("invalid binding issuance accepted")
			}
		})
	}

	saved := bindingIssuanceRecord{BindingIssuance: record, RecordedAt: record.IssuedAt.Add(time.Second)}
	if !saved.matches(permit, digest(proof)) || saved.matches(permit, digest([]byte("other valid signed envelope"))) {
		t.Fatal("the issuance did not pin the exact permit proof")
	}
	if saved.usableAt(record.IssuedAt) || !saved.usableAt(saved.RecordedAt) ||
		!saved.usableAt(record.ExpiresAt.Add(-time.Microsecond)) || saved.usableAt(record.ExpiresAt) {
		t.Fatal("dispatch must follow recording and precede credential expiry")
	}
}
