// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationpublish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/store"
)

type importQueueFixture struct {
	t            *testing.T
	claim        store.ImageImportClaim
	registration store.Registration
	dispatched   []ReconcileRequest
	result       Result
	permitChecks int
	allowed      bool
	authErr      error
	park         bool
}

func newImportQueueFixture(t *testing.T) *importQueueFixture {
	t.Helper()
	address := store.Address{AccountID: testAccount, ProjectID: "prj0123456789abcdefg", ApplicationID: testApp}
	version := time.Now().Truncate(time.Microsecond)
	return &importQueueFixture{
		t: t, allowed: true, result: Result{State: "pending"},
		registration: store.Registration{Address: address, NativeSourceVersion: version, Confirmed: true, ParentConfirmed: true},
		claim: store.ImageImportClaim{
			ID: "claim", State: "pending",
			Intent: store.ImageImportIntent{Installation: KindInstallationID, Address: address, Digest: testDigest, Source: testImport},
			Permit: store.ImageImportPermit{ID: "permit", Subject: testSubject, TokenID: "private-token-id",
				Expires: time.Now().Add(3 * time.Second), RegistrationVersion: version},
		},
	}
}

func (f *importQueueFixture) GetRegistration(context.Context, string, string) (store.Registration, error) {
	return f.registration, nil
}

func (f *importQueueFixture) CheckQueuedImageImport(_ context.Context, subject, tokenID, app string, deadline time.Time) (bool, error) {
	f.permitChecks++
	if subject != f.claim.Permit.Subject || tokenID != f.claim.Permit.TokenID || app != testApp || !deadline.Equal(f.claim.Permit.Expires) {
		f.t.Fatal("unexpected scope for fresh IAM and revocation checks")
	}
	return f.allowed, f.authErr
}

func (f *importQueueFixture) ClaimImageImports(context.Context, string, string) ([]store.ImageImportClaim, error) {
	return []store.ImageImportClaim{f.claim}, nil
}

func (f *importQueueFixture) FinishImageImport(_ context.Context, claim store.ImageImportClaim, state string, park bool) error {
	if claim != f.claim {
		f.t.Fatal("completion changed the immutable import intent or claim")
	}
	f.claim.State = state
	if park || state != "pending" {
		f.claim.Permit.TokenID = ""
	}
	f.park = park
	return nil
}

func (f *importQueueFixture) Post(_ context.Context, payload []byte) ([]byte, error) {
	var request ReconcileRequest
	if bytes.Contains(payload, []byte("private-token-id")) || !Decode(payload, &request) {
		f.t.Fatal("non-canonical dispatch or revocation key disclosure")
	}
	f.dispatched = append(f.dispatched, request)
	return json.Marshal(f.result)
}

func (f *importQueueFixture) controller() *Controller {
	f.t.Helper()
	controller, err := NewController(testSource, KindInstallationID, f, f, f, f)
	if err != nil {
		f.t.Fatal(err)
	}
	return controller
}

func TestImportReconcileKeepsWritesForFreshRequestsAndContinuesReadbackAfterRestart(t *testing.T) {
	f := newImportQueueFixture(t)
	f.controller().reconcile(t.Context(), f.claim)
	if f.claim.State != "running" || f.permitChecks != 1 || len(f.dispatched) != 1 ||
		!f.dispatched[0].PermitUntil.Equal(f.claim.Permit.Expires) {
		t.Fatal("initial work was not dispatched with the exact current permit")
	}
	f.result = Result{State: "published", Image: testTarget}
	f.controller().reconcile(t.Context(), f.claim)
	if f.claim.State != "published" || f.permitChecks != 1 || len(f.dispatched) != 2 || !f.dispatched[1].PermitUntil.IsZero() {
		t.Fatal("restart status check reused a creation permit")
	}
}

func TestImportReconcileOnlyReadsAfterRevocationExpiryOrRegistrationChange(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*importQueueFixture)
	}{
		{"expired permit", func(f *importQueueFixture) { f.claim.Permit.Expires = time.Now().Add(-time.Second) }},
		{"grant revoked", func(f *importQueueFixture) { f.allowed = false }},
		{"revocation service refused", func(f *importQueueFixture) { f.authErr = errors.New("unavailable") }},
		{"registration changed", func(f *importQueueFixture) {
			f.registration.NativeSourceVersion = f.registration.NativeSourceVersion.Add(time.Second)
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newImportQueueFixture(t)
			f.result = Result{State: "missing"}
			scenario.change(f)
			f.controller().reconcile(t.Context(), f.claim)
			if f.claim.State != "pending" || !f.park || f.claim.Permit.TokenID != "" ||
				len(f.dispatched) != 1 || !f.dispatched[0].PermitUntil.IsZero() {
				t.Fatal("unavailable permit reached the owner as a write")
			}
		})
	}
}

func TestImportReconcileDoesNotPublishWrongImageOrDispatchForeignInstallation(t *testing.T) {
	f := newImportQueueFixture(t)
	f.result = Result{State: "published", Image: testImport}
	c := f.controller()
	c.reconcile(t.Context(), f.claim)
	if f.claim.State != "pending" {
		t.Fatal("unexpected publication reference settled the order")
	}
	f.claim.Intent.Installation = "foreign"
	c.reconcile(t.Context(), f.claim)
	if len(f.dispatched) != 1 {
		t.Fatal("foreign intent reached the publisher")
	}
}
