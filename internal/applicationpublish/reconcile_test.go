// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package applicationpublish

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/ids"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/store"
)

type importQueueFixture struct {
	t                *testing.T
	row              store.ImageImportClaim
	registration     store.Registration
	allow            bool
	authErr, readErr error
	claims, checks   int
	reads            int
	changePermit     bool
	progress         store.ImageImportProgress
}

func newImportQueueFixture(t *testing.T) *importQueueFixture {
	address := store.Address{AccountID: testAccount, ProjectID: "prj0123456789abcdefg", ApplicationID: testApp}
	version := time.Now().Truncate(time.Microsecond)
	return &importQueueFixture{
		t: t, allow: true,
		registration: store.Registration{Address: address, NativeSourceVersion: version, Confirmed: true, ParentConfirmed: true},
		row: store.ImageImportClaim{
			ID: "fixture", State: "pending", RequestedBy: testSubject, Until: time.Now().UTC().Add(20 * time.Second),
			Intent: store.ImageImportIntent{Installation: KindInstallationID, Address: address, Digest: testDigest, Source: testImport},
			Permit: store.ImageImportPermit{ID: ids.NewID("req"), Subject: testSubject, TokenID: "private-token-id",
				Expires: time.Now().Add(time.Minute), RegistrationVersion: version},
		},
	}
}

func (f *importQueueFixture) GetRegistration(context.Context, string, string) (store.Registration, error) {
	return f.registration, nil
}

func (f *importQueueFixture) CheckQueuedImageImport(_ context.Context, subject, tokenID, app string, deadline time.Time) (bool, error) {
	f.checks++
	if subject != f.row.Permit.Subject || tokenID != f.row.Permit.TokenID || app != testApp || !deadline.Equal(f.row.Permit.Expires) {
		f.t.Fatal("unexpected scope for exact image admission")
	}
	return f.allow, f.authErr
}

func (f *importQueueFixture) ClaimImageImports(_ context.Context, installation, id string) ([]store.ImageImportClaim, error) {
	f.claims++
	f.row.ID = id
	if installation != f.row.Intent.Installation {
		f.t.Fatal("unexpected installation")
	}
	return []store.ImageImportClaim{f.row}, nil
}

func (f *importQueueFixture) ReadImageImportClaim(_ context.Context, installation string, address store.Address, digest, claimID string) (store.ImageImportClaim, error) {
	f.reads++
	intent := f.row.Intent
	if installation != intent.Installation || address != intent.Address || digest != intent.Digest || claimID != f.row.ID {
		return store.ImageImportClaim{}, store.ErrImageImportClaimLost
	}
	row := f.row
	if f.changePermit && f.reads == 2 {
		row.Permit.TokenID = "different-token-id"
	}
	return row, f.readErr
}

func (f *importQueueFixture) FinishImageImport(_ context.Context, claim store.ImageImportClaim, progress store.ImageImportProgress) error {
	if claim != f.row {
		f.t.Fatal("completion changed the immutable import intent or claim")
	}
	f.progress = progress
	return nil
}

func (f *importQueueFixture) authority() *Authority {
	f.t.Helper()
	a, err := NewAuthority(testSource, KindInstallationID, f, f, f)
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

func TestImageClaimEndpointRejectsBearerAndOtherPeers(t *testing.T) {
	f := newImportQueueFixture(t)
	handler := f.authority().handler()
	for _, tc := range []struct {
		peer   *tls.ConnectionState
		bearer string
		status int
	}{
		{nil, "", 403}, {peer(t, AuthorityURI), "", 403},
		{peer(t, PublisherClientURI), "Bearer opaque-session", 403},
		{peer(t, PublisherClientURI), "", 200},
	} {
		r := request(http.MethodPost, AuthorityPath, queueRequest{Operation: "claim"})
		r.TLS = tc.peer
		r.Header.Del("Authorization")
		if tc.bearer != "" {
			r.Header.Set("Authorization", tc.bearer)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status || bytes.Contains(w.Body.Bytes(), []byte(f.row.Permit.TokenID)) {
			t.Fatalf("unexpected image claim response %d", w.Code)
		}
	}
	if f.claims != 1 {
		t.Fatalf("unexpected number of authenticated claims: %d", f.claims)
	}
}

func TestImageMutationPermitsConfirmScopedSQLAndCurrentKaname(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edit    func(*importQueueFixture, *Claim)
		status  int
		allowed bool
	}{
		{"exact claim", func(*importQueueFixture, *Claim) {}, 200, true},
		{"foreign installation", func(_ *importQueueFixture, c *Claim) { c.Installation = "foreign" }, 400, false},
		{"another image", func(_ *importQueueFixture, c *Claim) { c.Source = testSource + "/iori/imports/other@" + testDigest }, 409, false},
		{"expired session", func(f *importQueueFixture, _ *Claim) { f.row.Permit.Expires = time.Now().Add(-time.Second) }, 200, false},
		{"changed registration", func(f *importQueueFixture, _ *Claim) {
			f.registration.NativeSourceVersion = f.registration.NativeSourceVersion.Add(time.Second)
		}, 200, false},
		{"revoked grant", func(f *importQueueFixture, _ *Claim) { f.allow = false }, 200, false},
		{"revoked session", func(f *importQueueFixture, _ *Claim) { f.authErr = access.ErrUnauthenticated }, 200, false},
		{"unavailable Kaname", func(f *importQueueFixture, _ *Claim) { f.authErr = access.ErrUnavailable }, 503, false},
		{"unconfirmed WAL", func(f *importQueueFixture, _ *Claim) { f.readErr = errors.New("WAL failed") }, 503, false},
		{"replacement after authorization", func(f *importQueueFixture, _ *Claim) { f.changePermit = true }, 409, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportQueueFixture(t)
			item := wireClaim(f.row)
			tc.edit(f, &item)
			r := request(http.MethodPost, AuthorityPath, queueRequest{Operation: operationCreate, Claim: &item})
			r.Header.Del("Authorization")
			r.TLS = peer(t, PublisherClientURI)
			w := httptest.NewRecorder()
			f.authority().handler().ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("got %d want %d", w.Code, tc.status)
			}
			if tc.status != 200 {
				return
			}
			var reply permitReply
			if !Decode(w.Body.Bytes(), &reply) || tc.allowed != !reply.Until.IsZero() {
				t.Fatal("unexpected permit")
			}
			if tc.allowed && (f.checks != 1 || f.reads != 2 || reply.Until.After(time.Now().Add(PermitLifetime))) {
				t.Fatal("permit was not confirmed before and after exact Kaname revalidation")
			}
		})
	}
}
