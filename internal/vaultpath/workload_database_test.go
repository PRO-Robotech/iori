// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultpath

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadgrant"
)

func TestGuardKeepsDatabaseGrantOutOfThePrimaryVault(t *testing.T) {
	const dbPath = "iori-d5-kv/data/credentials/order"
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name                                                                                   string
		managed, noWitness, duplicate, badVersion, denied, expired, ledgerFailure, readFailure bool
		want                                                                                   int
		admitted, reads                                                                        int
	}{
		{name: "exact", want: 200, admitted: 1, reads: 1},
		{name: "managed endpoint", managed: true, want: 403},
		{name: "no witness", noWitness: true, want: 403},
		{name: "duplicate witness", duplicate: true, want: 403},
		{name: "not first version", badVersion: true, want: 403},
		{name: "grant revoked", denied: true, want: 503},
		{name: "evidence expired", expired: true, want: 503},
		{name: "WAL unavailable", ledgerFailure: true, want: 503},
		{name: "data unavailable", readFailure: true, want: 503, admitted: 1, reads: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, trust := newHandlerTest(t, http.MethodGet, http.StatusOK, "{}")
			trust.endpoint.Namespace, trust.endpoint.KVMount = "", "iori-d5-kv"
			base.config.Endpoint = trust.endpoint
			trust.actor.SubjectID = "service_account:sva00000000000000001"
			trust.actor.ClientID = "soc00000000000000001"
			f := &workloadRouteFixture{handlerTrust: trust, allow: true, request: workloadgrant.Request{
				AttemptID: handlerAttempt, Deadline: trust.deadline, Keys: []string{"dsn"}, Endpoint: trust.endpoint,
				Reference: workloaddelivery.Reference{Path: dbPath, Version: "1"}, DatabaseBindingDigests: []string{digest},
				Approval: workloadgrant.Approval{ServiceAccountID: "sva00000000000000001", ClientID: trust.actor.ClientID},
			}}
			if tc.noWitness {
				f.request.DatabaseBindingDigests = nil
			}
			if tc.duplicate {
				f.request.DatabaseBindingDigests = []string{digest, digest}
			}
			if tc.badVersion {
				f.request.Reference.Version = "2"
			}
			if tc.ledgerFailure {
				trust.consumeErr = errors.New("WAL unavailable")
			}
			reads := 0
			grant := func(ctx context.Context, approval workloadgrant.Approval, ref workloaddelivery.Reference, keys, pins []string) (DatabaseReadPermit, error) {
				if ctx.Err() != nil || approval != f.request.Approval || ref != f.request.Reference ||
					!slices.Equal(keys, []string{"dsn"}) || !slices.Equal(pins, []string{digest}) {
					t.Fatal("selection differs from signed operation")
				}
				if tc.denied {
					return DatabaseReadPermit{}, errors.New("unavailable")
				}
				expiry := time.Now().Add(time.Second)
				if tc.expired {
					expiry = time.Now().Add(-time.Second)
				}
				return DatabaseReadPermit{ValidUntil: expiry, Read: func(ctx context.Context) ([]string, error) {
					reads++
					until, ok := ctx.Deadline()
					if !ok || until.After(expiry) || trust.admissions.Load() != 1 {
						t.Fatal("read before consume or outside permit")
					}
					if tc.readFailure {
						return []string{"must-be-withheld"}, errors.New("failed")
					}
					return []string{"selected"}, nil
				}}, nil
			}
			handler, err := NewDatabaseWorkloadHandler(base.config, f, f, f, f, grant)
			if tc.managed {
				handler, err = NewWorkloadHandler(base.config, f, f, f, f)
			}
			if err != nil {
				t.Fatal(err)
			}
			send := func() *httptest.ResponseRecorder {
				r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/"+dbPath+"?version="+f.request.Reference.Version, nil)
				r.TLS = handlerClientTLS(t)
				r.Header.Set(TokenHeader, "Bearer "+handlerToken)
				r.Header.Set(ProofHeader, handlerProof)
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, r)
				return w
			}
			w := send()
			if w.Code != tc.want || reads != tc.reads || int(trust.admissions.Load()) != tc.admitted || trust.dispatched.Load() != 0 ||
				strings.Contains(w.Body.String(), "must-be-withheld") {
				t.Fatalf("status %d, consumed %d, reads %d", w.Code, trust.admissions.Load(), reads)
			}
			if w.Code == http.StatusOK {
				var receipt workloadReceipt
				if !jwsv1.DecodeCanonical(w.Body.Bytes(), &receipt) || !slices.Equal(receipt.Values, []string{"selected"}) {
					t.Fatal("incorrect delivery receipt")
				}
				if again := send(); again.Code != http.StatusConflict || reads != 1 || trust.dispatched.Load() != 0 || strings.Contains(again.Body.String(), "selected") {
					t.Fatal("replay caused a second read")
				}
			}
		})
	}
}
