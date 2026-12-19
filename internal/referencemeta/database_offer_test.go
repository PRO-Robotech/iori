// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package referencemeta

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

type databaseOfferFunc func(context.Context, DatabaseOfferCheck) (DatabaseOfferObservation, error)

func (f databaseOfferFunc) CheckDatabaseOffer(ctx context.Context, check DatabaseOfferCheck) (DatabaseOfferObservation, error) {
	return f(ctx, check)
}

var databaseOfferRegistration = time.Date(2025, 12, 1, 1, 0, 0, 123456000, time.UTC)

var databaseOfferAddress = store.Address{
	AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
	ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001",
}

func TestDatabaseOfferUsesThePinnedDeclarationOwner(t *testing.T) {
	fixture := newTLSFixture(t)
	peer, certificate := databaseOwnerTestRole(t, fixture, ioriIdentity, DatabaseDeclarationRole)
	actor := testActor()
	actor.AccountID = databaseOfferAddress.AccountID
	const rpc = ioriv1.EnvironmentService_ReplaceSpec_FullMethodName
	var offers, bindings, verifies atomic.Int32
	handler, err := NewDatabaseOwnerHandler(DatabaseOwnerConfig{
		InstallationID: testInstallation, Peers: []DatabaseOwnerPeer{peer},
		Declaration: databaseDeclarationFunc(func(_ context.Context, input DatabaseDeclarationCheck) ([]service.BindingResult, error) {
			bindings.Add(1)
			return nil, errors.New("bind mode reached")
		}),
		Offers: databaseOfferFunc(func(_ context.Context, input DatabaseOfferCheck) (DatabaseOfferObservation, error) {
			offers.Add(1)
			want := DatabaseDeclarationActor{
				SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID, ACRLevel: actor.Level, ExpiresAt: actor.ExpiresAt,
			}
			if input.InstallationID != testInstallation || input.Peer != peer || input.RPC != rpc ||
				!input.EnvironmentVersion.Equal(databaseOfferRegistration) || input.Class != spec.DatabaseClassPostgresSmall || input.Actor != want || verifies.Load() != 1 {
				t.Error("offer lost its pinned installation, original actor, requested class or RPC")
			}
			if input.Address != databaseOfferAddress {
				return DatabaseOfferObservation{}, nil
			}
			return DatabaseOfferObservation{Available: true, ExpiresAt: time.Now().UTC().Add(time.Second)}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	transport := fixture.serve(t, ownerIdentity, handler.ServeHTTP)
	transport.ClientCertificate = certificate
	verify := verifierFunc(func(_ context.Context, original access.Actor) error {
		if original != actor {
			t.Error("revalidation used an unexpected original actor")
		}
		verifies.Add(1)
		return nil
	})
	client, err := NewDatabases(testInstallation, transport, verify)
	if err != nil {
		t.Fatal(err)
	}
	until, err := client.CheckDatabaseOffer(t.Context(), actor, databaseOfferAddress, databaseOfferRegistration, rpc, spec.DatabaseClassPostgresSmall)
	if err != nil || !time.Now().Before(until) || verifies.Load() != 2 || bindings.Load() != 0 || offers.Load() != 1 {
		t.Fatalf("positive provider confirmation got expiry %v, %v, offers %d, bindings %d, actor checks %d",
			until, err, offers.Load(), bindings.Load(), verifies.Load())
	}

	neighbor := databaseOfferAddress
	neighbor.EnvironmentID = "ien-00000000000000002"
	verifies.Store(0)
	until, err = client.CheckDatabaseOffer(t.Context(), actor, neighbor, databaseOfferRegistration, rpc, spec.DatabaseClassPostgresSmall)
	if err != nil || !until.IsZero() || verifies.Load() != 1 || offers.Load() != 2 {
		t.Fatal("an adjacent Environment inherited the offer")
	}

	request := databaseOfferRequest{Version: databaseOfferVersion, RequestID: uuid.NewString(), Class: spec.DatabaseClassPostgresSmall, EnvironmentVersion: databaseOfferRegistration.Format(time.RFC3339Nano), Scope: wireScope{
		InstallationID: testInstallation, Address: wireAddress(databaseOfferAddress), RPC: rpc,
		Actor: wireActor{SubjectID: actor.SubjectID, ClientID: actor.ClientID, AccountID: actor.AccountID,
			ACRLevel: actor.Level, ExpiresAt: actor.ExpiresAt.UTC().Format(time.RFC3339)},
	}}
	raw, err := encodeDatabaseWorkload(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{
		bytes.Replace(raw, []byte(`"version":3`), []byte(`"version":1`), 1),
		bytes.Replace(raw, []byte(`"version":3`), []byte(`"version":3,"version":3`), 1),
		bytes.Replace(raw, []byte(`"version":3`), []byte(`"version":3,"items":[]`), 1),
		bytes.Replace(raw, []byte(databaseOfferRegistration.Format(time.RFC3339Nano)), []byte("2025-12-01T01:00:00.1234567Z"), 1),
		bytes.Replace(raw, []byte(databaseOfferAddress.ProjectID), []byte("*"), 1),
		bytes.Replace(raw, []byte(testInstallation), []byte("foreign-installation"), 1),
	} {
		if reply, err := client.transport.Post(t.Context(), input); reply != nil || err == nil {
			t.Fatal("mixed or invalid provider offer reached a declaration authority")
		}
	}
	if offers.Load() != 2 || bindings.Load() != 0 {
		t.Fatal("invalid provider offers ran either authorization")
	}
}

func TestDatabaseOfferRejectsUnverifiedProviderReplies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*databaseOfferReply)
	}{
		{name: "different registration", change: func(r *databaseOfferReply) {
			r.EnvironmentVersion = databaseOfferRegistration.Add(time.Microsecond).Format(time.RFC3339Nano)
		}},
		{name: "different request", change: func(r *databaseOfferReply) { r.RequestID = uuid.NewString() }},
		{name: "different class", change: func(r *databaseOfferReply) { r.Class = "other" }},
		{name: "different environment", change: func(r *databaseOfferReply) { r.Scope.Address.EnvironmentID = "ien-00000000000000002" }},
		{name: "expired", change: func(r *databaseOfferReply) { r.ExpiresAt = new(time.Now().UTC().Add(-time.Second)) }},
		{name: "unbounded", change: func(r *databaseOfferReply) { r.ExpiresAt = nil }},
		{name: "excessive freshness", change: func(r *databaseOfferReply) { r.ExpiresAt = new(time.Now().UTC().Add(time.Minute)) }},
		{name: "incorrect positive denial", change: func(r *databaseOfferReply) { r.Result = missingOrMismatch }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actor := testActor()
			actor.AccountID = databaseOfferAddress.AccountID
			var checks atomic.Int32
			fixture := newTLSFixture(t)
			transport := fixture.serve(t, ownerIdentity, func(w http.ResponseWriter, r *http.Request) {
				var request databaseOfferRequest
				rawRequest, err := io.ReadAll(io.LimitReader(r.Body, databaseOfferMax))
				if err != nil || r.URL.RequestURI() != DatabasePath || !jwsv1.DecodeCanonical(rawRequest, &request) {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				reply := databaseOfferReply{databaseOfferRequest: request, Result: confirmed, ExpiresAt: new(time.Now().UTC().Add(time.Second))}
				tc.change(&reply)
				raw, err := encodeDatabaseWorkload(reply)
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(raw)
			})
			client, err := NewDatabases(testInstallation, transport, verifierFunc(func(_ context.Context, _ access.Actor) error {
				checks.Add(1)
				return nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			got, err := client.CheckDatabaseOffer(t.Context(), actor, databaseOfferAddress, databaseOfferRegistration, ioriv1.EnvironmentService_ValidateSpec_FullMethodName,
				spec.DatabaseClassPostgresSmall)
			if !got.IsZero() || err == nil || checks.Load() != 1 {
				t.Fatalf("unverified reply was accepted: %v, %v, %d checks", got, err, checks.Load())
			}
		})
	}
}

func TestDatabaseOfferRequiresConfiguredAvailabilityAuthority(t *testing.T) {
	fixture := newTLSFixture(t)
	peer, certificate := databaseOwnerTestRole(t, fixture, ioriIdentity, DatabaseDeclarationRole)
	handler, err := NewDatabaseOwnerHandler(DatabaseOwnerConfig{
		InstallationID: testInstallation, Peers: []DatabaseOwnerPeer{peer},
		Declaration: databaseDeclarationFunc(func(context.Context, DatabaseDeclarationCheck) ([]service.BindingResult, error) {
			t.Error("availability query reached the binding declaration callback")
			return nil, errors.New("unexpected binding lookup")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	trust := fixture.serve(t, ownerIdentity, handler.ServeHTTP)
	trust.ClientCertificate = certificate
	client, err := NewDatabases(testInstallation, trust, verifierFunc(func(context.Context, access.Actor) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	actor := testActor()
	actor.AccountID = databaseOfferAddress.AccountID
	expiresAt, err := client.CheckDatabaseOffer(t.Context(), actor, databaseOfferAddress, databaseOfferRegistration,
		ioriv1.EnvironmentService_ValidateSpec_FullMethodName, spec.DatabaseClassPostgresSmall)
	if !expiresAt.IsZero() || apierror.SourceOf(err) != apierror.SourceDatabaseResolver {
		t.Fatalf("old declaration owner served an unconfigured offer: %v, %v", expiresAt, err)
	}
}
