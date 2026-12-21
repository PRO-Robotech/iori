// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/controlpull"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/google/uuid"
)

func TestCNPGKindPublishedProfileUsesOnlyItsControllerExchange(t *testing.T) {
	profile, order, material := cnpgKindOrderObservationFixture(t)
	profile.ExporterTLS = true
	ns := profile.Namespace
	epoch, qualifier := uuid.NewString(), uuid.NewString()
	pin := sha256.Sum256([]byte("API listener"))
	var calls atomic.Int32
	var stale atomic.Bool
	queue := startInfrastructureAPI(t, func(ctx context.Context, raw []byte, confirm controlpull.Confirm) ([]byte, error) {
		var q infrastructureRequest
		if !decodeDatabaseOwnerPacket(raw, &q) || q.Operation != controlProfile || q.ServingPin != pin ||
			q.Profile == nil || q.Profile.Namespace != ns || q.Profile.EpochUID != epoch ||
			q.Query != nil || q.PeerPin != ([32]byte{}) || confirm != nil {
			return nil, dborderowner.ErrDenied
		}
		calls.Add(1)
		f := cnpgProfilePublication{Profile: profile, RestrictRuntimeHBA: true, EpochUID: epoch, Nonce: q.Profile.Nonce, ValidUntil: time.Now().UTC().Add(time.Second)}
		if stale.Load() {
			f.Nonce = uuid.NewString()
		}
		return json.Marshal(infrastructureResult{Operation: q.Operation, Serving: q.ServingPin, Profile: &f})
	})
	peer := cnpgGuardStatePeer{epoch: cnpgKindWriterFenceEpoch{Namespace: cnpgAuditNamespaceFile{
		InstallationID: ns.Scope.InstallationID, ClusterID: ns.ClusterID, Name: ns.Namespace, UID: ns.NamespaceUID}}}
	api := cnpgKindQualificationAuthority{peers: &cnpgKindWriterFenceAuthority{
		lifetime: t.Context(), tasks: queue, servingPin: pin,
		profile: cnpgKindWriterFenceProfile{AuditEpochUID: epoch, QualifierUID: qualifier},
	}}
	client := func(ctx context.Context, request cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
		request.Nonce = uuid.NewString()
		return api.exchange(ctx, peer, false, cnpgKindCaptureCaller, request)
	}
	// A proxy with no Kubernetes origin, credentials, roots or metadata
	// callbacks must be able to serve the installed profile.
	cnpg := &AssignmentDatabaseCNPG{file: assignmentDatabaseCNPGFile{
		Mode: assignmentCNPGPublishedMode, Kubernetes: qualificationKube{ManagedQualification: true},
	}}
	cfg := AssignmentDatabaseQualificationReadConfig{CNPG: cnpg, published: &cnpgIssuerObservations{
		profile: publishedCNPGProfile(client, epoch),
		order: cnpgKindOrderObservations{
			server: func(_ context.Context, p dbordereffect.CNPGOrderPlanProfile, o dborderowner.EffectOrder, _ dborderowner.QualificationOrder) (string, error) {
				if p != profile || o != order {
					return "", dborderowner.ErrDenied
				}
				return material.ServerTLSSecret.UID, nil
			},
			migration: func(context.Context, dbordereffect.CNPGOrderPlanProfile, dborderowner.EffectOrder) (dbordereffect.CNPGMigrationNativeObservation, error) {
				return material, nil
			},
		},
	}}
	withoutSource := cfg
	withoutSource.published = nil
	if _, err := withoutSource.observations(ns); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("publication without its configured source was accepted", err)
	}
	mixed := cfg
	mixed.CNPG = &AssignmentDatabaseCNPG{}
	if _, err := mixed.observations(ns); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("mixed a native profile with published observations", err)
	}
	observations, err := cfg.observations(ns)
	if err != nil {
		t.Fatal(err)
	}
	got, err := observations.read(t.Context())
	if err != nil || got != profile {
		t.Fatalf("profile (HBA=%t metrics=%t) differs after projection: %v", got.RestrictRuntimeHBA, got.ExporterTLS, err)
	}
	if id, err := observations.publishedServer(t.Context(), got, order, observedQualificationOrder(order)); err != nil || id != material.ServerTLSSecret.UID {
		t.Fatal("unexpected TLS identity", err)
	}
	if _, err := observations.migration(); err == nil {
		t.Fatal("accepted an unenrolled migration")
	}
	stale.Store(true)
	if _, err := observations.read(t.Context()); err == nil || calls.Load() != 2 {
		t.Fatal("accepted a prior observation")
	}
	stale.Store(false)
	other := ns
	other.NamespaceUID = uuid.NewString()
	if _, _, err := cfg.published.profile(t.Context(), other); err == nil || calls.Load() != 2 {
		t.Fatal("queried a different namespace lifetime")
	}
	if _, _, err := publishedCNPGProfile(client, uuid.NewString())(t.Context(), ns); err == nil {
		t.Fatal("accepted a different epoch")
	}
	request := cnpgKindQualificationStateRequest{Action: "profile", Profile: &ns, Nonce: uuid.NewString()}
	if _, err := api.exchange(t.Context(), peer, false, cnpgKindReaderURI, request); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("writer requested issuer observation", err)
	}
	if _, err := api.exchange(t.Context(), peer, true, qualificationCaptureTargetURI, request); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("capture requested issuer observation", err)
	}
	if calls.Load() != 3 {
		t.Fatal("another actor reached the controller")
	}
}

func TestCNPGKindPublishedProfileBindsScopeLifetimeAndWireType(t *testing.T) {
	profile, _, _ := cnpgKindOrderObservationFixture(t)
	profile.ExporterTLS = true
	nonce, epoch := uuid.NewString(), uuid.NewString()
	valid := cnpgProfilePublication{Profile: profile, RestrictRuntimeHBA: true, EpochUID: epoch, Nonce: nonce, ValidUntil: time.Now().UTC().Add(time.Second)}
	for name, change := range map[string]func(*cnpgKindQualificationStateResponse){
		"expired":   func(r *cnpgKindQualificationStateResponse) { r.Profile.ValidUntil = time.Now() },
		"unbounded": func(r *cnpgKindQualificationStateResponse) { r.Profile.ValidUntil = time.Now().Add(time.Minute) },
		"epoch":     func(r *cnpgKindQualificationStateResponse) { r.Profile.EpochUID = uuid.NewString() },
		"challenge": func(r *cnpgKindQualificationStateResponse) { r.Nonce = uuid.NewString() },
		"scope": func(r *cnpgKindQualificationStateResponse) {
			r.Profile.Profile.Namespace.Scope.Address.AccountID = "another"
		},
		"namespace": func(r *cnpgKindQualificationStateResponse) {
			r.Profile.Profile.Namespace.NamespaceUID = uuid.NewString()
		},
		"HBA":      func(r *cnpgKindQualificationStateResponse) { r.Profile.RestrictRuntimeHBA = false },
		"exporter": func(r *cnpgKindQualificationStateResponse) { r.Profile.Profile.ExporterTLS = false },
		"pending":  func(r *cnpgKindQualificationStateResponse) { r.Pending = []cnpgKindQualificationSelector{{}} },
		"metadata": func(r *cnpgKindQualificationStateResponse) { r.Metadata = &cnpgKindTLSMetadataProof{} },
		"empty":    func(r *cnpgKindQualificationStateResponse) { r.Profile = nil },
	} {
		t.Run(name, func(t *testing.T) {
			read := publishedCNPGProfile(func(context.Context, cnpgKindQualificationStateRequest) (cnpgKindQualificationStateResponse, error) {
				f := valid
				result := cnpgKindQualificationStateResponse{Nonce: nonce, Profile: &f}
				change(&result)
				return result, nil
			}, epoch)
			if p, until, err := read(t.Context(), profile.Namespace); err == nil || !until.IsZero() || p != (dbordereffect.CNPGOrderPlanProfile{}) {
				t.Fatal("accepted invalid published state")
			}
		})
	}
	q := cnpgKindQualificationStateRequest{Nonce: nonce, Action: "profile", Profile: &profile.Namespace}
	if !q.allowed(false) || q.allowed(true) {
		t.Fatal("incorrect profile caller")
	}
	for _, change := range []func(*cnpgKindQualificationStateRequest){
		func(q *cnpgKindQualificationStateRequest) { q.Action = "request" },
		func(q *cnpgKindQualificationStateRequest) { q.Profile = nil },
		func(q *cnpgKindQualificationStateRequest) { q.Claim = uuid.NewString() },
		func(q *cnpgKindQualificationStateRequest) { q.Selector = &cnpgKindQualificationSelector{} },
		func(q *cnpgKindQualificationStateRequest) { q.Material = &cnpgKindMaterialEvidence{} },
	} {
		invalid := q
		change(&invalid)
		if invalid.allowed(false) || invalid.allowed(true) {
			t.Fatal("accepted mixed profile and capture request")
		}
	}
}
