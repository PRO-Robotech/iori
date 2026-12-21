//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
)

func TestDatabaseLoginMetadataThroughInfrastructureController(t *testing.T) {
	s := workloadFactFixture().Scope
	access, data := databaseLoginTestAccess(t, s)
	read := dborderowner.OpenBaoBindingRead{Scope: data.Scope, Vault: data.Vault, Version: "1",
		Path: databaseLoginMount + "/subkeys/orders/" + data.Enrollment.SourceID}
	pin, err := kindidentity.BaoDatabaseMetadataPin(read, databaseLoginPrefix, access.Enrollment, data.ServerSPKISHA256)
	if err != nil {
		t.Fatal(err)
	}
	intent := databaseMetadataIntent{Component: access.Scope.ComponentID, Target: s.Target, Cluster: s.Cluster, Pin: pin}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const token = "fixture.subkeys"
	var changedNamespace, changedEnrollment atomic.Bool
	var signed, issued atomic.Int32
	controller := &infrastructureReconciler{database: &databaseLoginController{
		scope: s, component: intent.Component,
		metadata: func(ctx context.Context, actual dborderowner.OpenBaoBindingFenceRequest, lease databaseMetadataLease) (dborderowner.OpenBaoBindingCredential, error) {
			var none dborderowner.OpenBaoBindingCredential
			if actual != pin {
				t.Error("foreign metadata request reached the issuer")
				return none, dborderowner.ErrDenied
			}
			if _, err := rand.Read(actual.Challenge[:]); err != nil {
				return none, err
			}
			if changedNamespace.Load() {
				actual.NamespaceID = "other"
			}
			proof, err := lease(ctx, actual)
			if err != nil {
				return none, err
			}
			msg, err := dborderowner.OpenBaoBindingFenceLeaseProofBody(proof.Lease)
			if err != nil || proof.Lease.Request != actual || !ed25519.Verify(pub, msg, proof.Signature) {
				t.Error("metadata issuer did not receive its exact signed challenge")
				return none, dborderowner.ErrDenied
			}
			issued.Add(1)
			credential := dborderowner.OpenBaoBindingCredential{Read: read, Enrollment: access.Enrollment, Token: token, ExpiresAt: time.Now().Add(500 * time.Millisecond).UTC()}
			if changedEnrollment.Load() {
				credential.Enrollment.MountAccessor = "kv_other"
			}
			return credential, nil
		},
	}}
	tasks := startInfrastructureAPI(t, controller.reconcile)
	client := databaseLoginTestClient(t, &workloadObservationAPI{lifetime: t.Context(), scope: s, databaseComponent: intent.Component, tasks: tasks, slots: make(chan struct{}, 8)}, apiruntime.WorkloadObservationCaller)
	var previous dborderowner.OpenBaoBindingSignedFenceLease
	sign := func(ctx context.Context, q dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error) {
		expected := pin
		expected.Challenge = q.Challenge
		if q != expected || q.Challenge == ([32]byte{}) {
			t.Error("unexpected selector passed to the lease authority")
		}
		now := time.Now().UTC()
		proof := dborderowner.OpenBaoBindingSignedFenceLease{Lease: dborderowner.OpenBaoBindingFenceLease{Request: q, IssuedAt: now, ValidUntil: now.Add(12 * time.Second)}}
		msg, err := dborderowner.OpenBaoBindingFenceLeaseProofBody(proof.Lease)
		if err != nil {
			return proof, err
		}
		signed.Add(1)
		proof.Signature = ed25519.Sign(priv, msg)
		previous = proof
		return proof, ctx.Err()
	}
	login := func(m databaseMetadataIntent, f databaseMetadataLease) (dborderowner.OpenBaoBindingCredential, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		return client.loginMetadata(ctx, m, f)
	}
	credential, err := login(intent, sign)
	if err != nil || credential.Read != read || credential.Enrollment != access.Enrollment || credential.Token != token ||
		!time.Now().Before(credential.ExpiresAt) || signed.Load() != 1 || issued.Load() != 1 {
		t.Fatalf("metadata login failed: %v", err)
	}
	reject := func(m databaseMetadataIntent, f databaseMetadataLease) {
		t.Helper()
		if got, err := login(m, f); err == nil || got != (dborderowner.OpenBaoBindingCredential{}) {
			t.Fatal("rejected metadata exchange returned a credential")
		}
	}
	reject(intent, func(context.Context, dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error) {
		return previous, nil
	})
	changedNamespace.Store(true)
	reject(intent, sign)
	changedNamespace.Store(false)
	for _, mutate := range []func(*databaseMetadataIntent){
		func(m *databaseMetadataIntent) { m.Cluster = "elsewhere" },
		func(m *databaseMetadataIntent) { m.Target = "another-target" },
		func(m *databaseMetadataIntent) { m.Component = "another-component" },
		func(m *databaseMetadataIntent) { m.Pin.Enrollment.Enrollment.Read.Path = access.Path },
		func(m *databaseMetadataIntent) { m.Pin.Enrollment.Enrollment.Read.Version = "2" },
		func(m *databaseMetadataIntent) { m.Pin.Enrollment.Enrollment.Read.Vault.Namespace = "other" },
		func(m *databaseMetadataIntent) { m.Pin.Challenge = [32]byte{1} },
	} {
		q := intent
		mutate(&q)
		reject(q, sign)
	}
	if signed.Load() != 1 || issued.Load() != 1 {
		t.Fatal("foreign or replayed request reached the signer or generated a token")
	}
	changedEnrollment.Store(true)
	reject(intent, sign)
	if signed.Load() != 2 || issued.Load() != 2 {
		t.Fatal("altered publication did not reach the final enrollment check")
	}
	mixed := databaseLoginIntent{Version: 1, Deadline: time.Now().Add(time.Second), Data: &databaseDataIntent{Access: access, Pin: data}, Metadata: &intent}
	if mixed.valid(s, intent.Component, time.Now()) {
		t.Fatal("accepted mixed data and metadata scopes")
	}
}
