// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
)

type cnpgGuardStateTestStore struct {
	state store.CNPGKindWriterGuardState
	epoch string
}

func (s *cnpgGuardStateTestStore) ReadCNPGKindWriterGuard(_ context.Context, epoch string) (store.CNPGKindWriterGuardState, error) {
	if epoch != s.epoch {
		return store.CNPGKindWriterGuardState{}, dborderowner.ErrDenied
	}
	return s.state, nil
}

func (s *cnpgGuardStateTestStore) AdvanceCNPGKindWriterGuard(_ context.Context, epoch, action, nonce, claim string, until time.Time, body []byte) error {
	if epoch != s.epoch || nonce != s.state.ExchangeID || claim != "" || action != "lease" {
		return dborderowner.ErrDenied
	}
	s.state.Lease, s.state.LeaseExchangeID = body, nonce
	s.state.WitnessUntil = until
	return nil
}

func TestCNPGKindGuardStateSealsAndReadsTheExactSignedTranscript(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	epochUID, namespaceUID, apiUID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	pin := [32]byte{12}
	epoch := cnpgKindWriterFenceEpoch{APIServer: cnpgAuditAPIServerFile{Origin: "https://127.0.0.1:6443", UID: apiUID, SPKISHA256: hex.EncodeToString(pin[:])},
		Namespace:         cnpgAuditNamespaceFile{InstallationID: "iori-mvp", ClusterID: "iori-kind", Name: "prt-cnpg", UID: namespaceUID},
		CreateWebhookName: dbordereffect.CNPGKindWriterFenceWebhook}
	peer := cnpgGuardStatePeer{epoch: epoch, leaseKey: public}
	challenge := guardTestChallenge()
	receipts := guardTestReceipts(challenge)
	raw, err := json.Marshal(receipts)
	if err != nil {
		t.Fatal(err)
	}
	id := challenge.Nonces[0]
	fence := &cnpgKindWriterFenceAuthority{profile: cnpgKindWriterFenceProfile{AuditEpochUID: epochUID}}
	state := &cnpgGuardStateTestStore{epoch: epochUID, state: store.CNPGKindWriterGuardState{ExchangeID: id, Receipts: raw}}
	service := cnpgGuardStateAuthority{fence: fence, state: state}
	now := time.Now().UTC()
	lease := dbordereffect.CNPGWriterGuardLease{
		Mechanism: dbordereffect.CNPGWriterGuardOperationalFence, ID: uuid.NewString(), WebhookName: epoch.CreateWebhookName,
		Revision: dbordereffect.CNPGWriterGuardRevision{Name: "iori-controller-cnpg-create"},
		Namespace: dbordereffect.NamespaceTarget{ClusterID: "iori-kind", Namespace: "prt-cnpg", NamespaceUID: namespaceUID,
			Scope: dborderowner.Scope{InstallationID: "iori-mvp"}},
		APIServer:   dbordereffect.CNPGWriterGuardAPIServer{Origin: epoch.APIServer.Origin, UID: apiUID, SPKISHA256: pin},
		Writer:      dbordereffect.WriterIdentity{Username: "system:serviceaccount:prt-iori:iori-controller", UID: uuid.NewString()},
		ActiveSince: now.Add(-time.Second), IssuedAt: now, ValidUntil: now.Add(time.Minute),
	}
	for i, receipt := range receipts {
		lease.Probes[i] = dbordereffect.CNPGWriterGuardProbe{Nonce: receipt.Nonce, AuditID: receipt.AuditID, HTTPStatus: receipt.HTTPStatus,
			StartedAt: receipt.StartedAt, FinishedAt: receipt.FinishedAt, Response: receipt.Response}
	}
	sign := func(lease dbordereffect.CNPGWriterGuardLease) *dbordereffect.CNPGSignedWriterGuardLease {
		t.Helper()
		message, err := dbordereffect.CNPGWriterGuardLeaseProofBody(lease)
		if err != nil {
			t.Fatal(err)
		}
		return &dbordereffect.CNPGSignedWriterGuardLease{Lease: lease, Signature: ed25519.Sign(private, message)}
	}
	request := cnpgGuardStateRequest{Nonce: uuid.NewString(), Action: "lease", ExchangeID: id, Signed: sign(lease)}
	if _, err := service.exchange(t.Context(), peer, false, request); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("reader could publish the lease", err)
	}
	changed := lease
	changed.Probes[2].AuditID = uuid.NewString()
	wrong := request
	wrong.Signed = sign(changed)
	if _, err := service.exchange(t.Context(), peer, true, wrong); !errors.Is(err, store.ErrCNPGKindWriterGuardConflict) {
		t.Fatal("signed lease did not have to match the separate durable receipts", err)
	}
	if _, err := service.exchange(t.Context(), peer, true, request); err != nil {
		t.Fatal(err)
	}
	read := cnpgGuardStateRequest{Nonce: uuid.NewString(), Action: "read"}
	reply, err := service.exchange(t.Context(), peer, false, read)
	if err != nil || reply.ExchangeID != id || reply.Signed == nil || reply.Signed.Lease.ID != lease.ID || len(reply.Receipts) != 0 {
		t.Fatal("reader did not receive only the exact confirmed lease", err)
	}
	next := guardTestChallenge()
	state.state.ExchangeID, state.state.ExchangeUntil = next.Nonces[0], next.ExpiresAt
	state.state.Challenge, _ = json.Marshal(next)
	state.state.Receipts, _ = json.Marshal(guardTestReceipts(next))
	state.state.Requested = false // demand expired, but the next challenge remains open
	for _, witness := range []bool{false, true} {
		live, err := service.exchange(t.Context(), peer, witness, read)
		if err != nil || live.Signed == nil || live.ExchangeID != id || !live.Requested || live.Challenge != nil {
			t.Fatalf("pending exchange displaced the active lease: witness=%v %v", witness, err)
		}
		renew := cnpgGuardStateRequest{Nonce: uuid.NewString(), Action: "renewal", ExchangeID: id}
		pending, err := service.exchange(t.Context(), peer, witness, renew)
		if err != nil || pending.Signed != nil || pending.ExchangeID != next.Nonces[0] ||
			!sameCNPGGuardChallenge(pending.Challenge, &next) || (len(pending.Receipts) == 3) != witness {
			t.Fatalf("wrong renewal transcript: witness=%v %v", witness, err)
		}
		renew.ExchangeID = uuid.NewString()
		latest, err := service.exchange(t.Context(), peer, witness, renew)
		if err != nil || latest.Signed == nil || latest.ExchangeID != id || latest.Challenge != nil {
			t.Fatal("stale renewal did not converge on the active lease", err)
		}
	}
	state.state.WitnessUntil = now.Add(-time.Second)
	reply, err = service.exchange(t.Context(), peer, false, read)
	if err != nil || reply.Signed != nil {
		t.Fatal("expired witness authorized reader", err)
	}
}
