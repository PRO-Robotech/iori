// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func confirmedAuditPublicationFixture() *cnpgKindPublication {
	p := new(cnpgKindPublication)
	until := time.Now().Add(time.Minute)
	p.validUntil.Store(&until)
	return p
}

type auditPublicationFixture struct {
	operator   string
	failure    error
	reconciles atomic.Int32
}

func (f *auditPublicationFixture) OpenBao(context.Context) (string, string, string, error) {
	return "approval", f.operator, "server", nil
}

func (f *auditPublicationFixture) Seal(_ context.Context, epoch, source string, pins map[string]string) error {
	if epoch == "" || len(source) != 64 || pins["approval.ed25519"] != "approval" {
		return errors.New("wrong publication")
	}
	f.reconciles.Add(1)
	return f.failure
}

func TestCNPGKindPublicationFollowsObservedEpochAndRecovers(t *testing.T) {
	initial := dbordereffect.CNPGKindAuditStart{Source: [32]byte{1}}
	current := initial
	f := &auditPublicationFixture{operator: "operator", failure: errors.New("readback unavailable")}
	pins := map[string]string{"approval.ed25519": "approval"}
	pub := newCNPGKindPublication(f, cnpgKindAuditBootstrap{}, func() (dbordereffect.CNPGKindAuditStart, error) { return current, nil },
		initial, pins, "operator", "server")
	pins["approval.ed25519"] = "replaced"
	a := cnpgAuditCutAuthority{publication: pub}
	if a.publicationReady() || f.reconciles.Load() != 0 {
		t.Fatal("bootstrap ran an imperative write")
	}
	if pub.step(t.Context()) != cnpgPublicationRetry || a.publicationReady() {
		t.Fatal("failed readback marked ready")
	}
	f.failure = nil
	if pub.step(t.Context()) != cnpgPublicationPeriod || !a.publicationReady() {
		t.Fatal("recovery not observed")
	}
	current.Source[1] = 1
	if pub.step(t.Context()) != cnpgPublicationRetry || a.publicationReady() {
		t.Fatal("changed epoch accepted")
	}
	current = initial
	f.operator = "changed"
	if pub.step(t.Context()) != cnpgPublicationRetry || a.publicationReady() || f.reconciles.Load() != 2 {
		t.Fatal("replaced issuer accepted")
	}
	f.operator = "operator"
	pub.step(t.Context())
	if !a.publicationReady() || f.reconciles.Load() != 3 {
		t.Fatal("stable source was not reconciled again")
	}
	stale := time.Now().Add(-time.Second)
	pub.validUntil.Store(&stale)
	rec := httptest.NewRecorder()
	a.serveOps(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || f.reconciles.Load() != 3 {
		t.Fatal("probe wrote or trusted a stale result")
	}
	reader := cnpgKindReader{audit: &a}
	rec = httptest.NewRecorder()
	reader.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, assignmentCNPGMaterialPath, nil))
	if rec.Code != http.StatusServiceUnavailable || f.reconciles.Load() != 3 {
		t.Fatal("read RPC drove publication")
	}
}

func TestCNPGKindPublicationFollowsControllerLifetime(t *testing.T) {
	initial := dbordereffect.CNPGKindAuditStart{Source: [32]byte{1}}
	f := &auditPublicationFixture{operator: "operator"}
	pub := newCNPGKindPublication(f, cnpgKindAuditBootstrap{}, func() (dbordereffect.CNPGKindAuditStart, error) { return initial, nil },
		initial, map[string]string{"approval.ed25519": "approval"}, "operator", "server")
	a := cnpgAuditCutAuthority{publication: pub}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- pub.run(ctx) }()
	for !a.publicationReady() && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if !a.publicationReady() || f.reconciles.Load() != 1 {
		t.Fatal("controller did not reconcile on its own")
	}
	cancel()
	if err := <-done; err != nil || a.publicationReady() {
		t.Fatal("stale publication survived shutdown")
	}
}
