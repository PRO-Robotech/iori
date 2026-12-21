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
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dbordereffect"
)

func confirmedAuditPublicationFixture() *cnpgKindPublication {
	p := new(cnpgKindPublication)
	p.epoch.Store(newCNPGPublicationObservation(context.Background(), true))
	return p
}

type auditPublicationFixture struct {
	server     string
	failure    error
	reconciles atomic.Int32
}

func (f *auditPublicationFixture) OpenBao(context.Context) (string, string, error) {
	return "approval", f.server, nil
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
	f := &auditPublicationFixture{server: "server", failure: errors.New("readback unavailable")}
	pins := map[string]string{"approval.ed25519": "approval"}
	pub := newCNPGKindPublication(f, cnpgKindAuditBootstrap{}, func() (dbordereffect.CNPGKindAuditStart, error) { return current, nil },
		initial, pins, "server", func(context.Context) bool { return true })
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
	f.server = "changed"
	if pub.step(t.Context()) != cnpgPublicationRetry || a.publicationReady() || f.reconciles.Load() != 2 {
		t.Fatal("replaced issuer accepted")
	}
	f.server = "server"
	pub.step(t.Context())
	if !a.publicationReady() || f.reconciles.Load() != 3 {
		t.Fatal("stable source was not reconciled again")
	}
	pub.epoch.Store(&cnpgPublicationObservation{validUntil: time.Now().Add(-time.Second)})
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
	synctest.Test(t, func(t *testing.T) {
		initial := dbordereffect.CNPGKindAuditStart{Source: [32]byte{1}}
		f := &auditPublicationFixture{server: "server"}
		pub := newCNPGKindPublication(f, cnpgKindAuditBootstrap{}, func() (dbordereffect.CNPGKindAuditStart, error) { return initial, nil },
			initial, map[string]string{"approval.ed25519": "approval"}, "server", func(context.Context) bool { return true })
		a := cnpgAuditCutAuthority{publication: pub, kind: &dbordereffect.CNPGKindAuditWindow{}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- pub.run(ctx) }()
		synctest.Wait()
		if !a.publicationReady() || !a.tenantPKIReady() || f.reconciles.Load() != 1 {
			t.Fatal("controller did not reconcile on its own")
		}
		cancel()
		if a.publicationReady() || a.tenantPKIReady() {
			t.Fatal("observations survived controller cancellation")
		}
		if err := <-done; err != nil || pub.epoch.Load() != nil || pub.tenantPKI.Load() != nil {
			t.Fatal("observations were not cleared on shutdown")
		}
	})
}

func TestCNPGKindPublicationTenantResultExpiresDuringSlowRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		initial := dbordereffect.CNPGKindAuditStart{Source: [32]byte{1}}
		f := &auditPublicationFixture{server: "server"}
		var checks atomic.Int32
		release := make(chan struct{})
		defer func() {
			select {
			case <-release:
			default:
				close(release)
			}
		}()
		pub := newCNPGKindPublication(f, cnpgKindAuditBootstrap{}, func() (dbordereffect.CNPGKindAuditStart, error) { return initial, nil },
			initial, map[string]string{"approval.ed25519": "approval"}, "server", func(ctx context.Context) bool {
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > cnpgPublicationBudget {
					t.Error("tenant PKI observation has no controller budget")
				}
				if checks.Add(1) == 2 {
					<-release
				}
				return true
			})
		a := cnpgAuditCutAuthority{publication: pub, kind: &dbordereffect.CNPGKindAuditWindow{}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- pub.run(ctx) }()
		synctest.Wait()
		if !a.publicationReady() || !a.tenantPKIReady() {
			t.Fatal("controller did not publish both observations")
		}
		time.Sleep(cnpgPublicationPeriod)
		synctest.Wait()
		if checks.Load() != 2 || f.reconciles.Load() != 2 || !a.publicationReady() {
			t.Fatal("tenant PKI refresh held up epoch publication")
		}
		time.Sleep(cnpgPublicationBudget + time.Nanosecond)
		if a.tenantPKIReady() || !a.publicationReady() {
			t.Fatal("expired tenant PKI observation accepted or affected the epoch")
		}
		close(release)
		synctest.Wait()
		if a.tenantPKIReady() || !a.publicationReady() {
			t.Fatal("observation past the controller deadline accepted or affected the epoch")
		}
		time.Sleep(cnpgPublicationRetry)
		synctest.Wait()
		if !a.tenantPKIReady() || !a.publicationReady() || checks.Load() != 3 || f.reconciles.Load() != 3 {
			t.Fatal("controller did not recover on the fast retry")
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}
