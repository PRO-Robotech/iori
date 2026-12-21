// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func (f *cnpgWriterGuardCollectorFixture) splitGuard() (*CNPGGuardWitness, *CNPGGuardProber) {
	f.t.Helper()
	cfg := f.cfg
	cfg.Profile.Namespace, cfg.Profile.Writer, cfg.Profile.AdmissionProfileDigest = NamespaceTarget{}, WriterIdentity{}, ""
	if _, err := NewCNPGGuardWitness(cfg); err != dborderowner.ErrInvalid {
		f.t.Fatal("audit peer accepted a writer credential")
	}
	// The projected CA was loaded once by the configuration reader. A second
	// file open by the HTTP client would fail for a Kubernetes ..data link.
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(cfg.CAFile)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		f.t.Fatal("cannot prepare projected guard roots")
	}
	prober, err := NewCNPGGuardProber(f.guard.cfg, cfg.Profile, cfg.CAFile+".projected", roots, cfg.Credentials)
	if err != nil {
		f.t.Fatal(err)
	}
	cfg.Credentials = nil
	witness, err := NewCNPGGuardWitness(cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	if witness.collector.credentials != nil || witness.collector.client != nil {
		f.t.Fatal("audit peer can submit requests as the writer")
	}
	return witness, prober
}

func TestCNPGGuardExchangeSeparatesWriterAndWitness(t *testing.T) {
	f := newCNPGWriterGuardCollectorFixture(t)
	witness, prober := f.splitGuard()
	challenge, err := witness.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := witness.Begin(t.Context()); err == nil {
		t.Fatal("overlapping probe sets were issued")
	}
	for _, nonces := range [][]string{nil, challenge.Nonces[:2], append(append([]string(nil), challenge.Nonces...), "x"),
		{challenge.Nonces[0], challenge.Nonces[1], challenge.Nonces[0]}, {challenge.Nonces[0], challenge.Nonces[1], "../../other"}} {
		if _, err := prober.Probe(t.Context(), CNPGGuardChallenge{Nonces: nonces}); err == nil || f.requests.Load() != 0 {
			t.Fatal("invalid challenge reached the writer")
		}
	}
	receipts, err := prober.Probe(t.Context(), challenge)
	if err != nil || len(receipts) != 3 {
		t.Fatalf("native probe failed: %v", err)
	}
	raw, err := json.Marshal(receipts)
	if err != nil || bytes.Contains(raw, []byte("exact-native-writer")) || bytes.Contains(raw, []byte("requestURI")) {
		t.Fatal("credential or route left the controller")
	}
	proof, err := witness.Finish(t.Context(), receipts)
	if err != nil || f.auditReads != 3 || f.namespaceReads != 2 || len(f.challenges) != 2 || f.guard.reads != 2 {
		t.Fatalf("incomplete independent guard proof: %v", err)
	}
	if _, err := witness.Finish(t.Context(), receipts); err == nil {
		t.Fatal("a completed challenge can be replayed")
	}
	cfg := f.guard.cfg
	cfg.ReadLease = func(context.Context) (CNPGSignedWriterGuardLease, error) { return proof, nil }
	guard, err := NewCNPGWriterGuard(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if until, err := guard.Confirm(t.Context(), cfg.Namespace, cfg.Writer); err != nil || until.IsZero() {
		t.Fatalf("guard rejected signed lease: %v", err)
	}
}

func TestCNPGGuardExchangeRejectsAlteredEvidence(t *testing.T) {
	for _, name := range []string{"expired", "wrong-nonce", "wrong-code", "foreign-response", "outside-interval", "overlap", "future", "lost-audit", "fence-change", "wrong-profile", "missing-receipt"} {
		t.Run(name, func(t *testing.T) {
			f := newCNPGWriterGuardCollectorFixture(t)
			w, p := f.splitGuard()
			q, err := w.Begin(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if name == "wrong-profile" {
				p.profile.StorageGiB++
			}
			r, err := p.Probe(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "expired":
				w.pending.deadline = time.Now().Add(-time.Second)
			case "wrong-nonce":
				r[1].Nonce = r[0].Nonce
			case "wrong-code":
				r[1].HTTPStatus = http.StatusOK
			case "foreign-response":
				r[1].Response = []byte("{}")
			case "outside-interval":
				r[0].StartedAt = w.pending.begin.Add(-time.Nanosecond)
			case "overlap":
				r[1].StartedAt = r[0].StartedAt
			case "future":
				r[2].FinishedAt = time.Now().Add(time.Minute)
			case "lost-audit":
				f.amendAudit = func(b *CNPGWriterGuardProbeAuditBatch) { b.Events = nil }
			case "fence-change":
				f.amendFence = func(o *CNPGWriterGuardFenceObservation) {
					o.Interval.ValidUntil = o.Interval.ValidUntil.Add(-time.Second)
				}
			case "missing-receipt":
				r = r[:2]
			}
			if proof, err := w.Finish(t.Context(), r); err == nil || len(proof.Signature) != 0 || w.pending != nil {
				t.Fatal("accepted or retained inconsistent proof")
			}
		})
	}
}
