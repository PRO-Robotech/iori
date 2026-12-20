//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func kindAuditFixture(t *testing.T, f cnpgNativeAuditCoverageFixture, epoch CNPGNativeAuditCoverageEpoch) (*CNPGKindAuditWindow, *CNPGKindAuditSample) {
	t.Helper()
	s := &CNPGKindAuditSample{Epoch: epoch, ProcessStart: time.Now().Add(-time.Hour).UTC()}
	w, err := OpenCNPGKindAuditWindow(t.Context(), epoch, f.path, func(context.Context) (CNPGKindAuditSample, error) { return *s, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := w.Close(); err != nil {
			t.Error(err)
		}
	})
	// The standard fixture carries historical Kubernetes request timestamps.
	w.start = time.Now().Add(-5 * time.Minute).UTC()
	return w, s
}

func TestCNPGKindAuditQualificationAndWriterGuard(t *testing.T) {
	f := newCNPGNativeAuditCoverageFixture(t)
	epoch := f.start.Epoch
	w, s := kindAuditFixture(t, f, epoch)
	if err := w.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	query := CNPGNativeAuditCutQuery{APIServer: epoch.APIServer, Qualification: f.query, Challenge: uid(1192)}
	if _, err := w.ReadObservation(t.Context(), query); err == nil {
		t.Fatal("certified an empty log")
	}
	a, b := f.events()
	f.write(t, a)
	s.Requests, s.Events = 1, 1
	if _, err := w.ReadObservation(t.Context(), query); err == nil {
		t.Fatal("accepted a partial request")
	}
	s.Events = 2
	if _, err := w.ReadObservation(t.Context(), query); err == nil {
		t.Fatal("accepted counters ahead of the file")
	}
	raw := f.write(t, a, b)
	obs, err := w.ReadObservation(t.Context(), query)
	if err != nil || obs.Cut.PrefixSHA256 != sha256.Sum256(raw) || !bytes.Equal(obs.Event, encodeCNPGNativeAuditTestEvent(t, b)) {
		t.Fatalf("wrong qualification evidence: %v", err)
	}
	if _, err := obs.ProofBody(); err != nil {
		t.Fatal(err)
	}
	bad := query
	bad.Qualification.AuditID = uid(1193)
	if _, err := w.ReadObservation(t.Context(), bad); err == nil {
		t.Fatal("accepted manager without the requested audit ID")
	}
	bad = query
	bad.Qualification.Target.NamespaceUID = uid(1194)
	if _, err := w.ReadObservation(t.Context(), bad); err == nil {
		t.Fatal("wrong namespace lifetime")
	}
	guard, _ := cnpgWriterGuardAuditFileQuery()
	guard.APIServer = epoch.APIServer
	guard.Target = f.query.Target
	guard.RequestURI = CNPGWriterGuardProbeRequestURI(guard.Target, uid(917))
	denial := cnpgWriterGuardAuditFileEvent(guard)
	f.write(t, a, b, cnpgNativeAuditTestOpening(denial), denial)
	s.Requests, s.Events = 2, 4
	batch, err := w.ReadGuardProbeAudit(t.Context(), guard)
	if err != nil || len(batch.Events) != 1 || !bytes.Equal(batch.Events[0], encodeCNPGNativeAuditTestEvent(t, denial)) {
		t.Fatalf("wrong guard evidence: %v", err)
	}
	c, d := f.competitorEvents()
	f.write(t, a, b, cnpgNativeAuditTestOpening(denial), denial, c, d)
	s.Requests, s.Events = 3, 6
	if _, err := w.ReadObservation(t.Context(), query); err == nil {
		t.Fatal("hid another response with the same manager")
	}
}

func TestCNPGKindAuditSignedCreateObservation(t *testing.T) {
	f := newCNPGNativeAuditCoverageFixture(t)
	target := newObserverFixture(t)
	target.event["requestObject"] = jsonObject(fixtureBody(target.target, `{"instances":1}`))
	epoch := f.start.Epoch
	epoch.Namespace = target.target.NamespaceTarget
	w, s := kindAuditFixture(t, f, epoch)
	f.write(t, cnpgNativeAuditTestOpening(target.event), target.event)
	s.Requests, s.Events = 1, 2
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var mutate string
	read := func(ctx context.Context, q CNPGNativeAuditCutQuery) (CNPGKindAuditObservation, []byte, error) {
		observed, err := w.ReadObservation(ctx, q)
		if err != nil {
			return observed, nil, err
		}
		body, err := observed.ProofBody()
		if err != nil {
			t.Fatal(err)
		}
		signature := ed25519.Sign(signer, body)
		switch mutate {
		case "challenge":
			observed.Cut.Query.Challenge = uid(1196)
		case "policy":
			observed.ConfigurationSHA256[0] ^= 1
		case "event":
			observed.Event = append(observed.Event, ' ')
		case "signature":
			signature[0] ^= 1
		case "prefix":
			observed.Cut.PrefixSHA256[0] ^= 1
		case "dual":
			dual, err := CNPGNativeAuditCutProofBody(observed.Cut)
			if err != nil {
				t.Fatal(err)
			}
			signature = ed25519.Sign(signer, dual)
		}
		return observed, signature, nil
	}
	target.cfg.ReadAudit, err = NewCNPGKindCreateAudit(epoch, key, read)
	if err != nil {
		t.Fatal(err)
	}
	observer, err := NewCNPGCreateObserver(target.cfg)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := observer.ObserveApplied(t.Context(), target.target, target.plan.Order, target.plan.Operation)
	if err != nil || applied.ObjectUID != uid(30) || applied.Outcome.Disposition != dborderowner.EffectApplied {
		t.Fatalf("unconfirmed CREATE: %v", err)
	}
	q := CNPGCreateAuditQuery{Target: target.target, WebhookName: target.cfg.WebhookName, AdmissionUID: target.record.Dispatch.RequestID, CNPGAttemptID: target.record.Dispatch.Permit.CNPGAttemptID}
	for _, mutate = range []string{"challenge", "policy", "event", "signature", "prefix", "dual"} {
		if _, err := target.cfg.ReadAudit(t.Context(), q); err == nil {
			t.Errorf("accepted changed %s", mutate)
		}
	}
	mutate = ""
	q.AdmissionUID = uid(1195)
	if _, err := target.cfg.ReadAudit(t.Context(), q); err == nil {
		t.Fatal("accepted a different admission UID")
	}
}

func TestCNPGKindAuditEpochAndSinkFailures(t *testing.T) {
	for _, fault := range []string{"restart", "epoch", "error", "rejection", "regression", "rotation", "shorter", "rewrite", "invalid pair", "cancel", "bracket"} {
		t.Run(fault, func(t *testing.T) {
			f := newCNPGNativeAuditCoverageFixture(t)
			epoch := f.start.Epoch
			w, s := kindAuditFixture(t, f, epoch)
			a, b := f.events()
			raw := f.write(t, a, b)
			s.Requests, s.Events = 1, 2
			if err := w.Check(t.Context()); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch fault {
			case "restart":
				s.ProcessStart = s.ProcessStart.Add(time.Second)
			case "epoch":
				s.Epoch.Namespace.NamespaceUID = uid(1197)
			case "error":
				s.SinkErrors++
			case "rejection":
				s.RejectedRequests++
			case "regression":
				s.Events = 0
			case "rotation":
				if err := os.Rename(f.path, f.path+".old"); err != nil {
					t.Fatal(err)
				}
				f.writeRaw(t, raw)
			case "shorter":
				f.write(t, a)
			case "rewrite":
				f.writeRaw(t, bytes.ReplaceAll(raw, []byte("synthetic-writer"), []byte("different-writer")))
			case "invalid pair":
				f.write(t, a, b, a, b)
				s.Requests, s.Events = 2, 4
			case "cancel":
				cancel()
			case "bracket":
				reads := 0
				w.sample = func(context.Context) (CNPGKindAuditSample, error) {
					reads++
					if reads == 2 {
						s.Requests++
						s.Events++
					}
					return *s, nil
				}
			}
			if err := w.Check(ctx); err == nil {
				t.Fatal("accepted an uncertain observation")
			}
			if fault == "cancel" || fault == "bracket" {
				if w.failed.Load() {
					t.Fatal("transient race poisoned the epoch")
				}
				return
			}
			if !w.failed.Load() {
				t.Fatal("permanent continuity loss was retriable")
			}
			if err := w.Check(t.Context()); err == nil {
				t.Fatal("reused a failed epoch")
			}
		})
	}
}
func TestCNPGKindAuditRequiresZeroEnrollment(t *testing.T) {
	f := newCNPGNativeAuditCoverageFixture(t)
	epoch := f.start.Epoch
	s := CNPGKindAuditSample{Epoch: epoch, ProcessStart: time.Now().Add(-time.Hour).UTC(), Requests: 1}
	read := func(context.Context) (CNPGKindAuditSample, error) { return s, nil }
	if w, err := OpenCNPGKindAuditWindow(t.Context(), epoch, f.path, read); err == nil {
		w.Close()
		t.Fatal("accepted nonzero initial counters")
	}
	s.Requests = 0
	a, b := f.events()
	f.write(t, a, b)
	if w, err := OpenCNPGKindAuditWindow(t.Context(), epoch, f.path, read); err == nil {
		w.Close()
		t.Fatal("accepted an existing file without matching process coverage")
	}
}

func TestCNPGKindAuditRestartRequiresSameEnrolledSource(t *testing.T) {
	f := newCNPGNativeAuditCoverageFixture(t)
	epoch := f.start.Epoch
	w, s := kindAuditFixture(t, f, epoch)
	initial, err := w.Start()
	if err != nil {
		t.Fatal(err)
	}
	read := func(context.Context) (CNPGKindAuditSample, error) { return *s, nil }
	if err := w.Close(); err != nil || w.IntakeReady() {
		t.Fatal("closed source reported ready")
	}
	a, b := f.events()
	f.write(t, a, b)
	s.Requests, s.Events = 1, 2
	resumed, err := ResumeCNPGKindAuditWindow(t.Context(), epoch, f.path, read, initial)
	if err != nil {
		t.Fatal(err)
	}
	defer resumed.Close()
	if again, err := resumed.Start(); err != nil || again != initial {
		t.Fatal("start of coverage was silently moved")
	}
	q := CNPGNativeAuditCutQuery{APIServer: epoch.APIServer, Qualification: f.query, Challenge: uid(1192)}
	got, err := resumed.ReadObservation(t.Context(), q)
	if err != nil || !bytes.Equal(got.Event, encodeCNPGNativeAuditTestEvent(t, b)) {
		t.Fatalf("original evidence unavailable after restart: %v", err)
	}
	for _, fault := range []string{"start", "epoch", "file", "process", "partial", "errors", "rotated"} {
		t.Run(fault, func(t *testing.T) {
			boundary, live := initial, *s
			switch fault {
			case "start":
				boundary.CoveredFrom = live.ProcessStart.Add(-time.Second)
			case "epoch":
				boundary.Epoch.Namespace.NamespaceUID = uid(171)
			case "file":
				boundary.Source[0] ^= 1
			case "process":
				live.ProcessStart = live.ProcessStart.Add(time.Second)
			case "partial":
				live.Events = 1
			case "errors":
				live.SinkErrors = 1
			case "rotated":
				if err := os.Rename(f.path, f.path+".retired"); err != nil {
					t.Fatal(err)
				}
				f.write(t, a, b)
			}
			if r, err := ResumeCNPGKindAuditWindow(t.Context(), epoch, f.path, func(context.Context) (CNPGKindAuditSample, error) { return live, nil }, boundary); err == nil {
				r.Close()
				t.Fatal("resumed a changed or incomplete audit source")
			}
		})
	}
}

func TestCNPGKindIntakeReadyDoesNotWaitForLargeScrape(t *testing.T) {
	f := newCNPGNativeAuditCoverageFixture(t)
	w, _ := kindAuditFixture(t, f, f.start.Epoch)
	w.mu.Lock()
	defer w.mu.Unlock()
	done := make(chan bool, 1)
	go func() { done <- w.IntakeReady() }()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("active window not ready")
		}
	case <-time.After(time.Second):
		t.Fatal("local readiness waited for API metrics")
	}
}
