// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestOpenBaoBrokerAuditSendWindowBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg, _ := brokerClockFixture()
		sample := time.Now()
		consumed := sample.Add(-20 * time.Millisecond).UTC()
		window := cfg.AuditClock.sendWindow(sample, consumed, consumed.Add(time.Second))
		if window.earliest.Sub(sample) != 180*time.Millisecond || window.latest.Sub(sample) != 760*time.Millisecond {
			t.Fatal("send window did not apply both independent clock bounds and native audit delay")
		}
		if !window.wait(context.Background()) || time.Since(sample) != 180*time.Millisecond {
			t.Fatal("send window did not admit exactly at the inclusive lower boundary")
		}
		time.Sleep(time.Until(window.latest))
		if window.wait(context.Background()) {
			t.Fatal("send window admitted at the exclusive upper boundary")
		}
	})
}

func TestOpenBaoBrokerAuditWindowGatesPhysicalPOST(t *testing.T) {
	for _, tc := range []struct {
		name                string
		walDelay, proofLife time.Duration
		cancelAfter         time.Duration
		wantIssue           int
		wantConsume         int
		wantPOST            int
		wantError           error
	}{
		{name: "valid bounded send", walDelay: 20 * time.Millisecond, proofLife: 2 * time.Second, wantIssue: 1, wantConsume: 1, wantPOST: 1},
		{name: "clock proof is the earliest deadline", walDelay: 20 * time.Millisecond, proofLife: 500 * time.Millisecond,
			wantIssue: 1, wantConsume: 1, wantPOST: 1},
		{name: "clock proof too short to attempt", proofLife: 220 * time.Millisecond, wantError: dborderowner.ErrUnavailable},
		{name: "WAL outcome has no safe audited send window", walDelay: 20 * time.Millisecond, proofLife: 400 * time.Millisecond,
			wantIssue: 1, wantConsume: 1, wantError: ErrOpenBaoBindingUnconfirmed},
		{name: "WAL acknowledgement arrives after clock expiry", walDelay: 600 * time.Millisecond, proofLife: 500 * time.Millisecond,
			wantIssue: 1, wantConsume: 1, wantError: ErrOpenBaoBindingUnconfirmed},
		{name: "WAL acknowledgement arrives at upper boundary", walDelay: 780 * time.Millisecond, proofLife: 2 * time.Second,
			wantIssue: 1, wantConsume: 1, wantError: ErrOpenBaoBindingUnconfirmed},
		{name: "caller cancels during wait", walDelay: 20 * time.Millisecond, proofLife: 2 * time.Second, cancelAfter: 100 * time.Millisecond,
			wantIssue: 1, wantConsume: 1, wantError: ErrOpenBaoBindingUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, order := brokerClockFixture()
				var proofExpiry, requestDeadline time.Time
				cfg.AttestAuditClock = func(_ context.Context, query OpenBaoAuditClockQuery) (OpenBaoAuditClockProof, error) {
					now := time.Now()
					proofExpiry = now.Add(tc.proofLife)
					return OpenBaoAuditClockProof{Query: query, MeasuredAt: now, ExpiresAt: proofExpiry}, nil
				}
				checkDeadline := func(ctx context.Context, expected time.Time) {
					t.Helper()
					if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(expected) {
						t.Fatalf("operation has deadline %v, want %v", deadline, expected)
					}
				}
				var consumedAt time.Time
				var issues, consumes, sends int
				issue := cfg.IssueCredential
				cfg.IssueCredential = func(ctx context.Context, claim OpenBaoBindingClaim, signed SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error) {
					issues++
					deadline := earlierOpenBaoTime(signed.Permit.ExpiresAt, proofExpiry)
					checkDeadline(ctx, deadline)
					credential, err := issue(ctx, claim, signed)
					requestDeadline = earlierOpenBaoTime(deadline, credential.ExpiresAt)
					return credential, err
				}
				broker := brokerFixture(t, cfg, order, func(ctx context.Context, permit dborderowner.EffectPermit, request dborderowner.EffectRequest, proof []byte) (dborderowner.EffectDispatch, error) {
					consumes++
					checkDeadline(ctx, requestDeadline)
					result := brokerTestDispatch(permit, request, proof)
					consumedAt = result.ConsumedAt.UTC()
					result.ConsumedAt = consumedAt
					time.Sleep(tc.walDelay)
					return result, nil
				})
				broker.client.Transport = auditClockRoundTrip(func(r *http.Request) (*http.Response, error) {
					sends++
					checkDeadline(r.Context(), requestDeadline)
					// Model the earliest native audit timestamp allowed by the
					// enrolled clocks. Its uncertainty interval starts at P.
					auditAt := time.Now().Add(-cfg.AuditClock.MaxAuditEarly)
					if r.Method != http.MethodPost || !auditAt.Add(-cfg.AuditClock.AuditClockUncertainty).Equal(consumedAt) {
						t.Fatal("native request escaped the audited lower bound")
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
						Body: io.NopCloser(strings.NewReader(brokerTestReply))}, nil
				})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if tc.cancelAfter > 0 {
					stop := time.AfterFunc(tc.cancelAfter, cancel)
					defer stop.Stop()
				}
				receipt, err := broker.Write(ctx, order, brokerTestValues)
				if !errors.Is(err, tc.wantError) || issues != tc.wantIssue || consumes != tc.wantConsume || sends != tc.wantPOST ||
					(receipt.VaultRequestID != "") != (tc.wantPOST == 1) {
					t.Fatalf("unexpected dispatch outcome: error=%v issuances=%d fence calls=%d POST calls=%d", err, issues, consumes, sends)
				}
			})
		})
	}
}

func TestOpenBaoBrokerAuditClockEnrollmentAndProofRequired(t *testing.T) {
	t.Run("configured timing contract", func(t *testing.T) {
		for _, change := range []func(*OpenBaoBrokerConfig){
			func(c *OpenBaoBrokerConfig) { c.AttestAuditClock = nil },
			func(c *OpenBaoBrokerConfig) { c.AuditClock.MaxSendToAudit = 0 },
			func(c *OpenBaoBrokerConfig) { c.AuditClock.MaxAuditEarly = -time.Nanosecond },
			func(c *OpenBaoBrokerConfig) { c.AuditClock.Source.Vault.Namespace = "foreign" },
		} {
			cfg, _ := brokerClockFixture()
			cfg.CurrentPlan = func(context.Context, dborderowner.EffectOrder) (dborderowner.EffectPlan, error) {
				return dborderowner.EffectPlan{}, nil
			}
			change(&cfg)
			consume := func(context.Context, dborderowner.EffectPermit, dborderowner.EffectRequest, []byte) (dborderowner.EffectDispatch, error) {
				return dborderowner.EffectDispatch{}, nil
			}
			if _, err := newOpenBaoBroker(cfg, consume); !errors.Is(err, dborderowner.ErrInvalid) {
				t.Fatal("broker accepted missing or invalid enrolled clock policy")
			}
		}
	})
	for _, tc := range []struct {
		name   string
		mutate func(*OpenBaoAuditClockProof) error
	}{
		{"attestation unavailable", func(*OpenBaoAuditClockProof) error { return errors.New("private authority diagnostic") }},
		{"foreign device epoch", func(p *OpenBaoAuditClockProof) error {
			p.Query.Policy.Source.DeviceEpoch = brokerTestUID(79)
			return nil
		}},
		{"stale sample", func(p *OpenBaoAuditClockProof) error { p.MeasuredAt = p.MeasuredAt.Add(-time.Second); return nil }},
		{"expired promise", func(p *OpenBaoAuditClockProof) error { p.ExpiresAt = p.MeasuredAt; return nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, order := brokerClockFixture()
			check := cfg.AttestAuditClock
			cfg.AttestAuditClock = func(ctx context.Context, query OpenBaoAuditClockQuery) (OpenBaoAuditClockProof, error) {
				proof, _ := check(ctx, query)
				return proof, tc.mutate(&proof)
			}
			cfg.IssueCredential = func(context.Context, OpenBaoBindingClaim, SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error) {
				t.Fatal("unverified timing contract permitted credential issuance")
				return OpenBaoBindingCredential{}, nil
			}
			broker := brokerFixture(t, cfg, order, func(context.Context, dborderowner.EffectPermit, dborderowner.EffectRequest, []byte) (dborderowner.EffectDispatch, error) {
				t.Fatal("unverified timing contract spent a permit")
				return dborderowner.EffectDispatch{}, nil
			})
			broker.client.Transport = auditClockRoundTrip(func(*http.Request) (*http.Response, error) {
				t.Fatal("unverified timing contract sent a POST")
				return nil, nil
			})
			if _, err := broker.Write(context.Background(), order, brokerTestValues); !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatal("broker did not fail closed for the unavailable timing contract")
			}
		})
	}
}

func brokerClockFixture() (OpenBaoBrokerConfig, dborderowner.EffectOrder) {
	cert := &x509.Certificate{Raw: []byte{1}, RawSubject: []byte{1}, RawSubjectPublicKeyInfo: []byte{1}}
	cfg, order, _ := brokerConfigForOrigin("https://binding.example.test", cert)
	cfg.AuditClock.AuditClockUncertainty = 100 * time.Millisecond
	cfg.AuditClock.MaxAuditEarly = 100 * time.Millisecond
	cfg.AuditClock.MaxAuditLate = 100 * time.Millisecond
	cfg.AuditClock.MaxSendToAudit = 20 * time.Millisecond
	return cfg, order
}

type auditClockRoundTrip func(*http.Request) (*http.Response, error)

func (roundTrip auditClockRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	return roundTrip(r)
}
