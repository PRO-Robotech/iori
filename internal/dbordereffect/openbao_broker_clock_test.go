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

func TestOpenBaoBrokerGuardAndLocalDeadline(t *testing.T) {
	const skew = 100 * time.Millisecond
	const tokenLife = 650 * time.Millisecond
	for _, tc := range []struct {
		name                               string
		permitLife, callerLife, brokerLife time.Duration
		leaseLife, walDelay, walClockLead  time.Duration
		cancelAfter, replyDelay            time.Duration
		issuances, consumes, posts         int
		wantError                          error
	}{
		{name: "exact WAL then one POST", leaseLife: tokenLife, walDelay: 20 * time.Millisecond, issuances: 1, consumes: 1, posts: 1},
		{name: "caller bounds mint", callerLife: 750 * time.Millisecond, leaseLife: tokenLife, issuances: 1, consumes: 1, posts: 1},
		{name: "broker bounds mint", brokerLife: 750 * time.Millisecond, leaseLife: tokenLife, issuances: 1, consumes: 1, posts: 1},
		{name: "permit has no room for audit uncertainty", permitLife: 2 * skew, wantError: dborderowner.ErrUnavailable},
		{name: "lease would outlast permit", permitLife: 500 * time.Millisecond, leaseLife: tokenLife, issuances: 1, wantError: dborderowner.ErrUnavailable},
		{name: "lease would outlast caller deadline", callerLife: 500 * time.Millisecond, leaseLife: tokenLife, issuances: 1, wantError: dborderowner.ErrUnavailable},
		{name: "lease has no room for audit uncertainty", leaseLife: 2 * skew, issuances: 1, wantError: dborderowner.ErrUnavailable},
		{name: "no local window after WAL", leaseLife: tokenLife, walClockLead: 350 * time.Millisecond,
			issuances: 1, consumes: 1, wantError: ErrOpenBaoBindingUnconfirmed},
		{name: "WAL acknowledgement arrives at cutoff", leaseLife: tokenLife, walDelay: tokenLife - 2*skew,
			issuances: 1, consumes: 1, wantError: ErrOpenBaoBindingUnconfirmed},
		{name: "WAL acknowledgement arrives after lease expiry", leaseLife: tokenLife, walDelay: tokenLife + time.Millisecond,
			issuances: 1, consumes: 1, wantError: ErrOpenBaoBindingUnconfirmed},
		{name: "caller cancels during local wait", leaseLife: tokenLife, cancelAfter: skew,
			issuances: 1, consumes: 1, wantError: ErrOpenBaoBindingUnconfirmed},
		{name: "no confirmed HTTP response before lease expiry", leaseLife: tokenLife, replyDelay: tokenLife,
			issuances: 1, consumes: 1, posts: 1, wantError: ErrOpenBaoBindingUnconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, order := brokerClockFixture()
				cfg.AuditClock.AuditClockUncertainty = skew
				if tc.brokerLife > 0 {
					cfg.Timeout = tc.brokerLife
				}
				started := time.Now()
				permitEnd := started.Add(time.Second)
				if tc.permitLife > 0 {
					permitEnd = started.Add(tc.permitLife)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				issueDeadline := earlierOpenBaoTime(permitEnd, started.Add(cfg.Timeout))
				if tc.callerLife > 0 {
					var cancelDeadline context.CancelFunc
					ctx, cancelDeadline = context.WithDeadline(ctx, started.Add(tc.callerLife))
					defer cancelDeadline()
					issueDeadline = earlierOpenBaoTime(issueDeadline, started.Add(tc.callerLife))
				}
				if tc.cancelAfter > 0 {
					stop := time.AfterFunc(tc.cancelAfter, cancel)
					defer stop.Stop()
				}
				leaseEnd := started.Add(tc.leaseLife)
				assertDeadline := func(ctx context.Context, want time.Time) {
					t.Helper()
					if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(want) {
						t.Fatalf("operation has deadline %v, want %v", deadline, want)
					}
				}
				sign := cfg.SignPermit
				cfg.SignPermit = func(ctx context.Context, claim OpenBaoBindingClaim) (SignedOpenBaoBindingPermit, error) {
					permit, err := sign(ctx, claim)
					permit.Permit.ExpiresAt = permitEnd
					return permit, err
				}
				var issues, consumes, sends int
				cfg.IssueCredential = func(ctx context.Context, claim OpenBaoBindingClaim, _ SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error) {
					issues++
					assertDeadline(ctx, issueDeadline)
					return OpenBaoBindingCredential{Claim: claim, Token: brokerTestToken, ExpiresAt: leaseEnd}, nil
				}
				var consumed time.Time
				broker := brokerFixture(t, cfg, order, func(ctx context.Context, permit dborderowner.EffectPermit, request dborderowner.EffectRequest, proof []byte) (dborderowner.EffectDispatch, error) {
					consumes++
					assertDeadline(ctx, leaseEnd)
					dispatch := brokerTestDispatch(permit, request, proof)
					consumed = dispatch.ConsumedAt.UTC().Add(tc.walClockLead)
					dispatch.ConsumedAt = consumed
					time.Sleep(tc.walDelay)
					return dispatch, nil
				})
				broker.client.Transport = auditClockRoundTrip(func(r *http.Request) (*http.Response, error) {
					sends++
					assertDeadline(r.Context(), leaseEnd)
					if consumed.IsZero() || !time.Now().Equal(consumed.Add(2*skew)) || r.Method != http.MethodPost {
						t.Fatal("POST outside the intended local wait after WAL acknowledgement")
					}
					time.Sleep(tc.replyDelay)
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
						Body: io.NopCloser(strings.NewReader(brokerTestReply))}, nil
				})
				receipt, err := broker.Write(ctx, order, brokerTestValues)
				if !errors.Is(err, tc.wantError) || issues != tc.issuances || consumes != tc.consumes || sends != tc.posts ||
					(receipt.VaultRequestID != "") != (tc.wantError == nil) {
					t.Fatalf("unexpected dispatch outcome: error=%v issuances=%d fence calls=%d POST calls=%d", err, issues, consumes, sends)
				}
			})
		})
	}
}

func TestOpenBaoBrokerRequiresEnrolledAuditSourceAndUncertainty(t *testing.T) {
	for _, change := range []func(*OpenBaoBrokerConfig){
		func(c *OpenBaoBrokerConfig) { c.AuditClock.AuditClockUncertainty = -time.Nanosecond },
		func(c *OpenBaoBrokerConfig) {
			c.AuditClock.AuditClockUncertainty = maxOpenBaoBindingTTL + time.Nanosecond
		},
		func(c *OpenBaoBrokerConfig) { c.AuditClock.Source.Vault.Namespace = "foreign" },
		func(c *OpenBaoBrokerConfig) { c.AuditClock.Source.DeviceEpoch = "" },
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
			t.Fatal("broker accepted an invalid audit enrollment")
		}
	}
}

func TestOpenBaoBindingObservationUsesNativeRequestWindow(t *testing.T) {
	const skew = 100 * time.Millisecond
	const upper = 500 * time.Millisecond
	for _, tc := range []struct {
		name        string
		requestAt   time.Duration
		permitFirst bool
		wantApplied bool
	}{
		{name: "inclusive lower edge", requestAt: skew, wantApplied: true},
		{name: "uncertainty overlaps time before WAL", requestAt: skew - time.Nanosecond},
		{name: "uncertainty reaches token expiry", requestAt: upper - skew},
		{name: "uncertainty reaches permit expiry", requestAt: upper - skew, permitFirst: true},
		{name: "response after expiry with native request inside the window", requestAt: upper - skew - time.Nanosecond, wantApplied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBindingObserverFixture(t)
			f.cfg.AuditClockUncertainty = skew
			consumed := f.record.Dispatch.ConsumedAt
			if tc.permitFirst {
				f.record.Dispatch.Permit.ExpiresAt = consumed.Add(upper)
			} else {
				f.issuance.ExpiresAt = consumed.Add(upper)
			}
			f.requestedAt = consumed.Add(tc.requestAt)
			f.records[0] = f.audit(t, "request", f.requestedAt, nil)
			f.read.CreatedAt = f.requestedAt.Add(50 * time.Millisecond)
			observer, err := NewOpenBaoBindingObserver(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			observed, err := observer.ObserveApplied(t.Context(), f.order)
			if tc.wantApplied {
				if err != nil || observed.Outcome.Disposition != dborderowner.EffectApplied || f.readCount != 1 {
					t.Fatalf("in-window native request remained unresolved: %v, reads=%d", err, f.readCount)
				}
			} else if !errors.Is(err, ErrUnresolvedOpenBaoBinding) || observed != (OpenBaoBindingObservation{}) || f.readCount != 0 {
				t.Fatalf("out-of-window native request advanced recovery: %v, reads=%d", err, f.readCount)
			}
		})
	}
}

func brokerClockFixture() (OpenBaoBrokerConfig, dborderowner.EffectOrder) {
	cert := &x509.Certificate{Raw: []byte{1}, RawSubject: []byte{1}, RawSubjectPublicKeyInfo: []byte{1}}
	cfg, order, _ := brokerConfigForOrigin("https://binding.example.test", cert)
	return cfg, order
}

type auditClockRoundTrip func(*http.Request) (*http.Response, error)

func (roundTrip auditClockRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	defer r.Body.Close()
	return roundTrip(r)
}
