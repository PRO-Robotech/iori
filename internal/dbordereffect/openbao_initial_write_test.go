// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

func TestOpenBaoInitialWriteRechecksGenerationAroundWAL(t *testing.T) {
	for _, test := range []struct {
		name             string
		foreignLease     int
		foreignAudit     int
		tokenTTL         time.Duration
		consumes, writes int
		want             error
	}{
		{name: "fresh generation at consume and CAS", tokenTTL: 8 * time.Second, consumes: 1, writes: 1},
		{name: "generation withdrawn before consume", foreignLease: 1, tokenTTL: 8 * time.Second, want: dborderowner.ErrUnavailable},
		{name: "generation withdrawn after consume", foreignLease: 2, tokenTTL: 8 * time.Second, consumes: 1, want: ErrOpenBaoBindingUnconfirmed},
		{name: "audit epoch changed before consume", foreignAudit: 1, tokenTTL: 8 * time.Second, want: dborderowner.ErrUnavailable},
		{name: "audit epoch changed after consume", foreignAudit: 2, tokenTTL: 8 * time.Second, consumes: 1, want: ErrOpenBaoBindingUnconfirmed},
		{name: "credential too short for the audit window", tokenTTL: 3500 * time.Millisecond, want: dborderowner.ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg, order := brokerClockFixture()
				generation := brokerTestUID(71)
				names, err := DatabaseEnrollmentNames(cfg.Scope, generation)
				if err != nil {
					t.Fatal(err)
				}
				cfg.Vault.Namespace = names.Namespace
				cfg.AuditClock.Source.Vault = cfg.Vault
				cfg.AuditClock.Source.MountAccessor = "kv_fixture"
				cfg.Timeout = 3 * time.Second
				cfg.AuditClock.AuditClockUncertainty = time.Second
				cfg.SignPermit = initialWriteTestPermit
				cfg.IssueCredential = func(ctx context.Context, claim OpenBaoBindingClaim, _ SignedOpenBaoBindingPermit) (OpenBaoBindingCredential, error) {
					if deadline, _ := ctx.Deadline(); time.Until(deadline) < test.tokenTTL {
						t.Fatal("the short HTTP budget truncated the initial binding permit")
					}
					return OpenBaoBindingCredential{Claim: claim, Token: brokerTestToken, ExpiresAt: time.Now().Add(test.tokenTTL)}, nil
				}
				var leaseReads int
				var latestLease time.Time
				reader := initialWriteTestEnrollment(t, cfg, generation, func(lease *OpenBaoBindingEnrollmentLease) {
					leaseReads++
					latestLease = lease.ValidUntil
					if leaseReads == test.foreignLease {
						lease.Generation = brokerTestUID(72)
					}
				})
				native := initialWriteTestIssuerConfig(cfg, generation)
				var auditReads int
				attest := func(_ context.Context, source OpenBaoAuditSource) (OpenBaoCurrentSource, error) {
					auditReads++
					if auditReads == test.foreignAudit {
						source.DeviceEpoch = brokerTestUID(72)
					}
					return initialWriteTestAudit(cfg, source, generation), nil
				}
				if err := BindOpenBaoInitialWrite(&cfg, &native, reader, attest, 15*time.Second); err != nil {
					t.Fatal(err)
				}
				var consumes, writes int
				var consumedAt time.Time
				broker := brokerFixture(t, cfg, order, func(ctx context.Context, permit dborderowner.EffectPermit, request dborderowner.EffectRequest, proof []byte) (dborderowner.EffectDispatch, error) {
					deadline, _ := ctx.Deadline()
					if leaseReads != 1 || deadline.After(latestLease) {
						t.Fatal("WAL consume lacked current generation coverage")
					}
					consumes++
					dispatch := brokerTestDispatch(permit, request, proof)
					consumedAt = dispatch.ConsumedAt
					return dispatch, nil
				})
				broker.client.Transport = auditClockRoundTrip(func(r *http.Request) (*http.Response, error) {
					deadline, _ := r.Context().Deadline()
					if leaseReads != 2 || deadline.After(latestLease) || time.Since(consumedAt) < 2*time.Second {
						t.Fatal("CAS missed the renewed generation lease or audit window")
					}
					writes++
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
						Body: io.NopCloser(strings.NewReader(brokerTestReply))}, nil
				})
				_, err = broker.Write(t.Context(), order, brokerTestValues)
				if !errors.Is(err, test.want) || consumes != test.consumes || writes != test.writes {
					t.Fatalf("got %v, %d consumes, %d writes", err, consumes, writes)
				}
			})
		})
	}
}

func initialWriteTestPermit(ctx context.Context, claim OpenBaoBindingClaim) (SignedOpenBaoBindingPermit, error) {
	deadline, _ := ctx.Deadline()
	return SignedOpenBaoBindingPermit{Permit: dborderowner.EffectPermit{Intent: claim.Request.Intent,
		ID: brokerTestUID(4), RequestID: claim.Request.RequestID, ExpiresAt: deadline.UTC().Truncate(time.Microsecond)},
		Proof: []byte("fixture-proof")}, nil
}

func initialWriteTestEnrollment(t *testing.T, cfg OpenBaoBrokerConfig, generation string,
	observe func(*OpenBaoBindingEnrollmentLease),
) *OpenBaoBindingEnrollmentReader {
	t.Helper()
	names, err := DatabaseEnrollmentNames(cfg.Scope, generation)
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("a", ed25519.SeedSize)))
	reader, err := NewOpenBaoBindingEnrollmentReader(OpenBaoBindingEnrollmentReaderConfig{
		Scope: cfg.Scope, EnvironmentScoped: true, Audit: cfg.AuditClock.Source, VaultPathPrefix: cfg.VaultPathPrefix,
		Generation: generation, RootCAs: cfg.RootCAs, ServerSPKISHA256: cfg.ServerSPKISHA256, ExpectedBinding: cfg.ExpectedBinding,
		Timeout: 3 * time.Second, LeasePublicKey: key.Public().(ed25519.PublicKey),
		ReadLease: func(ctx context.Context, query OpenBaoBindingIssuanceQuery) (OpenBaoBindingEnrollmentLease, []byte, error) {
			if deadline, _ := ctx.Deadline(); time.Until(deadline) > 3*time.Second {
				t.Fatal("the generation read used the full write budget")
			}
			role, err := names.OrderName(query.Claim.Target.Binding.SourceID)
			if err != nil {
				return OpenBaoBindingEnrollmentLease{}, nil, err
			}
			now := time.Now().UTC()
			lease := OpenBaoBindingEnrollmentLease{Query: query, Generation: generation, ServerSPKISHA256: cfg.ServerSPKISHA256,
				Role: role, Policy: role, IssuedAt: now, ValidUntil: now.Add(3 * time.Second)}
			observe(&lease)
			body, err := OpenBaoBindingEnrollmentLeaseProofBody(lease)
			if err != nil {
				return OpenBaoBindingEnrollmentLease{}, nil, err
			}
			return lease, ed25519.Sign(key, body), nil
		},
		ReadCredential: func(context.Context, OpenBaoBindingEnrollmentLease, string) (OpenBaoBindingNativeRequestCredential, error) {
			return OpenBaoBindingNativeRequestCredential{}, dborderowner.ErrDenied
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return reader
}

func initialWriteTestAudit(cfg OpenBaoBrokerConfig, source OpenBaoAuditSource, generation string) OpenBaoCurrentSource {
	now := time.Now().UTC()
	return OpenBaoCurrentSource{Audit: source, ServerSPKI: cfg.ServerSPKISHA256, Enrollment: openBaoScopedEnrollment(source, generation),
		MeasuredAt: now, ExpiresAt: now.Add(3 * time.Second)}
}

func initialWriteTestIssuerConfig(cfg OpenBaoBrokerConfig, generation string) OpenBaoBindingNativeIssuerConfig {
	return OpenBaoBindingNativeIssuerConfig{Scope: cfg.Scope, Audit: cfg.AuditClock.Source, VaultPathPrefix: cfg.VaultPathPrefix,
		EnvironmentScoped: true, ScalarTokenCreate: true, Generation: generation, ServerSPKISHA256: cfg.ServerSPKISHA256,
		RootCAs: cfg.RootCAs, Timeout: cfg.Timeout, TokenTTL: 10 * time.Second, ClockUncertainty: cfg.AuditClock.AuditClockUncertainty,
		VerifyEnrollment: func(context.Context, OpenBaoBindingIssuanceQuery) (OpenBaoBindingNativeEnrollment, error) {
			return OpenBaoBindingNativeEnrollment{}, dborderowner.ErrDenied
		}}
}
