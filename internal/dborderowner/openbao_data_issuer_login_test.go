// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderowner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOpenBaoDatabaseDataIssuerRejectsNativeTTLAboveFencedRole(t *testing.T) {
	for _, tc := range []struct {
		name    string
		seconds int
		wantErr bool
	}{
		{"bounded native TTL", 5, false},
		{"native TTL exceeds the role", 6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, calls := openBaoBindingCredentialsFixture(t, func(_ http.ResponseWriter, _ *http.Request, reply map[string]any) bool {
				reply["auth"].(map[string]any)["lease_duration"] = tc.seconds
				return false
			})
			profile, _, err := newOpenBaoBindingCertLogin(cfg, cfg.MountRead)
			if err != nil {
				t.Fatal(err)
			}
			endpoint := cfg.Vault.Origin + "/v1/auth/" + cfg.AuthMount + "/login"
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			token, expiry, err := profile.login(ctx, endpoint, cfg.Vault.Namespace, "1", 5*time.Second)
			if calls.Load() != 1 || tc.wantErr && (token != "" || !expiry.IsZero() || !errors.Is(err, ErrUnavailable)) ||
				!tc.wantErr && (token == "" || !time.Now().Before(expiry) || err != nil) {
				t.Fatal("cert login did not enforce the actual lifetime separately from its local deadline", err)
			}
		})
	}
}

func TestOpenBaoDatabaseDataIssuerDelegatesUnderCurrentFence(t *testing.T) {
	type contextKey struct{}
	const originalContext = "issuer request"
	challenge := [32]byte{7}
	for _, tc := range []struct {
		name             string
		leaseDuration    time.Duration
		tokenTTL         time.Duration
		editLease        func(*OpenBaoDatabaseDataFenceLease)
		editResult       func(context.Context, *OpenBaoDatabaseDataLoginResult)
		changeEnrollment bool
		challengeMode    string
		wantCalls        []string
		wantCredential   bool
	}{
		{name: "current authorization and enrollment", wantCalls: []string{"authorize", "resolve", "controller", "lease", "login", "resolve"}, wantCredential: true},
		{name: "missing challenge", challengeMode: "omit", wantCalls: []string{"authorize", "resolve", "controller"}},
		{name: "zero challenge cannot be retried", challengeMode: "zero", wantCalls: []string{"authorize", "resolve", "controller"}},
		{name: "canceled challenge", challengeMode: "canceled", wantCalls: []string{"authorize", "resolve", "controller"}},
		{name: "repeated challenge", challengeMode: "repeat", wantCalls: []string{"authorize", "resolve", "controller", "lease", "login"}},
		{name: "stale signed challenge", editLease: func(lease *OpenBaoDatabaseDataFenceLease) { lease.IssuedAt = lease.IssuedAt.Add(-time.Second) },
			wantCalls: []string{"authorize", "resolve", "controller", "lease"}},
		{name: "wrong signed challenge", editLease: func(lease *OpenBaoDatabaseDataFenceLease) { lease.Request.Challenge[0] ^= 1 },
			wantCalls: []string{"authorize", "resolve", "controller", "lease"}},
		{name: "insufficient fence window", leaseDuration: 4 * time.Second, wantCalls: []string{"authorize", "resolve", "controller", "lease"}},
		{name: "invalid token", editResult: func(_ context.Context, r *OpenBaoDatabaseDataLoginResult) { r.Token = "contains spaces" },
			wantCalls: []string{"authorize", "resolve", "controller", "lease", "login"}},
		{name: "expired token", editResult: func(_ context.Context, r *OpenBaoDatabaseDataLoginResult) { r.ExpiresAt = time.Now() },
			wantCalls: []string{"authorize", "resolve", "controller", "lease", "login"}},
		{name: "token exceeds request deadline", editResult: func(ctx context.Context, r *OpenBaoDatabaseDataLoginResult) {
			deadline, _ := ctx.Deadline()
			r.ExpiresAt = deadline.Add(time.Second)
		}, wantCalls: []string{"authorize", "resolve", "controller", "lease", "login"}},
		{name: "token exceeds enrolled TTL", tokenTTL: time.Second,
			editResult: func(_ context.Context, r *OpenBaoDatabaseDataLoginResult) {
				r.ExpiresAt = time.Now().Add(1500 * time.Millisecond)
			},
			wantCalls: []string{"authorize", "resolve", "controller", "lease", "login"}},
		{name: "token exceeds login window", leaseDuration: 6 * time.Second,
			editResult: func(_ context.Context, r *OpenBaoDatabaseDataLoginResult) {
				r.ExpiresAt = time.Now().Add(1500 * time.Millisecond)
			},
			wantCalls: []string{"authorize", "resolve", "controller", "lease", "login"}},
		{name: "enrollment changed after login", changeEnrollment: true, wantCalls: []string{"authorize", "resolve", "controller", "lease", "login", "resolve"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, access, request, private := openBaoDatabaseDataControllerFixture(t)
			if tc.tokenTTL != 0 {
				request.Pin.Enrollment.TokenTTL = tc.tokenTTL
			}
			var calls []string
			var returnedLease OpenBaoDatabaseDataSignedFenceLease
			var savedChallenge func(context.Context, [32]byte) (OpenBaoDatabaseDataSignedFenceLease, error)
			var approvalExpiry time.Time
			cfg.Authorize = func(_ context.Context, got OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataAuthorization, error) {
				calls = append(calls, "authorize")
				if got != access {
					t.Fatal("authorization received different access")
				}
				now := time.Now()
				approvalExpiry = now.Add(2 * time.Second)
				return OpenBaoDatabaseDataAuthorization{Access: got, MeasuredAt: now, ExpiresAt: approvalExpiry}, nil
			}
			cfg.ResolveEnrollment = func(_ context.Context, got OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataIssuerEnrollment, error) {
				calls = append(calls, "resolve")
				if got != access {
					t.Fatal("enrollment received different access")
				}
				entry := request.Pin.Enrollment
				if tc.changeEnrollment && len(calls) == 6 {
					entry.PolicyVersion++
				}
				return entry, nil
			}
			cfg.ReadLease = func(ctx context.Context, got OpenBaoDatabaseDataFenceRequest) (OpenBaoDatabaseDataSignedFenceLease, error) {
				calls = append(calls, "lease")
				deadline, ok := ctx.Deadline()
				if !ok || deadline.After(approvalExpiry) || ctx.Value(contextKey{}) != originalContext {
					t.Fatal("lease request used the transport context instead of the issuer context")
				}
				if got.Pin != request.Pin || got.Challenge != challenge {
					t.Fatal("lease request did not carry the pinned enrollment and controller challenge")
				}
				duration := tc.leaseDuration
				if duration == 0 {
					duration = 15 * time.Second
				}
				now := time.Now().UTC()
				lease := OpenBaoDatabaseDataFenceLease{Request: got, IssuedAt: now, ValidUntil: now.Add(duration)}
				if tc.editLease != nil {
					tc.editLease(&lease)
				}
				returnedLease = signOpenBaoDatabaseDataLoginFixture(t, private, lease)
				return returnedLease, nil
			}
			cfg.ControllerLogin = func(ctx context.Context, got OpenBaoDatabaseDataAccess, pin OpenBaoDatabaseDataFencePin,
				fence func(context.Context, [32]byte) (OpenBaoDatabaseDataSignedFenceLease, error),
			) (OpenBaoDatabaseDataLoginResult, error) {
				calls = append(calls, "controller")
				savedChallenge = fence
				if got != access || pin != request.Pin {
					t.Fatal("controller received different access or enrollment pin")
				}
				result := OpenBaoDatabaseDataLoginResult{Token: databaseDataFixtureToken, ExpiresAt: time.Now().Add(500 * time.Millisecond)}
				if tc.challengeMode == "omit" {
					return result, nil
				}
				callbackCtx, cancelRequest := context.WithCancel(context.WithValue(context.Background(), contextKey{}, "transport request"))
				defer cancelRequest()
				if tc.challengeMode == "canceled" {
					cancelRequest()
				}
				if tc.challengeMode == "zero" {
					if _, err := fence(callbackCtx, [32]byte{}); !errors.Is(err, ErrUnavailable) {
						t.Fatal("issuer accepted an empty challenge")
					}
				}
				signed, err := fence(callbackCtx, challenge)
				if err != nil {
					// A controller result must not substitute for a successful lease callback.
					return result, nil
				}
				if signed.Lease != returnedLease.Lease || !slices.Equal(signed.Signature, returnedLease.Signature) {
					t.Fatal("controller received different signed lease")
				}
				calls = append(calls, "login")
				if tc.challengeMode == "repeat" {
					if _, err := fence(callbackCtx, challenge); !errors.Is(err, ErrUnavailable) {
						t.Fatal("issuer accepted a second challenge")
					}
				}
				if tc.editResult != nil {
					tc.editResult(ctx, &result)
				}
				return result, nil
			}

			issuer, err := NewOpenBaoDatabaseDataIssuer(cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.WithValue(t.Context(), contextKey{}, originalContext)
			credential, err := issuer(ctx, access)
			if savedChallenge == nil {
				t.Fatalf("issuer did not reach the controller: %v", err)
			}
			if _, lateErr := savedChallenge(ctx, challenge); !errors.Is(lateErr, ErrUnavailable) {
				t.Fatalf("issuer accepted a challenge after the transport returned: %v", lateErr)
			}
			if !slices.Equal(calls, tc.wantCalls) {
				t.Fatalf("calls = %v, want %v", calls, tc.wantCalls)
			}
			if tc.wantCredential {
				if err != nil || credential.Access != access || credential.Enrollment != access.Enrollment ||
					credential.EnrollmentExpiresAt != returnedLease.Lease.ValidUntil || credential.Token != databaseDataFixtureToken || !time.Now().Before(credential.ExpiresAt) {
					t.Fatalf("issuer failed to release the confirmed credential: %v", err)
				}
			} else if !errors.Is(err, ErrUnavailable) || credential != (OpenBaoDatabaseDataCredential{}) {
				t.Fatalf("issuer released a credential without complete confirmation: %v", err)
			}
		})
	}
}

func TestOpenBaoDatabaseDataIssuerClosesInFlightLeaseRequest(t *testing.T) {
	cfg, access, request, _ := openBaoDatabaseDataControllerFixture(t)
	started := make(chan struct{})
	finished := make(chan error, 1)
	cfg.ReadLease = func(ctx context.Context, _ OpenBaoDatabaseDataFenceRequest) (OpenBaoDatabaseDataSignedFenceLease, error) {
		close(started)
		<-ctx.Done()
		return OpenBaoDatabaseDataSignedFenceLease{}, ctx.Err()
	}
	cfg.ControllerLogin = func(ctx context.Context, _ OpenBaoDatabaseDataAccess, _ OpenBaoDatabaseDataFencePin,
		fence func(context.Context, [32]byte) (OpenBaoDatabaseDataSignedFenceLease, error),
	) (OpenBaoDatabaseDataLoginResult, error) {
		go func() {
			_, err := fence(context.Background(), [32]byte{1})
			finished <- err
		}()
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("lease request did not start")
		}
		return OpenBaoDatabaseDataLoginResult{Token: databaseDataFixtureToken, ExpiresAt: time.Now().Add(time.Second)}, nil
	}
	issuer := openBaoDatabaseDataIssuer{config: cfg}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	result, until, err := issuer.loginWithFence(ctx, access, request.Pin)
	if !errors.Is(err, ErrUnavailable) || !until.IsZero() || result != (OpenBaoDatabaseDataLoginResult{}) {
		t.Fatalf("issuer accepted a response before its fence lease: %v", err)
	}
	select {
	case err := <-finished:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("in-flight challenge returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("returning from login did not cancel the in-flight lease request")
	}
}

func TestLoginOpenBaoDatabaseDataRejectsInvalidProofBeforeProbes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		edit       func(*OpenBaoDatabaseDataAccess, *OpenBaoDatabaseDataFenceLease)
		corrupt    bool
		wantProbes int
	}{
		{name: "exact proof reaches the first probe", wantProbes: 1},
		{name: "invalid signature", corrupt: true},
		{name: "empty challenge", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) {
			l.Request.Challenge = [sha256.Size]byte{}
		}},
		{name: "wrong scope", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) {
			l.Request.Pin.Scope.Address.AccountID = "other"
		}},
		{name: "wrong path", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) { l.Request.Pin.Path += "-other" }},
		{name: "wrong vault", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) {
			l.Request.Pin.Vault.Origin = "https://other.example"
		}},
		{name: "wrong role", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) { l.Request.Pin.Role += "-other" }},
		{name: "wrong server", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) {
			l.Request.Pin.ServerSPKISHA256[0] ^= 1
		}},
		{name: "wrong enrollment", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) {
			l.Request.Pin.Enrollment.Enrollment.MountAccessor = "kv_other"
		}},
		{name: "wrong selector", edit: func(a *OpenBaoDatabaseDataAccess, _ *OpenBaoDatabaseDataFenceLease) { a.Selector.Key = "unapproved" }},
		{name: "expired evidence", edit: func(a *OpenBaoDatabaseDataAccess, _ *OpenBaoDatabaseDataFenceLease) { a.EvidenceExpiresAt = time.Now() }},
		{name: "future lease", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) {
			l.IssuedAt = l.IssuedAt.Add(time.Second)
		}},
		{name: "expired lease", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) { l.ValidUntil = l.IssuedAt }},
		{name: "insufficient lease window", edit: func(_ *OpenBaoDatabaseDataAccess, l *OpenBaoDatabaseDataFenceLease) {
			l.ValidUntil = l.IssuedAt.Add(4 * time.Second)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, access, request, private := openBaoDatabaseDataControllerFixture(t)
			var probes int
			cfg.ReadCredential = func(context.Context, OpenBaoDatabaseDataProbe) (OpenBaoBindingEnrollmentCredential, error) {
				probes++
				return OpenBaoBindingEnrollmentCredential{}, ErrDenied
			}
			cfg.LoadCertificate = func(context.Context, OpenBaoDatabaseDataIssuerEnrollment) (tls.Certificate, error) {
				t.Fatal("controller loaded the certificate without a successful probe")
				return tls.Certificate{}, ErrDenied
			}
			request.Challenge[0] = 1
			now := time.Now().UTC()
			lease := OpenBaoDatabaseDataFenceLease{Request: request, IssuedAt: now, ValidUntil: now.Add(15 * time.Second)}
			if tc.edit != nil {
				tc.edit(&access, &lease)
			}
			signed := signOpenBaoDatabaseDataLoginFixture(t, private, lease)
			if tc.corrupt {
				signed.Signature[0] ^= 1
			}
			result, err := LoginOpenBaoDatabaseData(t.Context(), cfg, access, signed)
			if probes != tc.wantProbes || result != (OpenBaoDatabaseDataLoginResult{}) || err == nil || errors.Is(err, ErrInvalid) {
				t.Fatalf("controller performed %d probes and returned %v, want %d probes and denial", probes, err, tc.wantProbes)
			}
		})
	}
}

func TestOpenBaoDatabaseDataIssuerRejectsMixedLoginConfiguration(t *testing.T) {
	cfg, access, _, _ := openBaoDatabaseDataControllerFixture(t)
	cfg.Authorize = func(context.Context, OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataAuthorization, error) {
		return OpenBaoDatabaseDataAuthorization{}, ErrDenied
	}
	cfg.ResolveEnrollment = func(context.Context, OpenBaoDatabaseDataAccess) (OpenBaoDatabaseDataIssuerEnrollment, error) {
		return OpenBaoDatabaseDataIssuerEnrollment{}, ErrDenied
	}
	cfg.ReadLease = func(context.Context, OpenBaoDatabaseDataFenceRequest) (OpenBaoDatabaseDataSignedFenceLease, error) {
		return OpenBaoDatabaseDataSignedFenceLease{}, ErrDenied
	}
	controllerLogin := func(context.Context, OpenBaoDatabaseDataAccess, OpenBaoDatabaseDataFencePin,
		func(context.Context, [32]byte) (OpenBaoDatabaseDataSignedFenceLease, error),
	) (OpenBaoDatabaseDataLoginResult, error) {
		return OpenBaoDatabaseDataLoginResult{}, ErrDenied
	}
	loadCertificate := func(context.Context, OpenBaoDatabaseDataIssuerEnrollment) (tls.Certificate, error) {
		return tls.Certificate{}, ErrDenied
	}
	readCredential := func(context.Context, OpenBaoDatabaseDataProbe) (OpenBaoBindingEnrollmentCredential, error) {
		return OpenBaoBindingEnrollmentCredential{}, ErrDenied
	}
	for _, tc := range []struct {
		name      string
		configure func(*OpenBaoDatabaseDataIssuerConfig)
	}{
		{name: "remote with local certificate loader", configure: func(cfg *OpenBaoDatabaseDataIssuerConfig) {
			cfg.ControllerLogin, cfg.LoadCertificate = controllerLogin, loadCertificate
		}},
		{name: "remote with local probe credential reader", configure: func(cfg *OpenBaoDatabaseDataIssuerConfig) {
			cfg.ControllerLogin, cfg.ReadCredential = controllerLogin, readCredential
		}},
		{name: "local with missing certificate loader", configure: func(cfg *OpenBaoDatabaseDataIssuerConfig) { cfg.ReadCredential = readCredential }},
		{name: "local with missing probe credential reader", configure: func(cfg *OpenBaoDatabaseDataIssuerConfig) { cfg.LoadCertificate = loadCertificate }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mixed := cfg
			tc.configure(&mixed)
			if issuer, err := NewOpenBaoDatabaseDataIssuer(mixed); issuer != nil || !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid issuer configuration returned %v", err)
			}
		})
	}
	cfg.LoadCertificate, cfg.ReadCredential = loadCertificate, readCredential
	if result, err := LoginOpenBaoDatabaseData(t.Context(), cfg, access, OpenBaoDatabaseDataSignedFenceLease{}); result != (OpenBaoDatabaseDataLoginResult{}) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("controller accepted issuer configuration: %v", err)
	}
}

func TestOpenBaoDatabaseDataLoginResultRedactsToken(t *testing.T) {
	result := OpenBaoDatabaseDataLoginResult{Token: databaseDataFixtureToken, ExpiresAt: time.Now().UTC()}
	wire, err := json.Marshal(result)
	if err != nil || strings.Contains(string(wire), result.Token) || strings.Contains(fmt.Sprintf("%v %#v", result, result), result.Token) {
		t.Fatal("login result exposed its token through JSON or formatting")
	}
}

func openBaoDatabaseDataControllerFixture(t *testing.T) (OpenBaoDatabaseDataIssuerConfig, OpenBaoDatabaseDataAccess, OpenBaoDatabaseDataFenceRequest, ed25519.PrivateKey) {
	t.Helper()
	_, access, request := openBaoDatabaseDataLeaseFixture(t)
	_, read := databaseDataReaderInputs(t, access.Vault.Origin, nil)
	access.AttemptID, access.ServiceAccountID, access.ClientID = effectTestUID(112), read.ServiceAccountID, read.ClientID
	access.BindingDigest, access.EvidenceExpiresAt = read.BindingDigest, time.Now().Add(3*time.Second)
	certificate := openBaoBindingCredentialTestCertificate(t, "fixture", 873)
	leaf, err := x509.ParseCertificate(certificate.Certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return OpenBaoDatabaseDataIssuerConfig{
		Scope: request.Pin.Scope, Vault: access.Vault, VaultPathPrefix: strings.TrimSuffix(access.Path, "/"+access.Selector.SourceID),
		PrimaryVaultNamespace: access.Scope.VaultNamespace, RootCAs: roots, ServerSPKISHA256: request.Pin.ServerSPKISHA256,
		Timeout: 3 * time.Second, LeasePublicKey: public,
	}, access, request, private
}

func signOpenBaoDatabaseDataLoginFixture(t *testing.T, private ed25519.PrivateKey, lease OpenBaoDatabaseDataFenceLease) OpenBaoDatabaseDataSignedFenceLease {
	t.Helper()
	body, err := OpenBaoDatabaseDataFenceProofBody(lease)
	if err != nil {
		t.Fatal(err)
	}
	return OpenBaoDatabaseDataSignedFenceLease{Lease: lease, Signature: ed25519.Sign(private, body)}
}
