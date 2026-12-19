// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
)

type testBindingIssuanceJournal struct {
	permitChecked bool
	mintCalls     int
	confirmed     bool
	verification  func(context.Context, dborderowner.BindingIssuance, []byte) (bool, error)
	verifyError   error
	writeError    error
	record        dborderowner.BindingIssuance
	proof         []byte
}

func (j *testBindingIssuanceJournal) ClaimBindingIssuePermit(_ context.Context, permit dborderowner.EffectPermit,
	request dborderowner.EffectRequest, proof []byte,
) error {
	if j.verifyError != nil {
		return j.verifyError
	}
	if permit.Intent != request.Intent || permit.RequestID != request.RequestID || string(proof) != "signed permit" {
		return dborderowner.ErrDenied
	}
	if j.permitChecked {
		return dborderowner.ErrConflict
	}
	j.permitChecked = true
	return nil
}

func (j *testBindingIssuanceJournal) RecordBindingIssuance(ctx context.Context, record dborderowner.BindingIssuance, proof []byte) (dborderowner.BindingIssuance, error) {
	if j.writeError != nil {
		return dborderowner.BindingIssuance{}, j.writeError
	}
	if j.confirmed {
		return dborderowner.BindingIssuance{}, dborderowner.ErrConflict
	}
	valid, err := j.verification(ctx, record, proof)
	if err != nil || !valid || !j.permitChecked {
		return dborderowner.BindingIssuance{}, dborderowner.ErrDenied
	}
	j.record, j.proof, j.confirmed = record, proof, true
	return record, nil
}

func (j *testBindingIssuanceJournal) FindBindingIssuance(_ context.Context, order dborderowner.EffectOrder, requestID string) (dborderowner.BindingIssuance, error) {
	if !j.confirmed || order != j.record.Intent.Order || requestID != j.record.RequestID {
		return dborderowner.BindingIssuance{}, dborderowner.ErrNotFound
	}
	return j.record, nil
}

func setupOpenBaoBindingIssuer(t *testing.T) (*OpenBaoBindingIssuer, *testBindingIssuanceJournal, OpenBaoBindingClaim, SignedOpenBaoBindingPermit) {
	t.Helper()
	return setupOpenBaoBindingIssuerForMode(t, false)
}

func setupOpenBaoBindingIssuerForMode(t *testing.T, scoped bool) (*OpenBaoBindingIssuer, *testBindingIssuanceJournal, OpenBaoBindingClaim, SignedOpenBaoBindingPermit) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	t.Cleanup(server.Close)
	brokerCfg, order, _ := brokerConfig(server)
	audit := OpenBaoAuditSource{Vault: brokerCfg.Vault, DeviceID: "fixture", DeviceEpoch: brokerTestUID(7),
		NamespaceID: "ns-fixture", MountAccessor: "kv_fixture"}
	if scoped {
		audit.Vault.Namespace = openBaoEnvironmentNamespace(order.Key.Scope)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var pin databaseidentity.OpenBaoEnrollment
	var verifier func(context.Context, dborderowner.BindingIssuance, []byte) (bool, error)
	if scoped {
		pin = openBaoScopedEnrollment(audit, brokerTestUID(10))
		verifier, err = NewScopedOpenBaoBindingIssuanceVerifier(order.Key.Scope, audit, pin.Generation, public)
	} else {
		verifier, err = NewOpenBaoBindingIssuanceVerifier(audit, public)
	}
	if err != nil {
		t.Fatal(err)
	}
	journal := &testBindingIssuanceJournal{verification: verifier}
	issuer, err := newOpenBaoBindingIssuer(OpenBaoBindingIssuerConfig{Scope: order.Key.Scope, Audit: audit,
		VaultPathPrefix: brokerTestPrefix, Identity: brokerCfg.Identity, ExpectedBinding: brokerCfg.ExpectedBinding,
		FingerprintKeyID: brokerCfg.FingerprintKeyID, SigningKey: private, EnvironmentScoped: scoped, Generation: pin.Generation,
		Mint: func(_ context.Context, claim OpenBaoBindingClaim) (OpenBaoBindingCredential, OpenBaoBindingIssuance, error) {
			if !journal.permitChecked {
				t.Fatal("mint happened before verified permit")
			}
			journal.mintCalls++
			now := time.Now().UTC().Truncate(time.Microsecond)
			issuance := OpenBaoBindingIssuance{Query: OpenBaoBindingIssuanceQuery{Source: audit, Claim: claim},
				AccessorHash: testAuditHash("a"), CorrelationHash: testAuditHash("b"), IssuedAt: now, ExpiresAt: now.Add(time.Second), Enrollment: pin}
			return OpenBaoBindingCredential{Claim: claim, Token: brokerTestToken, ExpiresAt: issuance.ExpiresAt}, issuance, nil
		}}, journal)
	if err != nil {
		t.Fatal(err)
	}
	target, descriptor, err := issuer.describer.prepare(order)
	if err != nil {
		t.Fatal(err)
	}
	intent := dborderowner.EffectIntent{Order: order, Operation: descriptor.Operation, TargetDigest: descriptor.TargetDigest,
		PlanDigest: descriptor.PlanDigest, Principal: descriptor.Principal, PrincipalUID: descriptor.PrincipalUID,
		ProviderPlanDigest: domainDigest("fixture", []byte("provider")), BindingPayloadDigest: domainDigest("fixture", []byte("binding"))}
	permit := dborderowner.EffectPermit{ID: brokerTestUID(8), RequestID: brokerTestUID(9), Intent: intent,
		ExpiresAt: time.Now().UTC().Add(5 * time.Second).Truncate(time.Microsecond)}
	return issuer, journal, OpenBaoBindingClaim{Target: target, Request: dborderowner.EffectRequest{Intent: intent, RequestID: permit.RequestID}},
		SignedOpenBaoBindingPermit{Permit: permit, Proof: []byte("signed permit")}
}

func TestOpenBaoBindingIssuerPersistsScopedPinsBeforeReleasingCredential(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alter func(*databaseidentity.OpenBaoEnrollment)
	}{
		{name: "current pin"},
		{name: "missing pin", alter: func(p *databaseidentity.OpenBaoEnrollment) { *p = databaseidentity.OpenBaoEnrollment{} }},
		{name: "changed generation", alter: func(p *databaseidentity.OpenBaoEnrollment) { p.Generation = brokerTestUID(12) }},
		{name: "changed namespace", alter: func(p *databaseidentity.OpenBaoEnrollment) { p.NamespaceID = "other-namespace" }},
		{name: "changed mount", alter: func(p *databaseidentity.OpenBaoEnrollment) { p.MountAccessor = "kv_replacement" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, journal, claim, signed := setupOpenBaoBindingIssuerForMode(t, true)
			if tc.alter != nil {
				mint := issuer.cfg.Mint
				issuer.cfg.Mint = func(ctx context.Context, claim OpenBaoBindingClaim) (OpenBaoBindingCredential, OpenBaoBindingIssuance, error) {
					credential, issuance, err := mint(ctx, claim)
					tc.alter(&issuance.Enrollment)
					return credential, issuance, err
				}
			}
			credential, err := issuer.IssueCredential(t.Context(), claim, signed)
			if tc.alter != nil {
				if !errors.Is(err, dborderowner.ErrUnavailable) || credential != (OpenBaoBindingCredential{}) || journal.confirmed {
					t.Fatalf("a token escaped without the current WAL-confirmed pin: %v", err)
				}
				return
			}
			pin := openBaoScopedEnrollment(issuer.cfg.Audit, issuer.cfg.Generation)
			if err != nil || !journal.confirmed || credential.Token == "" || journal.record.Enrollment != pin {
				t.Fatalf("scoped issuance was not stored or released: %v", err)
			}
			query := OpenBaoBindingIssuanceQuery{Source: issuer.cfg.Audit, Claim: claim}
			if evidence, err := issuer.ReadIssuance(t.Context(), query); err != nil || evidence.Enrollment != pin {
				t.Fatalf("reading the original issuance lost its pin: %v", err)
			}
			body, err := bindingIssuanceProofBody(journal.record)
			if err != nil || !bytes.Contains(body, []byte(pin.Generation)) || !bytes.Contains(body, []byte(pin.NamespaceID)) || !bytes.Contains(body, []byte(pin.MountAccessor)) {
				t.Fatal("issuance proof does not cover the whole incarnation")
			}
			journal.record.Enrollment.Generation = brokerTestUID(12)
			if _, err := issuer.ReadIssuance(t.Context(), query); !errors.Is(err, dborderowner.ErrDenied) {
				t.Fatal("changed WAL pin was returned as issuance evidence")
			}
		})
	}
}

func TestOpenBaoBindingIssuerReleasesOnlyWALConfirmedToken(t *testing.T) {
	issuer, journal, claim, signed := setupOpenBaoBindingIssuer(t)
	credential, err := issuer.IssueCredential(t.Context(), claim, signed)
	if err != nil || !journal.confirmed || credential.Token != brokerTestToken || credential.Claim != claim ||
		!credential.ExpiresAt.Equal(journal.record.ExpiresAt) {
		t.Fatalf("issuance unconfirmed: %v", err)
	}
	query := OpenBaoBindingIssuanceQuery{Source: issuer.cfg.Audit, Claim: claim}
	evidence, err := issuer.ReadIssuance(t.Context(), query)
	if err != nil || evidence.Query != query || evidence.PermitID != signed.Permit.ID ||
		evidence.PermitProofDigest != journal.record.PermitProofDigest || evidence.AccessorHash != journal.record.AccessorHash ||
		evidence.CorrelationHash != journal.record.CorrelationHash {
		t.Fatalf("observer evidence not bound to the spent permit: %v", err)
	}
	if body, err := bindingIssuanceProofBody(journal.record); err != nil || bytes.Contains(body, []byte(`"Enrollment"`)) {
		t.Fatal("legacy issuance proof format changed")
	}
	query.Source.DeviceEpoch = brokerTestUID(10)
	if _, err := issuer.ReadIssuance(t.Context(), query); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatal("issuance evidence crossed audit epochs")
	}
	tampered := journal.record
	tampered.CorrelationHash = testAuditHash("c")
	if accepted, err := journal.verification(t.Context(), tampered, journal.proof); accepted || err != nil {
		t.Fatal("changed record accepted with original signature")
	}
	if result, err := issuer.IssueCredential(t.Context(), claim, signed); !errors.Is(err, dborderowner.ErrConflict) || result.Token != "" || journal.mintCalls != 1 {
		t.Fatal("second request minted a token despite immutable claim")
	}
}

func TestOpenBaoBindingIssuerWithholdsTokenOnRejectOrUncertainWAL(t *testing.T) {
	for _, scenario := range []string{"wrong signed request", "authorization denied", "audit epoch changed", "uncertain WAL"} {
		t.Run(scenario, func(t *testing.T) {
			issuer, journal, claim, signed := setupOpenBaoBindingIssuer(t)
			switch scenario {
			case "wrong signed request":
				signed.Permit.RequestID = brokerTestUID(10)
			case "authorization denied":
				journal.verifyError = dborderowner.ErrDenied
			case "audit epoch changed":
				originalMint := issuer.cfg.Mint
				issuer.cfg.Mint = func(ctx context.Context, claim OpenBaoBindingClaim) (OpenBaoBindingCredential, OpenBaoBindingIssuance, error) {
					credential, issuance, err := originalMint(ctx, claim)
					issuance.Query.Source.DeviceEpoch = brokerTestUID(10)
					return credential, issuance, err
				}
			case "uncertain WAL":
				journal.writeError = dborderowner.ErrUnavailable
			}
			if credential, err := issuer.IssueCredential(t.Context(), claim, signed); err == nil || credential.Token != "" || journal.confirmed {
				t.Fatalf("unconfirmed token released: %v", err)
			}
			if journal.mintCalls != 0 {
				result, err := issuer.IssueCredential(t.Context(), claim, signed)
				if !errors.Is(err, dborderowner.ErrConflict) || result.Token != "" || journal.mintCalls != 1 {
					t.Fatal("uncertain issuance could mint again with the same claim")
				}
			}
		})
	}
}
