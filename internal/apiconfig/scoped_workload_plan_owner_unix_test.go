//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/scopedplan"
)

type unusedScopedPlanStore struct{}

func (unusedScopedPlanStore) PutApprovedWorkloadPlan(context.Context, effectreadback.ApprovedWorkloadPlan) (effectreadback.ApprovedWorkloadPlan, error) {
	return effectreadback.ApprovedWorkloadPlan{}, errors.New("startup cannot publish a plan")
}

func (unusedScopedPlanStore) FindApprovedWorkloadPlan(context.Context, effectreadback.WorkloadProfileQuery) (*effectreadback.ApprovedWorkloadPlan, error) {
	return nil, errors.New("startup cannot read a plan")
}

func TestScopedWorkloadPlanOwnerInstallsSeparateRoleCredentials(t *testing.T) {
	api, _ := scopedObservationTestConfig(t)
	slot := api.Runtime.ScopedObservation.Slots[0]
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	upstream := func(name, client, peer string, serial int64) ReadOwner {
		return ReadOwner{Origin: "https://" + name + ".site.test:9443", PeerURI: "spiffe://site.test/" + peer,
			TLS: effectTestCertificate(t, dir, ca, caKey, name, "spiffe://site.test/"+client, x509.ExtKeyUsageClientAuth, serial)}
	}
	listener := func(name, address string, serial int64) ControllerListener {
		credential := effectTestCertificate(t, dir, ca, caKey, name, "spiffe://site.test/"+name, x509.ExtKeyUsageServerAuth, serial)
		return ControllerListener{Address: address, CertificateFile: credential.CertificateFile,
			KeyFile: credential.KeyFile, ClientCAFile: credential.CAFile}
	}
	receiptSeed := bytes.Repeat([]byte{69}, ed25519.SeedSize)
	pub := func(seed []byte) string {
		return base64.RawURLEncoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	const planOwner = "spiffe://site.test/plan-receipt"
	const readerURI = "spiffe://site.test/guard-plan-reader"
	before := slot.Opening.Steps[0]
	after := before
	after.Predecessors = []int{2}
	slot.Opening.Steps = []scopedObservationStepConfig{before,
		{Role: "plan", OwnerURI: planOwner, KeyID: "plan-receipt", PublicKey: pub(receiptSeed), Predecessors: []int{1}},
		after,
	}
	readerCfg, publisherCfg := listener("plan-reader", "127.0.0.1:8443", 60), listener("plan-publisher", "127.0.0.1:9443", 61)
	profile := scopedWorkloadPlanConfig{
		GuardPeerURI: readerURI, Slot: slot.ID, Target: slot.Target, EffectOwnerID: "effect-a",
		Effect:      upstream("effect", "plan-to-effect", "effect-server", 62),
		Coordinator: upstream("api", "plan-to-api", "api-server", 63),
		Opening:     slot.Opening, Layout: scopedPlanLayout{Before: 1, Material: 2, After: 3},
		Receipt: scopedPlanReceiptConfig{OwnerURI: planOwner, KeyID: "plan-receipt",
			SeedFile: writeFile(t, dir, "plan-receipt.seed", receiptSeed, 0400)},
		Proof: scopedGuardProofConfig{ProfileID: "profile-a", ProfileDigest: "sha256:" + strings.Repeat("f", 64),
			Audience: "delivery-proof", Key: VaultRoleKey{Issuer: "delivery-owner", KeyID: "delivery-key",
				PublicKey: pub(bytes.Repeat([]byte{70}, ed25519.SeedSize))}},
		VaultOrigin: "https://vault.site.test", KVMount: "config", VaultAudience: "https://vault.site.test/workload",
		KanameIssuer: "https://iam.site.test",
	}
	config := workloadPlanOwnerConfiguration{
		InstallationID: api.InstallationID, ScopedObservation: &profile,
		Readers: []effectreadback.WorkloadPlanPeer{{PeerURI: readerURI, Scopes: []effectreadback.WorkloadOwnerScope{
			{AccountID: slot.Target.AccountID, ProjectID: slot.Target.ProjectID, TargetIDs: []string{slot.Target.WorkloadTargetID}},
		}}},
		WAL: WALConfig{Owner: upstream("wal", "plan-to-wal", "wal-server", 64)},
	}
	reader, err := ownerListener(readerCfg, "Plan reader", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := ownerListener(publisherCfg, "Plan publisher", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	material := func(context.Context, *effectreadback.WorkloadPlan) (bool, error) {
		t.Fatal("startup contacted live Plan material")
		return false, nil
	}
	if handler, err := config.openScopedPlanOwner(reader, publisher, unusedScopedPlanStore{}, nil, time.Second); err == nil || handler != nil {
		t.Fatal("scoped Plan installed without a live material verifier")
	}
	if handler, err := config.openScopedPlanOwner(reader, publisher, unusedScopedPlanStore{}, material, time.Second); err != nil || handler == nil {
		t.Fatalf("scoped Plan handler did not install: %v", err)
	}

	for _, test := range []struct {
		name   string
		mutate func(*scopedWorkloadPlanConfig)
	}{
		{"alternate Guard client", func(v *scopedWorkloadPlanConfig) { v.GuardPeerURI = v.Opening.CoordinatorURI }},
		{"other tenant", func(v *scopedWorkloadPlanConfig) { v.Target.ProjectID = "other-project" }},
		{"shared client key", func(v *scopedWorkloadPlanConfig) { v.Coordinator.TLS = v.Effect.TLS }},
		{"swapped material step", func(v *scopedWorkloadPlanConfig) { v.Layout.Material = v.Layout.Before }},
		{"shared delivery signer", func(v *scopedWorkloadPlanConfig) { v.Proof.Key.PublicKey = pub(receiptSeed) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := profile
			test.mutate(&changed)
			input := config
			input.ScopedObservation = &changed
			if handler, err := input.openScopedPlanOwner(reader, publisher, unusedScopedPlanStore{}, material, time.Second); err == nil || handler != nil {
				t.Fatal("scoped Plan installed with conflicting role, scope or signing key")
			}
		})
	}
	t.Run("disjoint Guard and Projection enrollment", func(t *testing.T) {
		const projectionURI = "spiffe://site.test/projection-to-plan"
		guard := scopedOwnerTestLeaf(t, effectTestCertificate(t, dir, ca, caKey, "guard-caller", readerURI, x509.ExtKeyUsageClientAuth, 65))
		projection := scopedOwnerTestLeaf(t, effectTestCertificate(t, dir, ca, caKey, "projection-caller", projectionURI, x509.ExtKeyUsageClientAuth, 66))
		wrongProjection := scopedOwnerTestLeaf(t, effectTestCertificate(t, dir, ca, caKey, "projection-alternate", projectionURI, x509.ExtKeyUsageClientAuth, 67))
		multi := profile
		multi.GuardPeerKeySHA256, multi.ProjectionPeerURI, multi.ProjectionPeerKeySHA256 = scopedOwnerTestPin(guard), projectionURI, scopedOwnerTestPin(projection)
		multi.Opening.Steps = scopedOwnerTestDeployment(before, profile.Opening.Steps[1], scopedOwnerTestReceipt("profile", 221))
		multi.Layout = scopedPlanLayout{}
		config.ScopedObservation = &multi
		projectionScope := config.Readers[0].Scopes[0]
		config.Readers = append(config.Readers, effectreadback.WorkloadPlanPeer{PeerURI: projectionURI,
			Scopes: []effectreadback.WorkloadOwnerScope{projectionScope}})
		handler, err := config.openScopedPlanOwner(reader, publisher, unusedScopedPlanStore{}, material, time.Second)
		if err != nil {
			t.Fatalf("multi-phase Plan did not install: %v", err)
		}
		if reader.TLSConfig.VerifyConnection(scopedOwnerTestPeer(guard)) != nil ||
			reader.TLSConfig.VerifyConnection(scopedOwnerTestPeer(projection)) != nil ||
			reader.TLSConfig.VerifyConnection(scopedOwnerTestPeer(wrongProjection)) == nil {
			t.Fatal("shared Plan listener did not pin both scoped readers")
		}
		for _, tc := range []struct {
			leaf *x509.Certificate
			code int
		}{{guard, http.StatusBadRequest}, {projection, http.StatusBadRequest}, {wrongProjection, http.StatusForbidden}} {
			req := httptest.NewRequest(http.MethodPost, scopedplan.Path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			state := scopedOwnerTestPeer(tc.leaf)
			req.TLS = &state
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, req)
			if response.Code != tc.code {
				t.Fatalf("Plan reader returned HTTP %d, want %d", response.Code, tc.code)
			}
		}
		for _, edit := range []func(*workloadPlanOwnerConfiguration){
			func(c *workloadPlanOwnerConfiguration) { c.Readers = c.Readers[:1] },
			func(c *workloadPlanOwnerConfiguration) { c.ScopedObservation.GuardPeerKeySHA256 = "" },
			func(c *workloadPlanOwnerConfiguration) {
				c.ScopedObservation.ProjectionPeerKeySHA256 = c.ScopedObservation.GuardPeerKeySHA256
			},
			func(c *workloadPlanOwnerConfiguration) {
				c.ScopedObservation.ProjectionPeerKeySHA256 = profileOwnerTestSigningPin(t, c.ScopedObservation.Proof.Key.PublicKey)
			},
			func(c *workloadPlanOwnerConfiguration) {
				c.ScopedObservation.Layout = scopedPlanLayout{Before: 7, Material: 8, After: 9}
			},
			func(c *workloadPlanOwnerConfiguration) { c.ScopedObservation.Opening.Steps = profile.Opening.Steps },
		} {
			changed := multi
			input := config
			input.ScopedObservation = &changed
			edit(&input)
			if handler, err := input.openScopedPlanOwner(reader, publisher, unusedScopedPlanStore{}, material, time.Second); err == nil || handler != nil {
				t.Fatal("multi-phase Plan accepted a conflicting reader or partial graph")
			}
		}
	})
}

func scopedOwnerTestLeaf(t *testing.T, credentials MTLS) *x509.Certificate {
	t.Helper()
	config, err := credentials.Load()
	if err != nil {
		t.Fatal(err)
	}
	return config.Certificates[0].Leaf
}

func scopedOwnerTestPin(leaf *x509.Certificate) string {
	hash := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(hash[:])
}

func scopedOwnerTestPeer(leaf *x509.Certificate) tls.ConnectionState {
	return tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf}}}
}

func scopedOwnerTestReceipt(role string, seed byte) scopedObservationStepConfig {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return scopedObservationStepConfig{Role: role, OwnerURI: "spiffe://site.test/receipt-" + role, KeyID: "receipt-" + role,
		PublicKey: base64.RawURLEncoding.EncodeToString(key)}
}

func scopedOwnerTestDeployment(effect, plan, profile scopedObservationStepConfig) []scopedObservationStepConfig {
	projection, pod := scopedOwnerTestReceipt("projection", 222), scopedOwnerTestReceipt("guard", 223)
	var steps []scopedObservationStepConfig
	add := func(role scopedObservationStepConfig, predecessors ...int) int {
		role.Predecessors = predecessors
		steps = append(steps, role)
		return len(steps)
	}
	phase := func() int { return add(profile, add(effect, add(plan, add(effect)))) }
	observe := func(predecessor int) int {
		reserved := add(projection, predecessor)
		add(effect, phase())
		add(effect, phase())
		return reserved
	}
	first := observe(add(effect, phase()))
	last := observe(add(pod, first))
	add(effect, last)
	return steps
}
