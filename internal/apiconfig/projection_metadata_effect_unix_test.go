//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestProjectionMetadataEffectConfigRequiresDedicatedTransportAndGraph(t *testing.T) {
	directory := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, directory)
	const host = "spiffe://installed.test/"
	const api = host + "server/iori"
	privateTLS := func(name string, serial int64) MTLS {
		return effectTestCertificate(t, directory, ca, caKey, name, host+"client/"+name, x509.ExtKeyUsageClientAuth, serial)
	}
	load := func(config MTLS) tls.Certificate {
		t.Helper()
		certificate, err := loadKeyPair(config.CertificateFile, config.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	reader := load(effectTestCertificate(t, directory, ca, caKey, "effect-reader", host+"server/effect-reader", x509.ExtKeyUsageServerAuth, 2))
	control := load(effectTestCertificate(t, directory, ca, caKey, "effect-control", host+"server/effect-control", x509.ExtKeyUsageServerAuth, 3))
	ordinaryTLS := privateTLS("ordinary", 4)
	ordinary := load(ordinaryTLS)
	plan := load(privateTLS("plan", 5))
	seed := func(b byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
	}
	encode := func(key ed25519.PrivateKey) string {
		return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	}
	effectKey := seed(30)
	effect := scopedObservationStepConfig{Role: "effect", OwnerURI: host + "receipt/effect", KeyID: "effect-key", PublicKey: encode(effectKey)}
	planStep := scopedObservationStepConfig{Role: "plan", OwnerURI: host + "receipt/plan", KeyID: "plan-key", PublicKey: encode(seed(31))}
	projection := scopedObservationStepConfig{Role: "projection", OwnerURI: host + "receipt/projection", KeyID: "projection-key", PublicKey: encode(seed(32))}
	steps := []scopedObservationStepConfig{effect, planStep, effect, projection, effect, planStep, effect}
	for i := 1; i < len(steps); i++ {
		steps[i].Predecessors = []int{i}
	}
	cfg := workloadEffectConfiguration{
		InstallationID: "installed", OwnerID: "effect-a", TargetID: "target-a",
		Controller: effectController{ID: "controller-a", PrivateAudience: "iori-private", ControlPeerURI: host + "client/controller",
			Connection: ReadOwner{Origin: "https://localhost:7443", PeerURI: api, TLS: ordinaryTLS},
			BearerFile: writeFile(t, directory, "ordinary-bearer", []byte("unused-offline"), 0400)},
		Slot: effectSlot{AccountID: effectTestAccount, ProjectID: "project-a", ApplicationID: effectTestApplication,
			EnvironmentID: effectTestEnvironment, ClusterID: "cluster-a", ComponentID: "web"},
		ProjectionMetadata: &projectionMetadataEffectConfig{
			Slot: "deployment-metadata", PlanPeerURI: plan.Leaf.URIs[0].String(), PlanPeerKeySHA256: scopedOwnerTestPin(plan.Leaf),
			Coordinator: ReadOwner{Origin: "https://localhost:7443", PeerURI: api, TLS: privateTLS("metadata-effect", 6)},
			BearerFile:  writeFile(t, directory, "metadata-bearer", []byte("unused-offline"), 0400),
			Opening: scopedObservationOpeningConfig{CoordinatorURI: projection.OwnerURI, IssuerURI: api, KeyID: "opening-key",
				PublicKey: encode(seed(33)), AuthoritySHA256: strings.Repeat("a", 64), Steps: steps},
			Receipt: scopedEffectReceiptConfig{OwnerURI: effect.OwnerURI, KeyID: effect.KeyID,
				SeedFile: writeFile(t, directory, "metadata-receipt", effectKey.Seed(), 0400)},
		},
	}
	build := func(c workloadEffectConfiguration) (WorkloadEffectScopedObservation, error) {
		peer, transport, err := c.loadProjectionMetadataEffectTransport(time.Second, []string{host + "client/guard"})
		if err != nil {
			return WorkloadEffectScopedObservation{}, err
		}
		return c.loadProjectionMetadataEffect(c.workloadKey(), peer, transport, []tls.Certificate{reader, control, ordinary}, nil)
	}
	installed, err := build(cfg)
	if err != nil || installed.OwnerURI != effect.OwnerURI || installed.Client == nil || installed.Openings == nil || installed.Signer == nil {
		t.Fatalf("Projection metadata Effect did not load: %v", err)
	}
	for _, step := range []uint16{1, 3, 5, 7} {
		if !installed.Openings.MatchesProjectionMetadataReceiptSigner(step, installed.Signer) || installed.Openings.MatchesReceiptSigner(step, installed.Signer) {
			t.Fatalf("step %d did not bind the metadata-only receipt signer", step)
		}
	}
	for _, test := range []struct {
		name string
		edit func(*projectionMetadataEffectConfig)
	}{
		{"missing Plan pin", func(p *projectionMetadataEffectConfig) { p.PlanPeerKeySHA256 = "" }},
		{"ordinary Guard caller", func(p *projectionMetadataEffectConfig) { p.PlanPeerURI = host + "client/guard" }},
		{"Effect client certificate as Plan", func(p *projectionMetadataEffectConfig) { p.PlanPeerKeySHA256 = scopedOwnerTestPin(ordinary.Leaf) }},
		{"receipt key as Plan", func(p *projectionMetadataEffectConfig) {
			p.PlanPeerKeySHA256 = profileOwnerTestSigningPin(t, effect.PublicKey)
		}},
		{"ordinary Effect bearer", func(p *projectionMetadataEffectConfig) { p.BearerFile = cfg.Controller.BearerFile }},
		{"ordinary Effect TLS client", func(p *projectionMetadataEffectConfig) { p.Coordinator.TLS = ordinaryTLS }},
		{"other Effect receipt ID", func(p *projectionMetadataEffectConfig) { p.Receipt.KeyID = "foreign-key" }},
		{"wrong predecessor after ACL", func(p *projectionMetadataEffectConfig) { p.Opening.Steps[4].Predecessors = []int{3} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed, profile := cfg, *cfg.ProjectionMetadata
			profile.Opening.Steps = slices.Clone(profile.Opening.Steps)
			changed.ProjectionMetadata = &profile
			test.edit(&profile)
			if _, err := build(changed); err == nil {
				t.Fatal("accepted mismatched Projection metadata Effect enrollment")
			}
		})
	}
	wire, err := json.Marshal(cfg.ProjectionMetadata)
	if err != nil {
		t.Fatal(err)
	}
	var parsed workloadEffectConfiguration
	if err := decodeStrictJSON([]byte(`{"projectionMetadata":`+string(wire)+`}`), &parsed, "workload effect owner configuration"); err != nil ||
		parsed.ProjectionMetadata == nil || parsed.ProjectionMetadata.PlanPeerKeySHA256 != cfg.ProjectionMetadata.PlanPeerKeySHA256 {
		t.Fatalf("strict owner config did not decode Projection metadata: %v", err)
	}
}
