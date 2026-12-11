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
	"strings"
	"testing"
	"time"
)

func TestScopedEffectStockConfigLoadsExactStepAndSigner(t *testing.T) {
	directory := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, directory)
	const effectURI = "spiffe://installed.test/owner/effect"
	const apiURI = "spiffe://installed.test/owner/private-api"
	receiptKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{10}, ed25519.SeedSize))
	openingKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize))
	encode := func(private ed25519.PrivateKey) string {
		return base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	}
	controller := effectController{
		ID: "controller-a", PrivateAudience: "iori-private",
		BearerFile: writeFile(t, directory, "private-bearer", []byte("unused-offline"), 0400),
		Connection: ReadOwner{Origin: "https://localhost:7443", PeerURI: apiURI,
			TLS: effectTestCertificate(t, directory, ca, caKey, "effect-client", "spiffe://installed.test/client/effect", x509.ExtKeyUsageClientAuth, 2)},
	}
	readerTLS := effectTestCertificate(t, directory, ca, caKey, "effect-reader", "spiffe://installed.test/reader/effect", x509.ExtKeyUsageServerAuth, 3)
	controlTLS := effectTestCertificate(t, directory, ca, caKey, "effect-control", "spiffe://installed.test/control/effect", x509.ExtKeyUsageServerAuth, 4)
	cfg := workloadEffectConfiguration{
		InstallationID: "installed", OwnerID: "effect-a", TargetID: "target-a", Controller: controller,
		Reader:  ControllerListener{CertificateFile: readerTLS.CertificateFile, KeyFile: readerTLS.KeyFile, ClientCAFile: ca},
		Control: ControllerListener{CertificateFile: controlTLS.CertificateFile, KeyFile: controlTLS.KeyFile, ClientCAFile: ca},
		Slot: effectSlot{AccountID: effectTestAccount, ProjectID: "project-a", ApplicationID: effectTestApplication,
			EnvironmentID: effectTestEnvironment, ClusterID: "cluster-a", ComponentID: "web"},
		ScopedObservation: &scopedEffectOwnerConfiguration{
			Slot: "effect-slot", Receipt: scopedEffectReceiptConfig{OwnerURI: effectURI, KeyID: "receipt-key",
				SeedFile: writeFile(t, directory, "scoped-seed", receiptKey.Seed(), 0400)},
			Opening: scopedObservationOpeningConfig{CoordinatorURI: "spiffe://installed.test/owner/guard", IssuerURI: apiURI,
				KeyID: "opening-key", PublicKey: encode(openingKey), AuthoritySHA256: strings.Repeat("a", 64),
				Steps: []scopedObservationStepConfig{
					{Role: "effect", OwnerURI: effectURI, KeyID: "receipt-key", PublicKey: encode(receiptKey)},
				}},
			Callers: []scopedEffectCallerConfig{{PeerURI: "spiffe://installed.test/owner/guard", Steps: []int{1}}},
		},
	}
	transport, err := loadWorkloadOwnerTransport(controller.Connection, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := loadKeyPair(cfg.Reader.CertificateFile, cfg.Reader.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	control, err := loadKeyPair(cfg.Control.CertificateFile, cfg.Control.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	build := func(t *testing.T, cfg workloadEffectConfiguration) (WorkloadEffectScopedObservation, error) {
		t.Helper()
		callers, err := cfg.ScopedObservation.loadCallers()
		if err != nil {
			return WorkloadEffectScopedObservation{}, err
		}
		return cfg.loadScopedEffectObservation(cfg.workloadKey(), transport, callers, reader, control)
	}
	if installed, err := build(t, cfg); err != nil || installed.OwnerURI != effectURI || len(installed.Callers) != 1 ||
		installed.Openings == nil || installed.Signer == nil || installed.Client == nil {
		t.Fatalf("configured scoped Effect owner was not loaded: %v", err)
	}
	for _, test := range []struct {
		name string
		edit func(*workloadEffectConfiguration)
	}{
		{"different role", func(c *workloadEffectConfiguration) { c.ScopedObservation.Opening.Steps[0].Role = "plan" }},
		{"different receipt owner", func(c *workloadEffectConfiguration) { c.ScopedObservation.Receipt.OwnerURI = apiURI }},
		{"different receipt key ID", func(c *workloadEffectConfiguration) { c.ScopedObservation.Receipt.KeyID = "other-key" }},
		{"selected ordinal outside graph", func(c *workloadEffectConfiguration) { c.ScopedObservation.Callers[0].Steps = []int{2} }},
		{"duplicate ordinal", func(c *workloadEffectConfiguration) { c.ScopedObservation.Callers[0].Steps = []int{1, 1} }},
		{"ordinary signer key file reused", func(c *workloadEffectConfiguration) { c.Signer.SeedFile = c.ScopedObservation.Receipt.SeedFile }},
		{"copied fence signer key", func(c *workloadEffectConfiguration) {
			c.Proofs.Keys = []ProofKey[FenceScope]{{PublicKey: encode(receiptKey)}}
		}},
		{"copied transition fence signer key", func(c *workloadEffectConfiguration) {
			c.TransitionProofs = &AssignmentProof{Keys: []ProofKey[FenceScope]{{PublicKey: encode(receiptKey)}}}
		}},
		{"untrusted seed", func(c *workloadEffectConfiguration) {
			c.ScopedObservation.Receipt.SeedFile = writeFile(t, directory, "wrong-scoped-seed", openingKey.Seed(), 0400)
		}},
		{"missing private audience", func(c *workloadEffectConfiguration) { c.Controller.PrivateAudience = "" }},
		{"missing authority fingerprint", func(c *workloadEffectConfiguration) { c.ScopedObservation.Opening.AuthoritySHA256 = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := cfg
			profile := *cfg.ScopedObservation
			profile.Opening.Steps = append([]scopedObservationStepConfig(nil), profile.Opening.Steps...)
			profile.Callers = append([]scopedEffectCallerConfig(nil), profile.Callers...)
			changed.ScopedObservation = &profile
			test.edit(&changed)
			if _, err := build(t, changed); err == nil {
				t.Fatal("accepted an unpinned scoped Effect profile")
			}
		})
	}
	for _, identity := range []struct {
		name    string
		keyFile string
		tls     tls.Certificate
	}{
		{"incoming-reader", cfg.Reader.KeyFile, reader},
		{"incoming-control", cfg.Control.KeyFile, control},
		{"outgoing-private-api", cfg.Controller.Connection.TLS.KeyFile, transport.ClientCertificate},
	} {
		t.Run(identity.name+" separate PEM and seed files", func(t *testing.T) {
			tlsKey, ok := identity.tls.PrivateKey.(ed25519.PrivateKey)
			if !ok {
				t.Fatal("test requires an Ed25519 certificate key")
			}
			changed := cfg
			profile := *cfg.ScopedObservation
			profile.Opening.Steps = append([]scopedObservationStepConfig(nil), profile.Opening.Steps...)
			profile.Receipt.SeedFile = writeFile(t, directory, "copied-"+identity.name+".seed", tlsKey.Seed(), 0400)
			if profile.Receipt.SeedFile == identity.keyFile {
				t.Fatal("test fixture reused the TLS file path")
			}
			profile.Opening.Steps[0].PublicKey = encode(tlsKey)
			changed.ScopedObservation = &profile
			if _, err := build(t, changed); err == nil || !strings.Contains(err.Error(), "distinct from Effect TLS keys") {
				t.Fatalf("copied TLS key in a separate receipt seed was not rejected: %v", err)
			}
		})
	}

	wire, err := json.Marshal(cfg.ScopedObservation)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"scopedObservation":` + string(wire) + `}`
	var decoded workloadEffectConfiguration
	if err := decodeStrictJSON([]byte(body), &decoded, "workload effect owner configuration"); err != nil ||
		decoded.ScopedObservation == nil || decoded.ScopedObservation.Callers[0].Steps[0] != 1 {
		t.Fatalf("stock strict decoder rejected the scoped observation block: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(body, `"steps":[1]`, `"Steps":[1]`, 1),
		strings.Replace(body, `"steps":[1]`, `"steps":[1],"steps":[1]`, 1),
		strings.Replace(body, `"slot":`, `"bearer":"uninstalled","slot":`, 1),
	} {
		if bad == body {
			t.Fatal("test did not modify a scoped shape")
		}
		if err := decodeStrictJSON([]byte(bad), &decoded, "workload effect owner configuration"); err == nil {
			t.Fatal("strict decoder accepted an alternate scoped observation shape")
		}
	}
}
