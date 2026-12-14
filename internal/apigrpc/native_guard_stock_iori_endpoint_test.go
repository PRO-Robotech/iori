// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apigrpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const nativeGuardStockIoriConfigFile = "IORI_TEST_NATIVE_GUARD_STOCK_IORI_CONFIG"

type nativeGuardStockIoriConfiguration struct {
	Version            int    `json:"version"`
	JoinInputFile      string `json:"joinInputFile"`
	ExchangeDir        string `json:"exchangeDir"`
	Timeout            string `json:"timeout"`
	ExportApprovedPlan bool   `json:"exportApprovedPlan,omitempty"`
	Signer             struct {
		Audience  string `json:"audience"`
		Issuer    string `json:"issuer"`
		KeyID     string `json:"keyId"`
		PublicKey string `json:"publicKey"`
	} `json:"signer"`
	Server struct {
		CertificateFile string `json:"certificateFile"`
		KeyFile         string `json:"keyFile"`
		ClientCAFile    string `json:"clientCAFile"`
	} `json:"server"`
	Peers struct {
		Guard    string `json:"guard"`
		Effect   string `json:"effect"`
		Reporter string `json:"reporter"`
	} `json:"peers"`
}

type nativeGuardStockIoriReady struct {
	Version                int    `json:"version"`
	Origin                 string `json:"origin"`
	ServerURI              string `json:"serverURI"`
	PrivateAudience        string `json:"privateAudience"`
	ControllerID           string `json:"controllerID"`
	AccountID              string `json:"accountID"`
	EnvironmentID          string `json:"environmentID"`
	AssignmentGeneration   string `json:"assignmentGeneration"`
	SpecRevision           string `json:"specRevision"`
	ProtectedTargetsDigest string `json:"protectedTargetsDigest"`
}

// TestNativeGuardStockEffectIoriEndpoint is invoked as a compiled apigrpc
// test by the native runner. The runner holds the Effect owner and reporter
// processes, and writes an atomic stop marker only after its native checks.
func TestNativeGuardStockEffectIoriEndpoint(t *testing.T) {
	path := os.Getenv(nativeGuardStockIoriConfigFile)
	if path == "" {
		t.Skip("requires the external stock Effect runner configuration")
	}
	cfg, timeout := readNativeGuardStockIoriConfiguration(t, path)
	cert, roots, serverURI := loadNativeGuardStockIoriTLS(t, cfg)
	public, err := base64.RawURLEncoding.Strict().DecodeString(cfg.Signer.PublicKey)
	if err != nil || len(public) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(public) != cfg.Signer.PublicKey {
		t.Fatal("invalid installed stock Effect signing public key")
	}
	pins := joinedEffectActivationPins{
		Audience: cfg.Signer.Audience, Issuer: cfg.Signer.Issuer, KeyID: cfg.Signer.KeyID, PublicKey: ed25519.PublicKey(public),
	}
	release := readNativeGuardJoinInput(t, cfg.JoinInputFile)
	fixture := openJoinedEffectSignedActivation(t, release.seed, pins)
	checkNativeGuardStockIoriTarget(t, fixture, release, "pending_barrier")
	origin := startJoinedEffectActivationAPI(t, fixture, cert, roots, cfg.Peers.Guard, cfg.Peers.Effect, cfg.Peers.Reporter)

	exchange := cfg.ExchangeDir
	credentials := fixture.ActivationCredentials
	writeNativeGuardStockIoriInput(t, filepath.Join(exchange, "guard.bearer"), []byte(credentials.Guard+"\n"))
	writeNativeGuardStockIoriInput(t, filepath.Join(exchange, "effect.bearer"), []byte(credentials.Effect+"\n"))
	writeNativeGuardStockIoriInput(t, filepath.Join(exchange, "reporter.bearer"), []byte(credentials.Reporter+"\n"))
	if cfg.ExportApprovedPlan {
		// This is the canonical input to the separate Plan owner's restricted
		// PostgreSQL writer. The Iori endpoint does not share its database login.
		record, err := json.Marshal(release.record)
		if err != nil {
			t.Fatal("cannot encode the installed approved Plan record")
		}
		writeNativeGuardStockIoriInput(t, filepath.Join(exchange, "approved-plan.json"), record)
	}
	ready := nativeGuardStockIoriReady{
		Version: 1, Origin: origin, ServerURI: serverURI, PrivateAudience: fixture.authority.Audience(),
		ControllerID: joinedEffectController, AccountID: fixture.Address.AccountID, EnvironmentID: fixture.Address.EnvironmentID,
		AssignmentGeneration: strconv.FormatInt(fixture.Generation, 10), SpecRevision: strconv.FormatInt(fixture.Revision, 10),
		ProtectedTargetsDigest: release.seed.scope.ProtectedTargetsDigest,
	}
	payload, err := json.Marshal(ready)
	if err != nil || trustedfile.WritePrivate(filepath.Join(exchange, "ready.json"), payload) != nil {
		t.Fatal("cannot publish stock Iori fixture readiness")
	}
	t.Log("stock Iori private ingress is ready with the pinned assignment pending")
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	waitNativeGuardStockIoriStop(t, ctx, filepath.Join(exchange, "stop"))
	checkNativeGuardStockIoriTarget(t, fixture, release, "active")
	checkNativeGuardStockIoriActivation(t, fixture, release, pins)
	t.Log("stock Iori verified the persisted activation by the separately authenticated reporter")
}

func readNativeGuardStockIoriConfiguration(t *testing.T, path string) (nativeGuardStockIoriConfiguration, time.Duration) {
	t.Helper()
	var cfg nativeGuardStockIoriConfiguration
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		t.Fatal("stock Iori fixture requires an absolute configuration path")
	}
	raw, err := trustedfile.Read(path, 32<<10, true)
	if err != nil || len(raw) == 0 {
		t.Fatal("cannot read protected stock Iori fixture configuration")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		t.Fatal("invalid stock Iori fixture configuration")
	}
	timeout, err := time.ParseDuration(cfg.Timeout)
	if cfg.Version != 1 || err != nil || timeout <= 0 || timeout > 8*time.Minute {
		t.Fatal("stock Iori fixture requires version 1 and a positive timeout of at most 8 minutes")
	}
	for _, value := range []string{cfg.JoinInputFile, cfg.ExchangeDir, cfg.Server.CertificateFile, cfg.Server.KeyFile, cfg.Server.ClientCAFile} {
		if !filepath.IsAbs(value) || filepath.Clean(value) != value {
			t.Fatal("stock Iori fixture paths must be canonical and absolute")
		}
	}
	directory, err := trustedfile.OpenDirectory(cfg.ExchangeDir)
	if err != nil {
		t.Fatal("cannot open the private stock Iori exchange directory")
	}
	defer directory.Close()
	fi, err := directory.Stat()
	if err != nil || fi.Mode().Perm() != 0700 {
		t.Fatal("stock Iori exchange directory must have mode 0700")
	}
	if _, err := directory.Readdirnames(1); err != io.EOF {
		t.Fatal("stock Iori exchange directory must be empty")
	}
	return cfg, timeout
}

func loadNativeGuardStockIoriTLS(t *testing.T, cfg nativeGuardStockIoriConfiguration) (tls.Certificate, *x509.CertPool, string) {
	t.Helper()
	certificate, err := trustedfile.Read(cfg.Server.CertificateFile, 64<<10, false)
	if err != nil {
		t.Fatal("cannot read pinned stock Iori server certificate")
	}
	key, err := trustedfile.Read(cfg.Server.KeyFile, 16<<10, true)
	if err != nil {
		t.Fatal("cannot read protected stock Iori server key")
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		t.Fatal("invalid stock Iori server key pair")
	}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	now := time.Now()
	if err != nil || len(pair.Leaf.URIs) != 1 || pair.Leaf.VerifyHostname("localhost") != nil ||
		now.Before(pair.Leaf.NotBefore) || !now.Before(pair.Leaf.NotAfter) {
		t.Fatal("stock Iori server certificate requires localhost and one current SPIFFE URI")
	}
	serverURI := pair.Leaf.URIs[0].String()
	if !ownerhttp.ValidPeerURI(serverURI) || !ownerhttp.MatchesPeerURI(pair.Leaf, serverURI) {
		t.Fatal("invalid stock Iori server SPIFFE URI")
	}
	enrolled := map[string]bool{serverURI: true}
	for _, uri := range []string{cfg.Peers.Guard, cfg.Peers.Effect, cfg.Peers.Reporter} {
		if !ownerhttp.ValidPeerURI(uri) || enrolled[uri] {
			t.Fatal("stock Iori fixture requires a distinct SPIFFE URI for each enrolled client")
		}
		enrolled[uri] = true
	}
	ca, err := trustedfile.Read(cfg.Server.ClientCAFile, 32<<10, false)
	if err != nil {
		t.Fatal("cannot read the pinned client CA for stock Iori")
	}
	block, rest := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("stock Iori fixture requires one pinned client CA certificate")
	}
	clientCA, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !clientCA.IsCA || now.Before(clientCA.NotBefore) || !now.Before(clientCA.NotAfter) {
		t.Fatal("invalid stock Iori client CA certificate")
	}
	roots := x509.NewCertPool()
	roots.AddCert(clientCA)
	return pair, roots, serverURI
}

func writeNativeGuardStockIoriInput(t *testing.T, path string, raw []byte) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0400)
	if err != nil {
		t.Fatal("cannot create protected stock Iori exchange file")
	}
	t.Cleanup(func() {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Error("cannot remove protected stock Iori exchange file")
		}
	})
	modeErr := file.Chmod(0400)
	_, writeErr := file.Write(raw)
	closeErr := file.Close()
	if modeErr != nil || writeErr != nil || closeErr != nil {
		t.Fatal("cannot write protected stock Iori exchange file")
	}
}

func waitNativeGuardStockIoriStop(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	timer := time.NewTicker(25 * time.Millisecond)
	defer timer.Stop()
	for {
		if ctx.Err() != nil {
			t.Fatal("stock Iori fixture timed out waiting for its stop marker")
		}
		_, err := os.Lstat(path)
		if err == nil {
			raw, err := trustedfile.Read(path, 5, true)
			if err != nil || string(raw) != "stop\n" || ctx.Err() != nil {
				t.Fatal("invalid stock Iori fixture stop marker")
			}
			return
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("cannot check the stock Iori fixture stop marker")
		}
		select {
		case <-ctx.Done():
			t.Fatal("stock Iori fixture timed out waiting for its stop marker")
		case <-timer.C:
		}
	}
}

func checkNativeGuardStockIoriTarget(t *testing.T, fixture *joinedEffectServiceFixture, release nativeGuardJoinInput, mode string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	actor, err := fixture.authority.Authenticate(ctx, fixture.ActivationCredentials.Effect)
	if err != nil {
		t.Fatal("cannot authenticate the stock Effect target identity")
	}
	admitted := service.WithAttempt(ctx, actor, uuid.NewString(), "", store.PrivateAudience)
	current, err := fixture.Controller.GetTarget(admitted, &ioriv1.GetTargetRequest{EnvironmentId: fixture.Address.EnvironmentID})
	want := proto.CloneOf(release.target.GetTarget())
	want.Mode = mode
	if err != nil || !proto.Equal(current.GetTarget(), want) || current.GetPlanState() != release.target.GetPlanState() ||
		len(current.GetProtectedTargets()) != 1 || !proto.Equal(current.GetProtectedTargets()[0], release.target.GetProtectedTargets()[0]) ||
		current.GetProtectedTargetsDigest() != release.seed.scope.ProtectedTargetsDigest ||
		current.GetCurrent().GetNormalizationVersion() != release.seed.normalizationVersion ||
		current.GetCurrent().GetSpecDigest() != release.seed.declaration.Digest ||
		!proto.Equal(current.GetCurrent().GetSpec(), release.seed.declaration.Spec) ||
		!proto.Equal(current.GetTrustedBuildState(), release.target.GetTrustedBuildState()) ||
		!proto.Equal(current.GetActiveTrustedBuildBarrier(), release.target.GetActiveTrustedBuildBarrier()) {
		t.Fatalf("stock Iori did not present the exact rendered %s assignment", mode)
	}
}

func checkNativeGuardStockIoriActivation(t *testing.T, fixture *joinedEffectServiceFixture, release nativeGuardJoinInput, pins joinedEffectActivationPins) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var (
		at       time.Time
		evidence []byte
	)
	address := fixture.Address
	err := fixture.admin.QueryRow(ctx, `SELECT a.activated_boundary, a.evidence
		FROM iori.assignment_activations AS a
		JOIN iori.operation_receipts AS r USING (account_id, project_id, application_id, environment_id, operation_id)
		WHERE a.account_id = $1 AND a.project_id = $2 AND a.application_id = $3 AND a.environment_id = $4
		  AND a.generation = $5 AND a.base_revision = $6 AND r.revision = $6 AND r.barrier_generation = $5
		  AND r.subject_id = $7 AND r.client_id = $8 AND r.rpc = $9 AND r.result = 'activated' AND r.audience = 'private'`,
		address.AccountID, address.ProjectID, address.ApplicationID, address.EnvironmentID, fixture.Generation, fixture.Revision,
		joinedEffectSubject, joinedEffectReporterClient, store.ReportAssignmentBarrierRPC,
	).Scan(&at, &evidence)
	if err != nil {
		t.Fatal("stock Iori has no matching durable activation receipt from the enrolled reporter")
	}
	var archived struct {
		ObservedSeconds int64                   `json:"observedEpochSeconds"`
		ObservedNanos   int64                   `json:"observedNanos"`
		TargetsDigest   string                  `json:"protectedTargetsDigest"`
		Proofs          []store.BarrierEvidence `json:"proofs"`
	}
	digest := release.seed.scope.ProtectedTargetsDigest
	if err := json.Unmarshal(evidence, &archived); err != nil || archived.TargetsDigest != digest ||
		archived.ObservedSeconds <= 0 || archived.ObservedNanos < 0 || archived.ObservedNanos >= int64(time.Second) || len(archived.Proofs) != 1 {
		t.Fatal("stock Iori activation does not contain the exact archived barrier")
	}
	proof := archived.Proofs[0]
	scope := fenceproof.Scope{Kind: "workloads", TargetID: fixture.TargetID, Mechanism: "fenced_at_owner"}
	if proof.Kind != scope.Kind || proof.TargetID != scope.TargetID || proof.Mechanism != scope.Mechanism ||
		proof.Issuer != pins.Issuer || proof.KeyID != pins.KeyID {
		t.Fatal("stock Iori archived a barrier outside the installed Effect owner pin")
	}
	verifier := pins.verifier(t, fixture.TargetID)
	verified, err := verifier.Verify(proof.Attestation, at, fenceproof.Attempt{
		Address: fenceproof.Address(address), Generation: fixture.Generation, Revision: fixture.Revision,
		TargetsDigest: digest, RequestedAt: fixture.requestedAt, ObservedAt: time.Unix(archived.ObservedSeconds, archived.ObservedNanos).UTC(),
		Kind: scope.Kind, TargetID: scope.TargetID, Mechanism: scope.Mechanism, EvidenceRef: proof.EvidenceRef,
	})
	if err != nil || verified.JTI != proof.JTI {
		t.Fatal("stock Iori archived an invalid Effect owner's attestation")
	}
}
