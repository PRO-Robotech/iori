//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/spec"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestAssignmentDatabaseAdmissionVerifiesRemoteDecisionAgainstLiveEnrollment(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	const (
		signerURI = "spiffe://provider.example/database-admission"
		writerURI = "spiffe://provider.example/database-writer"
		home      = "installation-home"
		audience  = "urn:iori:vault:workload"
	)
	signerTLS := effectTestCertificate(t, dir, ca, caKey, "admission", signerURI, x509.ExtKeyUsageServerAuth, 101)
	writerTLS := effectTestCertificate(t, dir, ca, caKey, "writer", writerURI, x509.ExtKeyUsageClientAuth, 102)
	servingKey := sha256.Sum256(scopedOwnerTestLeaf(t, signerTLS).RawSubjectPublicKeyInfo)
	writerKey := sha256.Sum256(scopedOwnerTestLeaf(t, writerTLS).RawSubjectPublicKeyInfo)
	public, private := databaseOrderGuardKey(t)
	proofPin := AssignmentDatabaseDecisionPin{Issuer: "provider", KeyID: "admission-role",
		PublicKeyFile: writeFile(t, dir, "admission.pub", []byte(base64.RawURLEncoding.EncodeToString(public)), 0600)}
	serverConfig := AssignmentDatabaseAdmissionSignerConfig{Proof: proofPin,
		SeedFile: writeFile(t, dir, "admission.seed", private.Seed(), 0600), PeerURI: writerURI, PeerSPKI: writerKey,
		Listen: ControllerListener{Address: "127.0.0.1:1", CertificateFile: signerTLS.CertificateFile, KeyFile: signerTLS.KeyFile, ClientCAFile: ca}}

	settings, source, target := installedAdmissionTestTarget(t, audience)
	scope, expires := settings.Scope, target.LiveWorkloadIdentity.ExpiresAt.AsTime()
	remote, local := newAdmissionDecisionTarget(target), newAdmissionDecisionTarget(target)
	registry := dborderbridge.InstallationRegistry{InstallationID: scope.InstallationID, ControllerID: "controller", HomeAccountID: home,
		ClusterID: settings.ClusterID, VaultAudience: audience, Targets: remote,
		Workload: dborderbridge.InstallationWorkloadTarget{TargetID: "workload", ComponentID: "worker", RequiredPlatforms: []string{"linux/amd64"}}}
	var allowed, revokeOnCheck atomic.Bool
	allowed.Store(true)
	policy := func(_ context.Context, fact dborderowner.Admission) (bool, time.Time, error) {
		if !source.MatchesAdmission(fact) {
			t.Error("the enrolled policy received a different source order")
		}
		if revokeOnCheck.Load() {
			remote.federationWithdrawn()
		}
		return allowed.Load(), time.Now().Add(5 * time.Second), nil
	}
	if _, err := OpenAssignmentDatabaseAdmissionSigner(serverConfig, registry, settings, nil); !errors.Is(err, dborderowner.ErrInvalid) {
		t.Fatalf("opened an independent signer without provider authorization: %v", err)
	}
	server, err := OpenAssignmentDatabaseAdmissionSigner(serverConfig, registry, settings, policy)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(server.Handler)
	endpoint.TLS, endpoint.Config.ErrorLog = server.TLSConfig, server.ErrorLog
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)

	writerConfig := assignmentDatabaseAdmission{
		Owner: ReadOwner{Origin: endpoint.URL, PeerURI: signerURI, TLS: writerTLS}, Proof: proofPin,
		ServingCertificateFile: signerTLS.CertificateFile, PeerSPKISHA256: hex.EncodeToString(servingKey[:]),
	}
	claims := &controllerEndpointClaims{origins: make(map[string]bool), identities: make(map[string]bool)}
	writer, err := writerConfig.open(2*time.Second, claims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writerConfig.open(2*time.Second, claims); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("reused the admission endpoint for another owner role: %v", err)
	}
	registry.Targets = local
	binding := dborderbridge.InstallationScopeBinding{Scope: scope, ControllerID: registry.ControllerID, HomeAccountID: home,
		ClusterID: settings.ClusterID, VaultAudience: audience,
		ServiceAccountID: target.LiveWorkloadIdentity.ServiceAccountId, ClientID: target.LiveWorkloadIdentity.ClientId, ExpiresAt: expires,
		Generation: source.AssignmentGeneration, Revision: source.SpecRevision, SpecDigest: source.SpecDigest, TargetsDigest: source.ProtectedTargetsDigest}
	owner := dborderbridge.NativeOwnerConfig{ControllerID: registry.ControllerID, ControllerHomeAccountID: home,
		Registry: dborderowner.Config{Scope: scope, ClusterID: settings.ClusterID, EnvironmentScoped: true}}
	if err := writer.bind(&owner, registry, binding); err != nil {
		t.Fatal(err)
	}
	if _, err := assignmentDatabaseDecisionPins(&owner, dborderproof.CloseRole, owner.Proof.Keys[dborderproof.AdmissionRole]); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("the Admission proof key was also enrolled for Close: %v", err)
	}
	verifier, err := dborderproof.NewVerifier(settings, owner.Proof.Keys, owner.Proof.Checks)
	if err != nil {
		t.Fatal(err)
	}
	check := func(fact dborderowner.Admission, proof []byte, want bool) {
		t.Helper()
		got, err := verifier.VerifyAdmission(t.Context(), fact, proof)
		if err != nil || want == got.ValidUntil.IsZero() {
			t.Fatalf("admission did not respect the current enrolled decision, got validity %v error %v", got.ValidUntil, err)
		}
	}
	fact, proof, err := owner.Admission.Admit(t.Context(), source)
	if err != nil || !source.MatchesAdmission(fact) {
		t.Fatalf("enrolled peer did not issue an exact decision: %v", err)
	}
	check(fact, proof, true)
	modified := fact
	modified.Key.RequestID = "other"
	check(modified, proof, false)
	local.federationWithdrawn()
	check(fact, proof, false)
	local.target.Store(target)
	changedIdentity := proto.CloneOf(target)
	changedIdentity.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
	local.target.Store(changedIdentity)
	check(fact, proof, false)
	local.target.Store(target)

	allowed.Store(false)
	if _, _, err := owner.Admission.Admit(t.Context(), source); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("provider denial issued a decision: %v", err)
	}
	allowed.Store(true)
	revokeOnCheck.Store(true)
	if _, _, err := owner.Admission.Admit(t.Context(), source); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("issuer used a withdrawn federation during authorization: %v", err)
	}
}

type assignmentAdmissionDecisionTarget struct {
	target atomic.Pointer[ioriv1.ControllerTarget]
}

func newAdmissionDecisionTarget(target *ioriv1.ControllerTarget) *assignmentAdmissionDecisionTarget {
	result := &assignmentAdmissionDecisionTarget{}
	result.target.Store(target)
	return result
}

func (*assignmentAdmissionDecisionTarget) BoundController() (string, string) {
	return "controller", "installation-home"
}

func (t *assignmentAdmissionDecisionTarget) GetTarget(context.Context, string) (*ioriv1.ControllerTarget, error) {
	return proto.CloneOf(t.target.Load()), nil
}

func (t *assignmentAdmissionDecisionTarget) federationWithdrawn() {
	value := proto.CloneOf(t.target.Load())
	value.LiveWorkloadIdentity = nil
	t.target.Store(value)
}

func TestDatabaseAdmissionReusesOnlyEnrolledProvisioner(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	otherCA, _ := writeTLSFiles(t, protectedFixtureDir(t))
	client := effectTestCertificate(t, dir, ca, caKey, "controller", installationControllerProxyURI, x509.ExtKeyUsageClientAuth, 131)
	reissued := effectTestCertificate(t, dir, ca, caKey, "reissued", installationControllerProxyURI, x509.ExtKeyUsageClientAuth, 132)
	server := effectTestCertificate(t, dir, ca, caKey, "proxy", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 133)
	serverPin := sha256.Sum256(scopedOwnerTestLeaf(t, server).RawSubjectPublicKeyInfo)
	key, _ := databaseOrderGuardKey(t)
	profile := assignmentDatabaseAdmission{
		Owner:          ReadOwner{Origin: installationProxyDatabaseOrigin, PeerURI: installationProxyServerURI, TLS: client},
		Proof:          AssignmentDatabaseDecisionPin{Issuer: "provider", KeyID: "admission", PublicKeyFile: writeFile(t, dir, "proof.pub", []byte(base64.RawURLEncoding.EncodeToString(key)), 0600)},
		ServingPinFile: writeFile(t, dir, "proxy.spki", []byte(hex.EncodeToString(serverPin[:])), 0600),
	}
	fresh := func() *controllerEndpointClaims {
		claims := &controllerEndpointClaims{installed: true, origins: map[string]bool{}, identities: map[string]bool{}}
		transport, pin, err := loadControllerEndpoint(profile.Owner, time.Second)
		if err != nil || !claims.claimProxyEndpoint(pin, transport, installationProxyDatabaseOrigin) {
			t.Fatalf("missing metadata role: %v", err)
		}
		claims.databaseProvisioner = true
		return claims
	}
	claims := fresh()
	admission, err := profile.open(time.Second, claims)
	if err != nil || admission.peer.PeerSPKISHA256 != serverPin || !admission.peer.RootCAs.Equal(claims.proxyRoots) {
		t.Fatalf("lost serving or issuer pin: %v", err)
	}
	if _, err := profile.open(time.Second, claims); err == nil {
		t.Fatal("reused admission twice")
	}
	for name, edit := range map[string]func(*assignmentDatabaseAdmission, *controllerEndpointClaims){
		"foreign client leaf": func(p *assignmentDatabaseAdmission, c *controllerEndpointClaims) { p.Owner.TLS = reissued },
		"other trust":         func(p *assignmentDatabaseAdmission, c *controllerEndpointClaims) { p.Owner.TLS.CAFile = otherCA },
		"policy listener": func(p *assignmentDatabaseAdmission, c *controllerEndpointClaims) {
			p.Owner.Origin = installationProxyPolicyOrigin
		},
		"policy only":        func(p *assignmentDatabaseAdmission, c *controllerEndpointClaims) { c.databaseProvisioner = false },
		"unclaimed listener": func(p *assignmentDatabaseAdmission, c *controllerEndpointClaims) { delete(c.origins, p.Owner.Origin) },
		"standalone":         func(p *assignmentDatabaseAdmission, c *controllerEndpointClaims) { c.installed = false },
		"mixed trust": func(p *assignmentDatabaseAdmission, c *controllerEndpointClaims) {
			p.ServingCertificateFile = server.CertificateFile
		},
		"second pin": func(p *assignmentDatabaseAdmission, c *controllerEndpointClaims) {
			p.PeerSPKISHA256 = hex.EncodeToString(serverPin[:])
		},
		"missing pin": func(p *assignmentDatabaseAdmission, c *controllerEndpointClaims) { p.ServingPinFile = dir + "/absent" },
	} {
		t.Run(name, func(t *testing.T) {
			changed, c := profile, fresh()
			edit(&changed, c)
			if _, err := changed.open(time.Second, c); err == nil || c.databaseAdmission {
				t.Fatal("accepted unbound admission profile")
			}
		})
	}
}

func installedAdmissionTestTarget(t *testing.T, audience string) (dborderproof.Settings, dborderbridge.SourceOrder, *ioriv1.ControllerTarget) {
	t.Helper()
	existing, source := orderAdmissionTestProfile(t)
	settings := existing.Settings
	scope := settings.Scope
	a := scope.Address
	settings.EnvironmentScoped = true
	settings.Vault.Namespace = databaseidentity.OpenBaoNamespace(scope.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	target := proto.CloneOf(existing.Targets.(orderAdmissionTestTarget).value)
	target.Target.Generation, source.AssignmentGeneration = 1, 1
	target.TrustedBuildState = &ioriv1.TrustedBuildState{
		Mode: "base", AssignmentGeneration: 1, RequiredPlatforms: []string{"linux/amd64"}, TransitionOpen: proto.Bool(false),
	}
	normalized, err := spec.NormalizeV1(target.Current.Spec, target.Current.NormalizationVersion)
	if err != nil {
		t.Fatal(err)
	}
	target.Current.ComponentFingerprints = []*ioriv1.ComponentFingerprint{
		{ComponentId: "worker", Fingerprint: normalized.ComponentFingerprints["worker"]},
	}
	expires := time.Now().Add(time.Minute).UTC()
	target.LiveWorkloadIdentity = &ioriv1.LiveWorkloadIdentity{ClusterId: settings.ClusterID, Audience: audience,
		ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(expires)}

	return settings, source, target
}
