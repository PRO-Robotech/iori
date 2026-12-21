//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestInstalledAdmissionUsesExistingMetadataChannelAndFreshBinding(t *testing.T) {
	settings, source, target := installedAdmissionTestTarget(t, "urn:iori:vault:workload")
	scope := source.Key.Scope
	settings.CNPGWriter.Name = "system:serviceaccount:prt-iori:iori-controller"
	settings.BindingWriter = settings.CNPGWriter
	d := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, d)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	issuer := effectTestCertificate(t, d, ca, caKey, "proxy", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 301)
	writer := orderAdmissionTestClientPair(t, d, ca, caKey, "writer", installationControllerProxyURI, 302)
	reader := orderAdmissionTestClientPair(t, d, ca, caKey, "reader", installationAPIProxyURI, 303)
	other := orderAdmissionTestClientPair(t, d, ca, caKey, "other", installationControllerProxyURI, 304)
	pub, private := databaseOrderGuardKey(t)
	pin := dborderproof.VerificationKey{Issuer: "provider", KeyID: "admission", PublicKey: pub}
	current := newAdmissionDecisionTarget(target)
	var reads, closes, confirms atomic.Int32
	var deny, changeNamespace, withdraw, staleWriter, changeWriter atomic.Bool
	var observed atomic.Int32
	var until atomic.Int64
	primary := settings.Vault
	primary.Namespace, primary.KVMount = "", "iori-kv"
	registry := dborderbridge.InstallationRegistry{InstallationID: scope.InstallationID, ControllerID: "controller", HomeAccountID: "installation-home", ClusterID: settings.ClusterID,
		VaultAudience: target.GetLiveWorkloadIdentity().GetAudience(), Workload: dborderbridge.InstallationWorkloadTarget{TargetID: "workload", ComponentID: "worker", RequiredPlatforms: []string{"linux/amd64"}}}
	a := installedDatabaseAdmission{registry: registry, audience: settings.Audience, pin: pin, seedFile: writeFile(t, d, "admission.seed", private.Seed(), 0600), namespaceUID: settings.NamespaceUID,
		directory: databaseMetadataDirectory{primary: primary, mount: settings.Vault.KVMount, component: "worker", targetID: "workload", cluster: settings.ClusterID,
			read: func(ctx context.Context, s dborderowner.Scope) (*ioriv1.ControllerTarget, error) {
				reads.Add(1)
				if s != scope {
					return nil, dborderowner.ErrDenied
				}
				return current.GetTarget(ctx, s.Address.EnvironmentID)
			},
			provider: func(context.Context, DatabaseProviderSelection) (DatabaseProviderSession, error) {
				t.Error("opened a second provider outside the WAL directory")
				return DatabaseProviderSession{}, dborderowner.ErrUnavailable
			}},
		writer: func(context.Context, dborderowner.Scope) (dborderproof.Principal, time.Time, error) {
			writer := settings.CNPGWriter
			read := observed.Add(1)
			expires := time.Now().UTC().Add(3 * time.Second)
			if staleWriter.Load() {
				expires = time.Now().Add(-time.Second)
			}
			if changeWriter.Load() && read%2 == 0 {
				writer.UID = "00000000-0000-4000-8000-000000000009"
			}
			if read == 1 {
				until.Store(expires.UnixNano())
			}
			return writer, expires, nil
		},
		resolve: func(ctx context.Context, d databaseMetadataDirectory, s dborderowner.Scope) (DatabaseMetadataScope, error) {
			if _, err := d.read(ctx, s); err != nil {
				return DatabaseMetadataScope{}, err
			}
			profile := dborderowner.Config{Scope: s, EnvironmentScoped: true, Vault: settings.Vault, ClusterID: settings.ClusterID, NamespaceUID: settings.NamespaceUID}
			if changeNamespace.Load() {
				profile.NamespaceUID = "00000000-0000-4000-8000-000000000009"
			}
			return DatabaseMetadataScope{Registry: profile, ValidUntil: time.Now().Add(6 * time.Second), Close: func() { closes.Add(1) }, Confirm: func(context.Context) error {
				confirms.Add(1)
				if deny.Load() {
					return dborderowner.ErrUnavailable
				}
				if withdraw.Load() {
					current.federationWithdrawn()
				}
				return nil
			}}, nil
		}}
	peers := []referencemeta.DatabaseOwnerPeer{
		{Role: referencemeta.DatabaseProvisionerRole, URI: installationControllerProxyURI, SPKISHA256: sha256.Sum256(writer.Leaf.RawSubjectPublicKeyInfo)},
		{Role: referencemeta.DatabaseDeclarationRole, URI: installationAPIProxyURI, SPKISHA256: sha256.Sum256(reader.Leaf.RawSubjectPublicKeyInfo)},
	}
	listen := ControllerListener{Address: "127.0.0.1:1", CertificateFile: issuer.CertificateFile, KeyFile: issuer.KeyFile, ClientCAFile: ca}
	s, err := databaseOrderMetadataListener(listen, peers, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s.Handler = http.NotFoundHandler()
	if err := a.mount(s, peers[1:]); err == nil {
		t.Fatal("missing provisioner accepted")
	}
	if err := a.mount(s, peers); err != nil {
		t.Fatal(err)
	}
	endpoint := httptest.NewUnstartedServer(s.Handler)
	endpoint.TLS, endpoint.Config.ErrorLog = s.TLSConfig, s.ErrorLog
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	issue := func(pair tls.Certificate, order dborderbridge.SourceOrder) (dborderowner.Admission, []byte, error) {
		client, err := newDatabaseOrderAdmissionClient(order.Key.Scope, registry.ControllerID, ownerhttp.Config{Origin: endpoint.URL, PeerURI: installationProxyServerURI,
			RootCAs: roots, ClientCertificate: pair, Timeout: 2 * time.Second, PeerSPKISHA256: sha256.Sum256(s.TLSConfig.Certificates[0].Leaf.RawSubjectPublicKeyInfo)})
		if err != nil {
			t.Fatal(err)
		}
		return client.Admit(t.Context(), order)
	}
	reject := func(pair tls.Certificate, order dborderbridge.SourceOrder) {
		t.Helper()
		if _, proof, err := issue(pair, order); err == nil || len(proof) != 0 {
			t.Fatalf("issued outside current binding: %v", err)
		}
	}
	reject(reader, source)
	reject(other, source)
	foreign := source
	foreign.Key.Scope.InstallationID = "foreign"
	reject(writer, foreign)
	foreign.Key.Scope = scope
	foreign.Key.Scope.Address.AccountID = registry.HomeAccountID
	reject(writer, foreign)
	if reads.Load() != 0 {
		t.Fatal("unauthorized request reached target authority")
	}
	fact, proof, err := issue(writer, source)
	if err != nil || !source.MatchesAdmission(fact) || closes.Load() != 1 || confirms.Load() != 1 {
		t.Fatalf("signed grant: %v, closes=%d confirms=%d reads=%d", err, closes.Load(), confirms.Load(), reads.Load())
	}
	verifier, err := dborderproof.NewVerifier(settings, map[dborderproof.Role]dborderproof.VerificationKey{dborderproof.AdmissionRole: pin},
		dborderproof.Checks{Admission: func(context.Context, dborderowner.Admission) (bool, time.Time, error) {
			return true, time.Now().Add(5 * time.Second), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if v, err := verifier.VerifyAdmission(t.Context(), fact, proof); err != nil || !time.Now().Before(v.ValidUntil) || v.ValidUntil.After(time.Unix(0, until.Load())) || observed.Load() != 2 {
		t.Fatalf("fresh decision did not verify: %v", err)
	}
	foreign = source
	foreign.Key.RequestID = "not-declared"
	reject(writer, foreign)
	foreign = source
	foreign.Key.Scope.Address.EnvironmentID = "ien-00000000000000002"
	reject(writer, foreign)
	if closes.Load() != 1 {
		t.Fatal("unassigned or undeclared order reached the provider")
	}
	changeNamespace.Store(true)
	reject(writer, source)
	changeNamespace.Store(false)
	deny.Store(true)
	reject(writer, source)
	deny.Store(false)
	withdraw.Store(true)
	reject(writer, source)
	if closes.Load() != 4 || confirms.Load() != 3 {
		t.Fatalf("provider check/release: %d / %d", confirms.Load(), closes.Load())
	}
	staleWriter.Store(true)
	reject(writer, source)
	staleWriter.Store(false)
	changeWriter.Store(true)
	withdraw.Store(false)
	observed.Store(0)
	current = newAdmissionDecisionTarget(target)
	reject(writer, source)
	if observed.Load() != 2 {
		t.Fatalf("writer was not re-observed around the provider decision: %d", observed.Load())
	}
	bad := a
	bad.pin.PublicKey, _ = databaseOrderGuardKey(t)
	if _, err := bad.key(); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("accepted mismatched signing seed: %v", err)
	}
}
