//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
)

func TestNativeDatabaseReferenceUsesScopedMetadataCredential(t *testing.T) {
	scope := workloadFactFixture().Scope
	access, data := databaseLoginTestAccess(t, scope)
	read := dborderowner.OpenBaoBindingRead{Scope: data.Scope, Vault: data.Vault, Version: "1",
		Path: databaseLoginMount + "/subkeys/orders/" + data.Enrollment.SourceID}

	authority := newDatabaseReferenceTestAuthority(t)
	root := databaseOpenBaoTestCA(t, 1, "Iori Kind Root CA", nil)
	issuer := databaseOpenBaoTestCA(t, 2, "Iori Kind openbao-server CA", root)
	leaf := databaseOpenBaoTestLeaf(t, 3, []string{"openbao", "openbao.prt-openbao.svc", kindidentity.OpenBaoServerName}, issuer)
	pin, err := kindidentity.BaoDatabaseMetadataPin(read, databaseLoginPrefix, access.Enrollment, sha256.Sum256(leaf.Leaf.RawSubjectPublicKeyInfo))
	if err != nil {
		t.Fatal(err)
	}

	var signed, issued atomic.Int32
	public := authority.signing.Public().(ed25519.PublicKey)
	caller := referencemeta.DatabaseOwnerPeer{URI: authority.clientLeaf.URIs[0].String(),
		SPKISHA256: sha256.Sum256(authority.clientLeaf.RawSubjectPublicKeyInfo), Role: referencemeta.DatabaseDeclarationRole}
	signer := openBaoBindingLeaseHandler(scope.Installation, []referencemeta.DatabaseOwnerPeer{caller}, time.Second,
		func(_ context.Context, q dborderowner.OpenBaoBindingFenceRequest) (dborderowner.OpenBaoBindingSignedFenceLease, error) {
			want := pin
			want.Challenge = q.Challenge
			if q != want || q.Challenge == ([32]byte{}) {
				t.Error("the signer received a different metadata enrollment")
				return dborderowner.OpenBaoBindingSignedFenceLease{}, dborderowner.ErrDenied
			}
			now := time.Now().UTC()
			lease := dborderowner.OpenBaoBindingFenceLease{Request: q, IssuedAt: now, ValidUntil: now.Add(10 * time.Second)}
			body, err := dborderowner.OpenBaoBindingFenceLeaseProofBody(lease)
			if err != nil {
				return dborderowner.OpenBaoBindingSignedFenceLease{}, err
			}
			signed.Add(1)
			return dborderowner.OpenBaoBindingSignedFenceLease{Lease: lease, Signature: ed25519.Sign(authority.signing, body)}, nil
		})
	server := authority.serve(t, authority.serving, signer.ServeHTTP)
	signerProfile := authority.config(server.URL)
	broker := effectTestCertificate(t, authority.dir, authority.ca, authority.caKey, "data-broker",
		"spiffe://database.example/data-broker", x509.ExtKeyUsageClientAuth, 5)
	dir := protectedFixtureDir(t)
	cfg := databaseWorkloadConfiguration{
		BindingClientCertificateFile: authority.client.CertificateFile, BindingClientKeyFile: authority.client.KeyFile,
		Data: databaseDataProfileConfig{
			VaultPathPrefix:        databaseLoginPrefix,
			RootCAFile:             writeFile(t, dir, "root.crt", databaseOpenBaoTestPEM(root), 0o600),
			ServingCAFile:          writeFile(t, dir, "issuer.crt", databaseOpenBaoTestPEM(issuer), 0o600),
			ServingCertificateFile: writeFile(t, dir, "server.crt", append(databaseOpenBaoTestPEM(leaf), databaseOpenBaoTestPEM(issuer)...), 0o600),
			Lease: DatabaseDataLeaseClientConfig{
				Origin: signerProfile.Origin, PeerURI: signerProfile.PeerURI, PeerSPKISHA256: signerProfile.PeerSPKISHA256,
				ServingCertificateFile: signerProfile.ServingCertificateFile,
				ClientCertificateFile:  broker.CertificateFile, ClientKeyFile: broker.KeyFile,
				LeasePublicKeyFile: writeFile(t, dir, "signer.pub", []byte(base64.RawURLEncoding.EncodeToString(public)), 0o400),
			},
		},
	}
	lease, err := cfg.bindingLease(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reused := cfg
	reused.BindingClientCertificateFile, reused.BindingClientKeyFile = broker.CertificateFile, broker.KeyFile
	if _, err := reused.bindingLease(time.Second); err == nil {
		t.Fatal("native binding lease accepted the data broker identity")
	}

	const token = "fixture.subkeys"
	component := access.Scope.ComponentID
	controller := &infrastructureReconciler{database: &databaseLoginController{
		scope: scope, component: component,
		metadata: func(ctx context.Context, q dborderowner.OpenBaoBindingFenceRequest, readLease databaseMetadataLease) (dborderowner.OpenBaoBindingCredential, error) {
			if q != pin {
				t.Error("the controller received a different metadata intent")
				return dborderowner.OpenBaoBindingCredential{}, dborderowner.ErrDenied
			}
			if _, err := rand.Read(q.Challenge[:]); err != nil {
				return dborderowner.OpenBaoBindingCredential{}, err
			}
			proof, err := readLease(ctx, q)
			body, bodyErr := dborderowner.OpenBaoBindingFenceLeaseProofBody(proof.Lease)
			if err != nil || bodyErr != nil || proof.Lease.Request != q || !ed25519.Verify(public, body, proof.Signature) {
				t.Error("the controller did not receive its signed metadata challenge")
				return dborderowner.OpenBaoBindingCredential{}, dborderowner.ErrDenied
			}
			issued.Add(1)
			return dborderowner.OpenBaoBindingCredential{Read: read, Enrollment: access.Enrollment,
				Token: token, ExpiresAt: time.Now().UTC().Add(500 * time.Millisecond)}, nil
		},
	}}
	queue := startInfrastructureAPI(t, controller.reconcile)
	client := databaseLoginTestClient(t, &workloadObservationAPI{
		lifetime: t.Context(), scope: scope, databaseComponent: component, tasks: queue, slots: make(chan struct{}, 1),
	}, apiruntime.WorkloadObservationCaller)

	guard := vaultWorkloadRouteConfiguration{Timeout: Duration(2 * time.Second),
		Vault: vaultRouteUpstream{Origin: read.Vault.Origin, CAFile: cfg.Data.ServingCAFile, OpenBao: &vaultRouteOpenBao{}}}
	selection := DatabaseProviderSelection{Scope: read.Scope, Vault: read.Vault, ComponentID: component, TargetID: scope.Target, ClusterID: scope.Cluster}
	profile := databaseProviderProfile{Enrollment: access.Enrollment, ValidUntil: time.Now().UTC().Add(3 * time.Second)}
	got, err := cfg.issueMetadata(t.Context(), guard, lease, client, selection, profile, read)
	if err != nil || got.Token != token || got.Read != read || got.Enrollment != access.Enrollment ||
		!time.Now().Before(got.ExpiresAt) || signed.Load() != 1 || issued.Load() != 1 {
		t.Fatalf("native metadata exchange failed: %v", err)
	}
}
