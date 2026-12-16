//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestHumanProjectionTransportUsesInstalledRuntimeIdentity(t *testing.T) {
	const (
		serverURI     = "spiffe://installed.test/owner/projection"
		writerURI     = "spiffe://installed.test/client/human-writer"
		proofURI      = "spiffe://installed.test/client/human-proof"
		candidateURI  = "spiffe://installed.test/client/candidate"
		primaryClient = "primary"
	)
	profile := vaultgrant.Profile{AuthMode: vaultkv.AuthProtectedOAuth, InstallationID: "installed", KVMount: "kv",
		VaultProfileDigest: "sha256:" + strings.Repeat("a", 64), VaultAudience: "https://vault.installed.test"}
	inventory := emptyHumanProjectionInventory{primary: primaryClient}
	authority, err := vaultgrant.NewProjectionAuthority(vaultgrant.ProjectionAuthorityConfig{
		Profile: profile, ModelRevision: "1", ModelDigest: "sha256:" + strings.Repeat("b", 64),
		ClientBindings: map[string]string{primaryClient: "vault-client"},
		PendingIntents: inventory, Published: inventory, HumanProjection: inventory,
	}, inventory, inventory, inventory)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := vaultgrant.NewProjectionAuthorityHandler(authority, vaultgrant.ProjectionAuthorityHandlerConfig{
		CallerURIs: []string{candidateURI, writerURI, proofURI}, Projects: []vaultgrant.RoleProject{}, Timeout: time.Second,
		HumanProjection: &vaultgrant.HumanProjectionEnrollment{
			CallerURI: writerURI, ProofCallerURI: proofURI, PrimaryClientID: primaryClient,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	var serial int64 = 1
	certificate := func(name, uri string, usage x509.ExtKeyUsage) MTLS {
		t.Helper()
		serial++
		return effectTestCertificate(t, dir, caFile, caKey, name, uri, usage, serial)
	}
	serverTLS := certificate("server", serverURI, x509.ExtKeyUsageServerAuth)
	listener := effectTestListener(t)
	server, err := ownerListener(ControllerListener{Address: listener.Addr().String(), CertificateFile: serverTLS.CertificateFile,
		KeyFile: serverTLS.KeyFile, ClientCAFile: caFile}, "human projection test", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server.TLSConfig.MinVersion, server.Handler = tls.VersionTLS13, handler
	effectTestServe(t, server, listener)

	owner := func(name, uri string) ReadOwner {
		t.Helper()
		return ReadOwner{Origin: "https://" + listener.Addr().String(), PeerURI: serverURI,
			TLS: certificate(name, uri, x509.ExtKeyUsageClientAuth)}
	}
	writer, proof := owner("writer", writerURI), owner("proof", proofURI)
	wal := owner("wal", "spiffe://installed.test/client/wal")
	wal.PeerURI = "spiffe://installed.test/owner/wal"
	config := vaultProjectionOwnerConfig{Timeout: Duration(time.Second), NativeWorkloads: &projectionNativeWorkloads{},
		Authority: owner("candidate", candidateURI), Runtime: &writer, WAL: WALConfig{Owner: wal}}
	candidate, err := config.candidateAuthorityTransport(nil)
	if err != nil {
		t.Fatal(err)
	}
	writerTransport, err := config.humanProjectionTransport(candidate, nil)
	if err != nil {
		t.Fatal(err)
	}
	proofConfig := config
	proofConfig.Runtime = &proof
	proofTransport, err := proofConfig.humanProjectionTransport(candidate, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := proofTransport.ClientCertificate.Leaf.URIs[0].String(); got != proofURI {
		t.Fatalf("human proof transport used %q, want %q", got, proofURI)
	}
	roster := vaultgrant.HumanProjectionRequest{InstallationID: profile.InstallationID, ProfileDigest: profile.VaultProfileDigest,
		AttemptID: "11111111-1111-4111-8111-111111111111"}
	writerClient, err := vaultgrant.NewHumanProjectionClient(writerTransport)
	if err != nil {
		t.Fatal(err)
	}
	page, err := writerClient.ReadHumanProjectionPage(t.Context(), roster)
	if err != nil || page == nil || page.Enrollments == nil || len(page.Enrollments) != 0 || page.Next != nil {
		t.Fatalf("exact runtime writer could not confirm an empty catalog: %+v, %v", page, err)
	}
	// A canonical request reaches the authenticated API handler with either peer.
	body := fmt.Appendf(nil, `{"attemptId":%q,"installationId":%q,"profileDigest":%q,"version":1}`,
		roster.AttemptID, roster.InstallationID, roster.ProfileDigest)
	for _, transport := range []ownerhttp.Config{candidate, proofTransport} {
		transport.Path = vaultgrant.HumanProjectionPath
		transport.RequestLimit, transport.ResponseLimit, transport.MinTLSVersion = 1024, 4096, tls.VersionTLS13
		client, err := ownerhttp.New(transport)
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := client.PostStatus(t.Context(), body); err != nil || status != http.StatusForbidden {
			t.Fatalf("non-writer reached human catalog: status=%d err=%v", status, err)
		}
	}

	for _, tc := range []struct {
		name   string
		change func(*vaultProjectionOwnerConfig)
	}{
		{"missing runtime", func(cfg *vaultProjectionOwnerConfig) { cfg.Runtime = nil }},
		{"missing native profile", func(cfg *vaultProjectionOwnerConfig) { cfg.NativeWorkloads = nil }},
		{"different origin", func(cfg *vaultProjectionOwnerConfig) { cfg.Runtime.Origin = "https://other.installed.test" }},
		{"different server peer", func(cfg *vaultProjectionOwnerConfig) { cfg.Runtime.PeerURI = "spiffe://other.installed.test/owner" }},
		{"candidate credential", func(cfg *vaultProjectionOwnerConfig) { cfg.Runtime.TLS = cfg.Authority.TLS }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid, runtime := config, *config.Runtime
			invalid.Runtime = &runtime
			tc.change(&invalid)
			if _, err := invalid.humanProjectionTransport(candidate, nil); err == nil {
				t.Fatal("inconsistent human projection transport was accepted")
			}
		})
	}
}

func TestProjectionCandidateSourceBySubjectUsesOnlySelectedSource(t *testing.T) {
	humanFailure := errors.New("human authority unavailable")
	for _, tc := range []struct {
		subject   string
		wantHuman bool
		wantError error
	}{
		{subject: "user:principal", wantHuman: true},
		{subject: "user:unavailable", wantHuman: true, wantError: humanFailure},
		{subject: "service_account:principal"},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			request := vaultgrant.ProjectionCandidateRequest{Scope: vaultgrant.ProjectionCandidateSelector{SubjectID: tc.subject}}
			answer := &vaultgrant.ProjectionCandidate{Scope: request.Scope}
			source := func(human bool) projectionTestCandidateRead {
				return func(ctx context.Context, got vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
					if ctx != t.Context() || got != request {
						t.Fatal("candidate route changed its context or request")
					}
					if human != tc.wantHuman {
						t.Fatal("candidate lookup used the wrong authority identity")
					}
					if tc.wantError != nil {
						return nil, tc.wantError
					}
					return answer, nil
				}
			}
			router := projectionCandidateSourceBySubject{defaultSource: source(false), humanSource: source(true)}
			got, err := router.ReadCandidate(t.Context(), request)
			if tc.wantError != nil {
				if got != nil || !errors.Is(err, tc.wantError) {
					t.Fatalf("human failure was not preserved: %+v, %v", got, err)
				}
			} else if got != answer || err != nil {
				t.Fatalf("candidate reply was not preserved: %+v, %v", got, err)
			}
		})
	}
}

type projectionTestCandidateRead func(context.Context, vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error)

func (f projectionTestCandidateRead) ReadCandidate(ctx context.Context, request vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
	return f(ctx, request)
}

type emptyHumanProjectionInventory struct {
	// The cold catalog endpoint only invokes ReadVaultHumanProjectionPage.
	vaultgrant.SnapshotStore
	vaultgrant.ModelReader
	vaultgrant.ProjectionSubjectChecker
	vaultgrant.PendingProjectionStore
	vaultgrant.PublishedProjectionStore
	vaultgrant.HumanProjectionStore
	primary string
}

func (f emptyHumanProjectionInventory) ReadVaultHumanProjectionPage(_ context.Context, primary string, after *store.VaultHumanProjectionScope) (store.VaultHumanProjectionPage, error) {
	if primary != f.primary || after != nil {
		return store.VaultHumanProjectionPage{}, errors.New("unexpected human catalog scope")
	}
	return store.VaultHumanProjectionPage{Scopes: []store.VaultHumanProjectionScope{}}, nil
}
