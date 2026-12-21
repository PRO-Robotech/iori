//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"testing"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

func publicationDirectoryObservation(f *nativeProviderSourceFixture) dborderbridge.NativePublicationObservation {
	p := testWriterPublication(f.session, f.observation.Enrollment)
	return dborderbridge.NativePublicationObservation{Publication: p, DecisionID: uuid.NewString(), AssignmentID: f.session.TargetID,
		AssignmentGeneration: f.selection.AssignmentGeneration, AssignmentRevision: f.selection.SpecRevision,
		WorkloadServiceAccountID: f.selection.ServiceAccountID, WorkloadClientID: f.selection.ClientID,
		WALGeneration: 17, ServerSPKISHA256: sha256.Sum256([]byte("OpenBao endpoint"))}
}

func publicationDirectoryTLS(t *testing.T, f *nativeProviderSourceFixture, sessions *activeDatabaseWriterSessions,
) (NativeDatabaseInstallationDirectory, ownerhttp.Config, ownerhttp.Config, ownerhttp.Config, ownerhttp.Config) {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	const serverURI = "spiffe://provider.example/directory"
	const metadataURI = "spiffe://provider.example/metadata"
	const admissionURI = "spiffe://provider.example/admission"
	const publicationURI = "spiffe://provider.example/publication"
	makeCert := func(name, uri string, serial int64, use x509.ExtKeyUsage) (MTLS, tls.Certificate) {
		t.Helper()
		files := effectTestCertificate(t, dir, ca, caKey, name, uri, use, serial)
		pair, err := tls.LoadX509KeyPair(files.CertificateFile, files.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		return files, pair
	}
	files, serverLeaf := makeCert("directory", serverURI, 61, x509.ExtKeyUsageServerAuth)
	_, metadata := makeCert("metadata", metadataURI, 62, x509.ExtKeyUsageClientAuth)
	_, admission := makeCert("admission", admissionURI, 63, x509.ExtKeyUsageClientAuth)
	_, publication := makeCert("publication", publicationURI, 64, x509.ExtKeyUsageClientAuth)
	_, impostor := makeCert("impostor", publicationURI, 65, x509.ExtKeyUsageClientAuth)
	fingerprint := func(pair tls.Certificate) string {
		pin := sha256.Sum256(pair.Leaf.RawSubjectPublicKeyInfo)
		return hex.EncodeToString(pin[:])
	}
	address := fenceproof.Address(f.session.Scope.Address)
	cfg := NativeDatabaseInstallationDirectory{
		InstallationID: f.session.Scope.InstallationID,
		Provider: NativeDatabaseProviderRuntime{VaultAudience: f.session.VaultAudience,
			Listen:  ControllerListener{Address: "127.0.0.1:1", CertificateFile: files.CertificateFile, KeyFile: files.KeyFile, ClientCAFile: ca},
			PeerURI: metadataURI, PeerSPKI: sha256.Sum256(metadata.Leaf.RawSubjectPublicKeyInfo)},
		offer:         &databaseOfferReadiness{},
		AdmissionPeer: &AssignmentDatabaseAdmissionProviderPeer{Address: address, PeerURI: admissionURI, PeerSPKISHA256: fingerprint(admission)},
		PublicationPeer: &AssignmentDatabasePublicationPeer{
			Address: address, PeerURI: publicationURI, PeerSPKISHA256: fingerprint(publication)},
		ResolveWriter: sessions.resolve,
	}
	server, err := OpenNativeDatabaseInstallationDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := assignmentAdmissionProviderTestServe(t, server)
	roots := x509.NewCertPool()
	roots.AddCert(serverLeaf.Leaf)
	transport := func(cert tls.Certificate) ownerhttp.Config {
		return ownerhttp.Config{Origin: endpoint.URL, PeerURI: serverURI, RootCAs: roots, ClientCertificate: cert}
	}
	return cfg, transport(publication), transport(metadata), transport(admission), transport(impostor)
}

func publicationRawClient(t *testing.T, transport ownerhttp.Config, path string) *ownerhttp.Client {
	t.Helper()
	transport.Path = path
	transport.MinTLSVersion = tls.VersionTLS13
	transport.Timeout = dborderowner.DatabaseProviderProbeLifetime
	transport.RequestLimit = dborderbridge.NativePublicationConfirmationLimit
	transport.ResponseLimit = dborderbridge.NativePublicationConfirmationLimit
	client, err := ownerhttp.New(transport)
	if err != nil {
		t.Fatal(err)
	}
	return client
}
