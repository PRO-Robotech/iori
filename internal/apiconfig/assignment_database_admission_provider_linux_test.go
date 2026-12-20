//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/dborderproof"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestAssignmentDatabaseAdmissionUsesTheEnrolledProvider(t *testing.T) {
	const (
		directoryURI = "spiffe://provider.example/profile"
		metadataURI  = "spiffe://provider.example/metadata"
		readerURI    = "spiffe://provider.example/admission-reader"
		signerURI    = "spiffe://provider.example/admission"
		writerURI    = "spiffe://provider.example/writer"
	)
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	directoryTLS := effectTestCertificate(t, dir, ca, caKey, "directory", directoryURI, x509.ExtKeyUsageServerAuth, 151)
	otherDirectoryTLS := effectTestCertificate(t, dir, ca, caKey, "other-directory", directoryURI, x509.ExtKeyUsageServerAuth, 152)
	metadataTLS := effectTestCertificate(t, dir, ca, caKey, "metadata", metadataURI, x509.ExtKeyUsageClientAuth, 153)
	readerTLS := effectTestCertificate(t, dir, ca, caKey, "reader", readerURI, x509.ExtKeyUsageClientAuth, 154)
	signerTLS := effectTestCertificate(t, dir, ca, caKey, "signer", signerURI, x509.ExtKeyUsageServerAuth, 155)
	writerTLS := effectTestCertificate(t, dir, ca, caKey, "writer", writerURI, x509.ExtKeyUsageClientAuth, 156)
	fingerprint := func(files MTLS) [sha256.Size]byte {
		return sha256.Sum256(scopedOwnerTestLeaf(t, files).RawSubjectPublicKeyInfo)
	}
	metadataPin, readerPin, providerPin := fingerprint(metadataTLS), fingerprint(readerTLS), fingerprint(directoryTLS)
	f := newNativeProviderSourceFixture(t)
	selection, session := f.selection, f.session
	providerTargets := newAdmissionDecisionTarget(f.target)
	signerTargets := newAdmissionDecisionTarget(f.target)
	registry := dborderbridge.InstallationRegistry{
		InstallationID: selection.Scope.InstallationID, ControllerID: "controller", HomeAccountID: f.home,
		ClusterID: selection.ClusterID, VaultAudience: session.VaultAudience, Targets: providerTargets,
		Workload: dborderbridge.InstallationWorkloadTarget{TargetID: selection.TargetID, ComponentID: selection.ComponentID,
			RequiredPlatforms: []string{"linux/amd64"}},
	}
	session.ReadTarget = registry.ReadTarget
	registry.Targets = signerTargets
	var nativeCalls, directoryReads atomic.Int32
	var unavailableWAL, unavailableNative, changeEnrollment, withdrawFederation, waitNative atomic.Bool
	providerStarted, providerCanceled := make(chan struct{}), make(chan struct{})
	session.ConfirmWriter = func(ctx context.Context, scope dborderowner.Scope) error {
		if scope != selection.Scope || unavailableWAL.Load() {
			return dborderowner.ErrUnavailable
		}
		return ctx.Err()
	}
	var nativeUntil atomic.Pointer[time.Time]
	session.ReadProvider = func(ctx context.Context) (dborderbridge.NativeDatabaseProviderObservation, error) {
		nativeCalls.Add(1)
		if waitNative.Load() {
			close(providerStarted)
			<-ctx.Done()
			close(providerCanceled)
			return dborderbridge.NativeDatabaseProviderObservation{}, ctx.Err()
		}
		if unavailableNative.Load() {
			return dborderbridge.NativeDatabaseProviderObservation{}, dborderowner.ErrUnavailable
		}
		observation := f.observation
		observation.ValidUntil = time.Now().Add(2500 * time.Millisecond).UTC()
		if fixed := nativeUntil.Load(); fixed != nil {
			observation.ValidUntil = *fixed
		}
		if changeEnrollment.Load() {
			observation.Enrollment.MountAccessor = "kv_replaced"
		}
		if withdrawFederation.Load() {
			signerTargets.federationWithdrawn()
		}
		return observation, ctx.Err()
	}
	sessions, err := newActiveDatabaseWriterSessions(registry.InstallationID)
	if err != nil {
		t.Fatal(err)
	}
	peer := AssignmentDatabaseAdmissionProviderPeer{
		Address: fenceproof.Address(selection.Scope.Address), PeerURI: readerURI, PeerSPKISHA256: hex.EncodeToString(readerPin[:]),
	}
	directoryConfig := NativeDatabaseInstallationDirectory{
		InstallationID: registry.InstallationID, AdmissionPeer: &peer,
		Provider: NativeDatabaseProviderRuntime{Listen: assignmentAdmissionProviderTestListener(directoryTLS),
			PeerURI: metadataURI, PeerSPKI: metadataPin, VaultAudience: registry.VaultAudience},
		ControllerDatabase: Database{DSNFile: dir + "/registry.dsn", CAFile: ca}, WAL: &walauthority.Client{},
		CheckCNPG: func(context.Context, dborderowner.Scope) (time.Time, error) {
			t.Error("profile-only admission peer reached the installation offer")
			return time.Time{}, dborderowner.ErrUnavailable
		},
		CheckOpenBao: func(context.Context) (time.Time, error) {
			t.Error("profile-only admission peer reached the installation offer")
			return time.Time{}, dborderowner.ErrUnavailable
		},
		ResolveWriter: func(ctx context.Context, scope dborderowner.Scope) (dborderbridge.NativeDatabaseProviderProfileSession, error) {
			directoryReads.Add(1)
			return sessions.resolve(ctx, scope)
		},
	}
	for _, bad := range []AssignmentDatabaseAdmissionProviderPeer{
		{Address: peer.Address, PeerURI: metadataURI, PeerSPKISHA256: peer.PeerSPKISHA256},
		{Address: peer.Address, PeerURI: readerURI, PeerSPKISHA256: hex.EncodeToString(metadataPin[:])},
		{Address: peer.Address, PeerURI: directoryURI, PeerSPKISHA256: peer.PeerSPKISHA256},
	} {
		config := directoryConfig
		config.AdmissionPeer = &bad
		if _, err := OpenNativeDatabaseInstallationDirectory(config); !errors.Is(err, dborderowner.ErrDenied) {
			t.Fatalf("provider reused a peer identity: %v", err)
		}
	}
	directory, err := OpenNativeDatabaseInstallationDirectory(directoryConfig)
	if err != nil {
		t.Fatal(err)
	}
	providerEndpoint := assignmentAdmissionProviderTestServe(t, directory)
	base, _ := orderAdmissionTestProfile(t)
	settings := base.Settings
	settings.Scope, settings.EnvironmentScoped, settings.Vault = selection.Scope, true, selection.Vault
	settings.ClusterID, settings.NamespaceUID = selection.ClusterID, session.ProviderNamespaceUID
	source := dborderbridge.SourceOrder{
		Key: dborderowner.Key{Scope: selection.Scope, RequestID: "primary"}, Class: spec.DatabaseClassPostgresSmall,
		ControllerSubjectID: settings.ControllerSubjectID, AssignmentGeneration: selection.AssignmentGeneration,
		SpecRevision: selection.SpecRevision, SpecDigest: selection.SpecDigest, ProtectedTargetsDigest: f.target.GetProtectedTargetsDigest(),
	}
	key, private := databaseOrderGuardKey(t)
	config := AssignmentDatabaseAdmissionSignerConfig{
		Listen: assignmentAdmissionProviderTestListener(signerTLS), PeerURI: writerURI, PeerSPKI: fingerprint(writerTLS),
		Proof: AssignmentDatabaseDecisionPin{Issuer: "provider", KeyID: "admission",
			PublicKeyFile: writeFile(t, dir, "admission.pub", []byte(base64.RawURLEncoding.EncodeToString(key)), 0600)},
		SeedFile: writeFile(t, dir, "admission.seed", private.Seed(), 0600),
		Provider: &AssignmentDatabaseAdmissionProvider{
			Owner: ReadOwner{Origin: providerEndpoint.URL, PeerURI: directoryURI, TLS: readerTLS}, AdmissionPeer: peer,
			ServingCertificateFile: directoryTLS.CertificateFile, PeerSPKISHA256: hex.EncodeToString(providerPin[:]),
			Enrollment: f.observation.Enrollment,
		},
	}
	wrongReader := *config.Provider
	wrongReader.Owner.TLS = metadataTLS
	wrong := config
	wrong.Provider = &wrongReader
	if _, err := OpenAssignmentDatabaseAdmissionSigner(wrong, registry, settings, nil); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("signer reused the metadata reader: %v", err)
	}
	server, err := OpenAssignmentDatabaseAdmissionSigner(config, registry, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	signerEndpoint := assignmentAdmissionProviderTestServe(t, server)
	transport, _, err := loadControllerEndpoint(ReadOwner{Origin: signerEndpoint.URL, PeerURI: signerURI, TLS: writerTLS}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := newDatabaseOrderAdmissionClient(selection.Scope, registry.ControllerID, transport)
	if err != nil {
		t.Fatal(err)
	}
	checkFailure := func(expected error) {
		t.Helper()
		fact, proof, err := writer.Admit(t.Context(), source)
		if !errors.Is(err, expected) || fact != (dborderowner.Admission{}) || len(proof) != 0 {
			t.Fatalf("could not fail closed with %v: %v", expected, err)
		}
	}
	checkFailure(dborderowner.ErrDenied)
	if nativeCalls.Load() != 0 {
		t.Fatal("read provider evidence without a registered writer")
	}
	lifetime, withdraw := context.WithTimeout(t.Context(), time.Minute)
	defer withdraw()
	release, err := sessions.register(lifetime, session)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	until := time.Now().Add(2500 * time.Millisecond).UTC()
	nativeUntil.Store(&until)
	fact, proof, err := writer.Admit(t.Context(), source)
	if err != nil || !source.MatchesAdmission(fact) {
		t.Fatalf("did not sign the live scoped order: %v", err)
	}
	target := f.target.GetLiveWorkloadIdentity()
	binding := dborderbridge.InstallationScopeBinding{Scope: selection.Scope, ControllerID: registry.ControllerID,
		HomeAccountID: registry.HomeAccountID, ClusterID: selection.ClusterID, VaultAudience: registry.VaultAudience,
		ServiceAccountID: target.GetServiceAccountId(), ClientID: target.GetClientId(), ExpiresAt: target.GetExpiresAt().AsTime(),
		Generation: source.AssignmentGeneration, Revision: source.SpecRevision, SpecDigest: source.SpecDigest, TargetsDigest: source.ProtectedTargetsDigest}
	check, err := dborderbridge.NewInstallationAdmissionCheck(registry, binding)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := dborderproof.NewVerifier(settings, map[dborderproof.Role]dborderproof.VerificationKey{
		dborderproof.AdmissionRole: {Issuer: config.Proof.Issuer, KeyID: config.Proof.KeyID, PublicKey: key},
	}, dborderproof.Checks{Admission: check})
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.VerifyAdmission(t.Context(), fact, proof)
	if err != nil || !verified.ValidUntil.Equal(until) {
		t.Fatalf("validity did not follow the installed source lifetime: %v %v", verified.ValidUntil, err)
	}
	nativeUntil.Store(nil)

	metadataTransport, _, err := loadControllerEndpoint(ReadOwner{Origin: providerEndpoint.URL,
		PeerURI: directoryURI, TLS: metadataTLS}, dborderowner.DatabaseProviderProbeLifetime)
	if err != nil {
		t.Fatal(err)
	}
	metadataReader, err := newDatabaseProviderProfileClient(registry.InstallationID, metadataTransport)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metadataReader(t.Context(), selection); err != nil {
		t.Fatalf("the enrolled metadata reader lost profile access: %v", err)
	}
	profileTransport, _, err := loadControllerEndpoint(config.Provider.Owner, dborderowner.DatabaseProviderProbeLifetime)
	if err != nil {
		t.Fatal(err)
	}
	profileReader, err := newDatabaseProviderProfileClient(registry.InstallationID, profileTransport)
	if err != nil {
		t.Fatal(err)
	}
	foreignScope := selection
	foreignScope.Scope.Address.EnvironmentID = "ien-00000000000000002"
	a := foreignScope.Scope.Address
	foreignScope.Vault.Namespace = databaseidentity.OpenBaoNamespace(registry.InstallationID, a.AccountID, a.ProjectID, a.ApplicationID, a.EnvironmentID)
	before := directoryReads.Load()
	if _, err := profileReader(t.Context(), foreignScope); err == nil || directoryReads.Load() != before {
		t.Fatal("admission peer looked up a foreign scope")
	}
	profileTransport.Path = databaseProviderProbePath
	profileTransport.RequestLimit, profileTransport.ResponseLimit = databaseProviderProbeLimit, databaseProviderProbeLimit
	profileTransport.MinTLSVersion = tls.VersionTLS13
	probeTransport, err := ownerhttp.New(profileTransport)
	if err != nil {
		t.Fatal(err)
	}
	probe := databaseProviderProbeRequest{Version: 1, RequestID: "00000000-0000-4000-8000-000000000001",
		Scope: selection.Scope, Class: spec.DatabaseClassPostgresSmall}
	if _, status, err := probeTransport.PostStatus(t.Context(), directoryWireJSON(t, probe)); err != nil || status != http.StatusForbidden {
		t.Fatalf("admission peer gained installation-offer access: %d %v", status, err)
	}

	unavailableWAL.Store(true)
	checkFailure(dborderowner.ErrUnavailable)
	unavailableWAL.Store(false)
	unavailableNative.Store(true)
	checkFailure(dborderowner.ErrUnavailable)
	unavailableNative.Store(false)
	changeEnrollment.Store(true)
	checkFailure(dborderowner.ErrDenied)
	changeEnrollment.Store(false)
	withdrawFederation.Store(true)
	checkFailure(dborderowner.ErrDenied)
	withdrawFederation.Store(false)
	signerTargets.target.Store(f.target)
	changed := proto.CloneOf(f.target)
	changed.LiveWorkloadIdentity.ClientId = "soc00000000000000002"
	signerTargets.target.Store(changed)
	checkFailure(dborderowner.ErrUnavailable)
	signerTargets.target.Store(f.target)

	otherProvider := *config.Provider
	otherPin := fingerprint(otherDirectoryTLS)
	otherProvider.ServingCertificateFile, otherProvider.PeerSPKISHA256 = otherDirectoryTLS.CertificateFile, hex.EncodeToString(otherPin[:])
	wrong.Provider = &otherProvider
	other, err := OpenAssignmentDatabaseAdmissionSigner(wrong, registry, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	transport.Origin = assignmentAdmissionProviderTestServe(t, other).URL
	foreignProvider, err := newDatabaseOrderAdmissionClient(selection.Scope, registry.ControllerID, transport)
	if err != nil {
		t.Fatal(err)
	}
	before = directoryReads.Load()
	if _, proof, err := foreignProvider.Admit(t.Context(), source); !errors.Is(err, dborderowner.ErrUnavailable) || len(proof) != 0 || directoryReads.Load() != before {
		t.Fatalf("accepted a provider with the wrong serving key: %v", err)
	}

	waitNative.Store(true)
	request, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := writer.Admit(request, source)
		result <- err
	}()
	select {
	case <-providerStarted:
	case <-time.After(4 * time.Second):
		t.Fatal("native profile read did not start")
	}
	cancel()
	if err := <-result; !errors.Is(err, dborderowner.ErrUnavailable) {
		t.Fatalf("canceled request returned %v", err)
	}
	select {
	case <-providerCanceled:
	case <-time.After(time.Second):
		t.Fatal("cancellation did not reach the native observation")
	}
	waitNative.Store(false)
	release()
	checkFailure(dborderowner.ErrDenied)
}

func assignmentAdmissionProviderTestListener(files MTLS) ControllerListener {
	return ControllerListener{Address: "127.0.0.1:1", CertificateFile: files.CertificateFile,
		KeyFile: files.KeyFile, ClientCAFile: files.CAFile}
}

func assignmentAdmissionProviderTestServe(t *testing.T, server *http.Server) *httptest.Server {
	t.Helper()
	endpoint := httptest.NewUnstartedServer(server.Handler)
	endpoint.TLS, endpoint.Config.ErrorLog = server.TLSConfig, server.ErrorLog
	endpoint.StartTLS()
	t.Cleanup(endpoint.Close)
	return endpoint
}
