// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/dborderbridge"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/walauthority"
)

func TestRenderedKindNativeDatabaseProfiles(t *testing.T) {
	profiles := os.Getenv("IORI_TEST_RENDERED_DB_CONFIG_DIR")
	if profiles == "" {
		t.Skip("render the installed Kind authority fixtures first")
	}
	var controller assignmentControllerConfig
	readRenderedDatabaseProfile(t, profiles, "controller.json", &controller)
	if err := controller.validateDatabaseRuntime(false); err != nil {
		t.Fatal(err)
	}
	var proxy databaseWorkloadConfiguration
	readRenderedDatabaseProfile(t, profiles, "proxy.json", &proxy)
	if proxy.QualificationIssuer == nil || proxy.OrderAdmission == nil {
		t.Fatal("the rendered database workload omitted its admission or qualification profile")
	}
	native := controller.DatabaseOrderRuntime
	if native == nil || proxy.OrderAdmission.Proof != native.Admission.Proof || proxy.OrderAdmission.Audience != native.Audience ||
		proxy.QualificationIssuer.CentralCapture == nil || !proxy.QualificationIssuer.CentralCapture.valid() ||
		proxy.QualificationIssuer.CentralCapture.Owner.TLS != proxy.MetadataVerifier.TLS {
		t.Fatal("the rendered profiles enroll different admission or capture material")
	}
	if native.Close.SQL.Directory != (Database{
		DSNFile: "/var/run/iori/database-qualification/qualification-directory.dsn",
		CAFile:  "/var/run/iori/database-qualification/ca.crt",
	}) {
		t.Fatal("the controller offer must use the installed qualification-directory projection")
	}

	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	installedDirectory := controller.StateDirectory
	if controller.StateVolume == "" || installedDirectory != filepath.Join(controller.StateVolume, "journal") {
		t.Fatal("the installed controller must use its private journal on a state volume")
	}
	controller.StateVolume = filepath.Join(dir, "state")
	controller.StateDirectory = filepath.Join(controller.StateVolume, "journal")
	if err := os.Mkdir(controller.StateVolume, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(controller.StateVolume, 0770); err != nil {
		t.Fatal(err)
	}
	journal, err := assignmentcontroller.OpenJournalVolume(controller.StateVolume)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	controller.journal = journal
	if controller.DatabaseOrderDirectory.GuardConfigFile != "/var/run/iori/cnpg-native/guard.json" {
		t.Fatal("controller must use the installed writer guard")
	}
	var guard nativeCNPGWriterGuardFile
	readRenderedDatabaseProfile(t, profiles, "guard.json", &guard)
	if guard.Kind == nil || guard.Version != 3 || !dbordereffect.ValidCNPGInstallationPlanSettings(guard.Kind.Profile.plan()) || guard.Kind.Reader.TLS != controller.DatabaseOrderAudit.Owner.TLS ||
		guard.ReadTokenFile != "/var/run/iori/cnpg-native/webhook-inventory.token" {
		t.Fatal("controller and writer guard enrollment differ")
	}
	controller.DatabaseOrderDirectory.GuardConfigFile = filepath.Join(profiles, "guard.json")
	qualifiedProfiles := map[string]*AssignmentDatabaseCNPG{}
	for _, name := range []string{"controller-cnpg.json", "proxy-cnpg.json", "capture-cnpg.json"} {
		var wire assignmentDatabaseCNPGFile
		raw := readRenderedDatabaseProfile(t, profiles, name, &wire)
		var material map[string]json.RawMessage
		if err := json.Unmarshal(raw, &material); err != nil {
			t.Fatal(err)
		}
		material["approvalPublicKeyFile"], _ = json.Marshal(filepath.Join(profiles, filepath.Base(wire.ApprovalPublicKeyFile)))
		var kube map[string]json.RawMessage
		if err := json.Unmarshal(material["kubernetes"], &kube); err != nil {
			t.Fatal(err)
		}
		if name == "controller-cnpg.json" {
			if wire.ApprovedDirectory != installedDirectory {
				t.Fatal("controller CNPG approvals must use the installed controller journal")
			}
			material["approvedDirectory"], _ = json.Marshal(controller.StateDirectory)
			if string(kube["caFile"]) != `"/var/run/iori/kubernetes/ca.crt"` {
				t.Fatal("controller must use its installed Kubernetes trust")
			}
			kube["caFile"], _ = json.Marshal(ca)
			material["kubernetes"], _ = json.Marshal(kube)
		}
		raw, err := json.Marshal(material)
		if err != nil {
			t.Fatal(err)
		}
		path := writeFile(t, dir, name, raw, 0600)
		if name == "proxy-cnpg.json" {
			if kube["caFile"] != nil || kube["readTokenFile"] != nil {
				t.Fatal("the proxy publication profile includes Kubernetes credentials")
			}
			qualifiedProfiles[name], err = loadPublishedAssignmentDatabaseCNPG(path)
		} else {
			qualifiedProfiles[name], err = LoadAssignmentDatabaseCNPG(path)
		}
		if err != nil {
			t.Fatalf("could not load rendered %s: %v", name, err)
		}
	}
	ownedCNPG := qualifiedProfiles["controller-cnpg.json"]
	proxyCNPG := qualifiedProfiles["proxy-cnpg.json"]
	if ownedCNPG.file.QualificationActivation == nil || proxyCNPG.file.QualificationActivation != nil ||
		ownedCNPG.serverPin != proxyCNPG.serverPin || ownedCNPG.file.Kubernetes.QualifierUID != proxyCNPG.file.Kubernetes.QualifierUID ||
		!ownedCNPG.approvalKey.Equal(proxyCNPG.approvalKey) {
		t.Fatal("the loaded qualification authorities do not share the enrolled Kubernetes and approval pins")
	}

	var api Config
	readRenderedDatabaseProfile(t, profiles, "api.json", &api)
	checkRenderedVaultProof(t, profiles, api)
	fence := api.CNPGKindWriterFence
	if fence == nil || fence.Qualification == nil || fence.AuditEpochUID != proxy.QualificationIssuer.AuditEpochUID {
		t.Fatal("missing controller-owned CNPG profile or inconsistent audit epoch")
	}
	scope, _, _ := cnpgKindOrderObservationFixture(t)
	target := ownedCNPG.namespace(scope.Namespace.Scope, "iori-kind")
	control := cnpgFenceController{profile: *fence, kubePin: ownedCNPG.serverPin, kubeCAFile: ca, tokenFile: filepath.Join(dir, "unused-controller.token")}
	request := cnpgProfileRequest{Namespace: target, EpochUID: fence.AuditEpochUID, Nonce: "655bafb6-4baa-4d64-b6b8-f6d58e96ffa5"}
	publicReader, err := control.profileReader(request)
	if err != nil {
		t.Fatalf("open installed public CNPG profile in the infrastructure controller: %v", err)
	}
	publicReader.CloseIdleConnections()
	invalid := *fence.Qualification
	invalid.Kubernetes.TokenFile = "/input/from-untrusted-process"
	control.profile.Qualification = &invalid
	if _, err := control.profileReader(request); err == nil {
		t.Fatal("controller accepted a token file from the shared profile")
	}
	control.profile = *fence
	request.Namespace.NamespaceUID = request.Nonce
	if _, err := control.profileReader(request); err == nil {
		t.Fatal("controller accepted a different namespace lifetime")
	}
	var captureProfile databaseQualificationCaptureEnrollment
	captureRaw := readRenderedDatabaseProfile(t, profiles, "capture.json", &captureProfile)
	captureProfile, err = captureProfile.resolveKindPublicReferencesWithLoader(captureRaw, controller.InstallationID,
		func() (map[string]string, error) { return syntheticKindQualificationCapturePins(), nil })
	if err != nil {
		t.Fatal(err)
	}
	if captureProfile.VaultProfileDigest != api.Platform.Vault.ProfileDigest || api.VaultProjectionAuthority == nil ||
		api.VaultProjectionAuthority.NativeWorkloads == nil || api.VaultProjectionAuthority.NativeWorkloads.QualificationCallerURI != qualificationCaptureTargetURI {
		t.Fatal("the deferred capture does not match the API target authorization and Vault profile")
	}
	captureCNPG := qualifiedProfiles["capture-cnpg.json"]
	if captureCNPG.file.QualificationActivation != nil || captureCNPG.serverPin != ownedCNPG.serverPin ||
		captureCNPG.file.Kubernetes.TokenFile == captureProfile.DryRunTokenFile || !captureCNPG.approvalKey.Equal(ownedCNPG.approvalKey) {
		t.Fatal("the deferred capture profile does not share the enrolled control plane and approval key with separate projected credentials")
	}
	captureProfile.Read.CapturePublicKeyFile = filepath.Join(profiles, filepath.Base(captureProfile.Read.CapturePublicKeyFile))
	captureProfile.Target.Owner.TLS = effectTestCertificate(t, dir, ca, caKey, "capture-target", qualificationCaptureTargetURI, x509.ExtKeyUsageClientAuth, 98)
	captureProfile.WAL.Owner.TLS = effectTestCertificate(t, dir, ca, caKey, "capture-wal", walauthority.QualificationCaptureURI, x509.ExtKeyUsageClientAuth, 99)
	captureCaller := AssignmentDatabaseQualificationPeer{URI: captureProfile.Caller.URI}
	captureCaller.SPKISHA256, _ = canonicalPublicPin(captureProfile.Caller.SPKISHA256, false)
	if _, err := captureProfile.readConfig(captureCNPG, controller.InstallationID, kindDeliveryCluster, captureCaller); err != nil {
		t.Fatalf("could not load the rendered deferred capture profile: %v", err)
	}

	catalog := api.Platform.References.Databases
	status := api.Runtime.DatabaseOrderStatus
	if catalog.Owner == nil || status == nil || catalog.Owner.Origin != installedDatabaseMetadataOrigin ||
		catalog.Owner.PeerURI != installedDatabaseMetadataURI || status.Origin != installedDatabaseProviderOrigin ||
		status.PeerURI != installedDatabaseProviderURI || status.PeerSPKISHA256 != "@iori-public:iori-controller-database-provider-server.spki.sha256" {
		t.Fatal("the rendered API configuration selects a different database metadata or order status authority")
	}
	catalog.Owner.TLS = effectTestCertificate(t, dir, ca, caKey, "api", installedDatabaseStatusCaller, x509.ExtKeyUsageClientAuth, 100)
	status.CAFile = ca
	statusPin := sha256.Sum256([]byte("synthetic installed status server SPKI"))
	status.PeerSPKISHA256 = hex.EncodeToString(statusPin[:])
	if _, err := status.load(api.InstallationID, catalog); err != nil {
		t.Fatalf("could not load the rendered API database status reader: %v", err)
	}

	controllerTLS := effectTestCertificate(t, dir, ca, caKey, "controller", installationControllerProxyURI, x509.ExtKeyUsageClientAuth, 101)
	if len(proxy.MetadataPeers) != 3 || proxy.MetadataPeers[2].URI != "spiffe://iori-kind.local/database-workload/verifier" {
		t.Fatal("the rendered workload verifier is missing its installed client identity")
	}
	proxyTLS := effectTestCertificate(t, dir, ca, caKey, "proxy", proxy.MetadataPeers[2].URI, x509.ExtKeyUsageClientAuth, 102)
	issuer := proxy.QualificationIssuer
	issuer.Read.CapturePublicKeyFile = filepath.Join(profiles, filepath.Base(issuer.Read.CapturePublicKeyFile))
	read, err := issuer.Read.load(proxyCNPG, dborderbridge.InstallationRegistry{}, nil)
	if err != nil {
		t.Fatalf("could not load the rendered qualification issuer's read profile: %v", err)
	}
	issuer.CentralCapture.Owner.TLS = proxyTLS
	_, peerPin, err := loadControllerEndpoint(issuer.CentralCapture.Owner, issuer.Read.Timeout.Value())
	if err != nil || peerPin.ClientURI != cnpgKindCaptureCaller {
		t.Fatalf("could not load the rendered issuer's central transport: %v", err)
	}
	qualificationCaller := AssignmentDatabaseQualificationPeer{URI: installationControllerProxyURI, SPKISHA256: sha256.Sum256([]byte("controller"))}
	capture, err := issuer.CentralCapture.client(proxy.InstallationID, proxyCNPG, &read, qualificationCaller, issuer.AuditEpochUID)
	if err != nil || read.published == nil || capture == nil || capture.readInstalled == nil || read.published.profile == nil ||
		read.published.order.server == nil || read.published.order.migration == nil || proxyCNPG.serverCertificate != nil || proxyCNPG.migrationMetadata != nil {
		t.Fatalf("missing central qualification, profile or certificate delivery: %v", err)
	}
	audit := controller.DatabaseOrderAudit
	if audit == nil || audit.KindPeerSPKISHA256 == "" || audit.Owner.Origin != cnpgKindReaderOrigin ||
		audit.Owner.PeerURI != "spiffe://iori-kind.local/owners/iori-cnpg-qualification-capture" ||
		audit.Owner.TLS.CertificateFile != "/var/run/iori/database-qualification/audit-reader.crt" ||
		audit.Owner.TLS.KeyFile != "/var/run/iori/database-qualification/audit-reader.key" ||
		audit.Owner.TLS.CAFile != "/var/run/iori/controller/backend-servers-ca.crt" || ownedCNPG.file.Kubernetes.ServerCA == nil {
		t.Fatal("only the controller enrolls the direct capture transport")
	}
	auditTLS := effectTestCertificate(t, dir, ca, caKey, "reader", cnpgKindReaderURI, x509.ExtKeyUsageClientAuth, 103)
	native.CNPGFile = filepath.Join(dir, "controller-cnpg.json")
	native.CapturePublicKeyFile = filepath.Join(profiles, filepath.Base(native.CapturePublicKeyFile))
	captureKey, err := loadD5LeasePublicKey(native.CapturePublicKeyFile)
	if err != nil || captureKey.Equal(ownedCNPG.approvalKey) {
		t.Fatalf("capture and approval require separate enrolled keys: %v", err)
	}
	admission := &native.Admission
	admission.Owner.TLS = controllerTLS
	admission.Proof.PublicKeyFile = filepath.Join(profiles, filepath.Base(admission.Proof.PublicKeyFile))
	proxyPin := sha256.Sum256([]byte("synthetic installed proxy SPKI"))
	admission.ServingPinFile = writeFile(t, dir, filepath.Base(admission.ServingPinFile), []byte(hex.EncodeToString(proxyPin[:])), 0600)
	ports := &native.OpenBao.Ports
	ports.GrantPublicKeyFile = filepath.Join(profiles, filepath.Base(ports.GrantPublicKeyFile))
	if ports.Values.Owner.Origin != "https://iori-vault-workload-route.prt-iori.svc.cluster.local:21443" {
		t.Fatal("the rendered binding value reader uses an unexpected authority")
	}
	ports.Values.Owner.TLS, ports.Metadata.Owner.TLS = controllerTLS, controllerTLS
	ports.Values.PeerSPKISHA256File = admission.ServingPinFile
	metadataPin := sha256.Sum256([]byte("synthetic installed binding lease SPKI"))
	ports.Metadata.PeerSPKISHA256File = writeFile(t, dir, filepath.Base(ports.Metadata.PeerSPKISHA256File), []byte(hex.EncodeToString(metadataPin[:])), 0600)
	directoryPin := sha256.Sum256([]byte("synthetic installed directory caller SPKI"))
	controller.DatabaseOrderDirectory.PeerSPKISHA256 = hex.EncodeToString(directoryPin[:])
	admissionTransport, peer, err := loadControllerEndpoint(admission.Owner, controller.Timeout.Value())
	if err != nil {
		t.Fatal(err)
	}
	claims := &controllerEndpointClaims{installed: true, databaseProvisioner: true, origins: map[string]bool{peer.Origin: true},
		identities: map[string]bool{}, proxyLeaf: admissionTransport.ClientCertificate.Leaf.Raw, proxyRoots: admissionTransport.RootCAs}
	loaded, err := controller.openDatabaseRuntimeWithTransport(claims, func(endpoint AssignmentDatabaseQualificationEndpoint, timeout time.Duration) (ownerhttp.Config, error) {
		if endpoint.Owner != audit.Owner || endpoint.PeerSPKISHA256 != audit.KindPeerSPKISHA256 {
			t.Fatal("qualification endpoint mismatch")
		}
		endpoint.Owner.TLS = auditTLS
		return endpoint.load(timeout)
	})
	if err != nil || loaded == nil || loaded.cnpg.serverCertificate == nil || loaded.cnpg.openJournal == nil || !claims.databaseAdmission {
		t.Fatalf("could not open the rendered controller runtime: %v", err)
	}
}

func readRenderedDatabaseProfile[T any](t *testing.T, dir, name string, target *T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	if err := decodeStrictJSON(raw, target, name); err != nil {
		t.Fatal(err)
	}
	return raw
}
