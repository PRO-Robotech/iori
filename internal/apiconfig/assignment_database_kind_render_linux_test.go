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

	"github.com/PRO-Robotech/iori/internal/dborderbridge"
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
		proxy.QualificationIssuer.Capture.Owner.TLS != proxy.MetadataVerifier.TLS {
		t.Fatal("the rendered profiles enroll different admission or capture material")
	}

	dir := protectedFixtureDir(t)
	qualifiedProfiles := map[string]*AssignmentDatabaseCNPG{}
	for _, name := range []string{"controller-cnpg.json", "proxy-cnpg.json", "capture-cnpg.json"} {
		var wire assignmentDatabaseCNPGFile
		raw := readRenderedDatabaseProfile(t, profiles, name, &wire)
		var material map[string]json.RawMessage
		if err := json.Unmarshal(raw, &material); err != nil {
			t.Fatal(err)
		}
		material["approvalPublicKeyFile"], _ = json.Marshal(filepath.Join(profiles, filepath.Base(wire.ApprovalPublicKeyFile)))
		raw, err := json.Marshal(material)
		if err != nil {
			t.Fatal(err)
		}
		path := writeFile(t, dir, name, raw, 0600)
		qualifiedProfiles[name], err = LoadAssignmentDatabaseCNPG(path)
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

	ca, caKey := writeTLSFiles(t, dir)
	var api Config
	readRenderedDatabaseProfile(t, profiles, "api.json", &api)
	var captureProfile databaseQualificationCaptureEnrollment
	captureRaw := readRenderedDatabaseProfile(t, profiles, "capture.json", &captureProfile)
	captureProfile, err := captureProfile.resolveKindPublicReferencesWithLoader(captureRaw, controller.InstallationID,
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
	issuer.Capture.Owner.TLS = proxyTLS
	capture, err := issuer.Capture.load(issuer.Read.Timeout.Value())
	if err != nil {
		t.Fatalf("could not load the rendered issuer's capture transport: %v", err)
	}
	if _, err := NewAssignmentDatabaseQualificationCaptureClient(proxy.InstallationID, read.CapturePublicKey, capture); err != nil {
		t.Fatalf("could not open the rendered independent capture client: %v", err)
	}

	audit := controller.DatabaseOrderAudit
	if audit == nil || audit.KindPeerSPKISHA256 != issuer.Capture.PeerSPKISHA256 ||
		audit.Owner.Origin != issuer.Capture.Owner.Origin || audit.Owner.PeerURI != issuer.Capture.Owner.PeerURI ||
		audit.Owner.TLS.CertificateFile != "/var/run/iori/database-qualification/audit-reader.crt" ||
		audit.Owner.TLS.KeyFile != "/var/run/iori/database-qualification/audit-reader.key" ||
		audit.Owner.TLS.CAFile != "/var/run/iori/controller/backend-servers-ca.crt" || ownedCNPG.file.Kubernetes.ServerCA == nil {
		t.Fatal("the controller and proxy require separate clients pinned to the same CNPG authority")
	}
	audit.Owner.TLS = effectTestCertificate(t, dir, ca, caKey, "reader", cnpgKindReaderURI, x509.ExtKeyUsageClientAuth, 103)
	native.CNPGFile = filepath.Join(dir, "controller-cnpg.json")
	native.CapturePublicKeyFile = filepath.Join(profiles, filepath.Base(native.CapturePublicKeyFile))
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
	ports.Platform.Owner.TLS, ports.Values.Owner.TLS, ports.Metadata.Owner.TLS = controllerTLS, controllerTLS, controllerTLS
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
	loaded, err := controller.openDatabaseRuntime(claims)
	if err != nil || loaded == nil || loaded.cnpg.serverCertificate == nil || !claims.databaseAdmission {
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
