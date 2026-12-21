//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/scopedprojection"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

func TestScopedVaultProjectionProofOwnerInstallsBothDeploymentLeaves(t *testing.T) {
	cfg, guard, other := scopedVaultProjectionFixture(t)
	server, err := ownerListener(cfg.Proof.Listen, "projection test owner", cfg.Timeout.Value())
	if err != nil {
		t.Fatal(err)
	}
	installed, err := cfg.loadScopedProjectionOwner(t.Context(), server, scopedProjectionWALCertificate(t, cfg))
	if err != nil {
		t.Fatal(err)
	}
	if !server.Protocols.HTTP2() || server.Protocols.HTTP1() || server.TLSConfig.MinVersion != tls.VersionTLS13 {
		t.Fatal("scoped Projection listener must use TLS 1.3 and HTTP/2")
	}
	peer := func(leaf *x509.Certificate) tls.ConnectionState {
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
	}
	if server.TLSConfig.VerifyConnection(peer(guard)) != nil || server.TLSConfig.VerifyConnection(peer(other)) == nil {
		t.Fatal("TLS did not check the enrolled Guard's exact URI and SPKI during handshake")
	}
	if installed.early.Scope.Layout.Projection != 6 || installed.late.Scope.Layout.Projection != 18 ||
		installed.late.Scope.Layout.After.Profile != 27 || installed.early.Scope.Layout.Before.Plan.Material != 8 {
		t.Fatal("Projection clients did not derive the exact installed witness layouts")
	}
	cert := scopedProjectionCertificate(t, cfg.Proof.ControllerAuthority.TLS).Leaf
	runtime := scopedProjectionCertificate(t, cfg.Runtime.TLS).Leaf
	checkControllerProofTLSSeparation(t, installed.checkControllerIdentity, cert, runtime, guard, server.TLSConfig.Certificates[0].Leaf)

	cfg.checkControllerProofIdentity = installed.checkControllerIdentity
	reader, err := cfg.openProofReader(inertScopedProjectionJournal{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Handler, err = installed.handler(reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, trial := range []struct {
		path   string
		method string
		peer   *x509.Certificate
		status int
	}{
		{scopedprojection.Path, http.MethodPost, guard, http.StatusBadRequest},
		{scopedprojection.Path, http.MethodPost, other, http.StatusForbidden},
		{scopedprojection.Path, http.MethodGet, guard, http.StatusMethodNotAllowed},
		{workloadfederation.WorkloadProjectionPath, http.MethodPost, guard, http.StatusNotFound},
	} {
		req := httptest.NewRequest(trial.method, trial.path, strings.NewReader("{}"))
		state := peer(trial.peer)
		state.HandshakeComplete = true
		req.TLS, req.ProtoMajor = &state, 2
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, req)
		if response.Code != trial.status {
			t.Errorf("%s %s = %d, want %d", trial.method, trial.path, response.Code, trial.status)
		}
	}

	earlier, later := installed.early, installed.late
	earlier.Native.Applied, later.Native.Applied = reader, reader
	if handler, err := scopedprojection.NewDeploymentHandler(later, earlier); err == nil || handler != nil {
		t.Fatal("two signed Projection ordinals could be mounted in reversed order")
	}
	later.CallerSPKI = sha256.Sum256(other.RawSubjectPublicKeyInfo)
	if handler, err := scopedprojection.NewDeploymentHandler(earlier, later); err == nil || handler != nil {
		t.Fatal("two Projection leaves accepted different caller enrollments")
	}
}

func vaultProjectionMetadataFixture(t *testing.T) (vaultProjectionOwnerConfig, *x509.Certificate) {
	t.Helper()
	cfg, delivery, _ := scopedVaultProjectionFixture(t)
	guard := cfg.Proof.ScopedObservation
	cfg.Proof.ScopedObservation = nil
	cfg.Proof.WorkloadCallers = []string{delivery.URIs[0].String()}
	proofTLS := &cfg.Proof.ControllerAuthority.TLS
	dir := filepath.Dir(proofTLS.CAFile)
	*proofTLS = effectTestCertificate(t, dir, proofTLS.CAFile, filepath.Join(dir, "ca-key.pem"),
		"metadata-to-proof", apiruntime.DeploymentVaultProofCaller, x509.ExtKeyUsageClientAuth, 79)
	opening := guard.Opening
	opening.CoordinatorURI = guard.Receipt.OwnerURI
	opening.Steps = nil
	for i, role := range []string{"effect", "plan", "effect", "projection", "effect", "plan", "effect"} {
		index := slices.IndexFunc(guard.Opening.Steps, func(s scopedObservationStepConfig) bool { return s.Role == role })
		step := guard.Opening.Steps[index]
		step.Predecessors = nil
		if i > 0 {
			step.Predecessors = []int{i}
		}
		opening.Steps = append(opening.Steps, step)
	}
	proof := &vaultProjectionMetadataOwner{Slot: guard.Slot, Coordinator: guard.Coordinator, Plan: guard.Plan,
		PrivateClientID: "projection-metadata-client", PrivateAudience: guard.PrivateAudience, BearerFile: guard.BearerFile,
		Opening: opening, Receipt: guard.Receipt}
	cfg.Proof.ProjectionMetadata = proof
	w := &cfg.Workloads[0]
	w.Deployment.Controller.Connection = guard.Coordinator
	w.Deployment.Controller.Connection.TLS = guard.Effect.TLS
	w.Deployment.Controller.PrivateAudience = guard.PrivateAudience
	w.PlanOwner = guard.Plan
	w.PlanOwner.TLS = guard.Profile.TLS
	return cfg, delivery
}

func TestStockVaultProjectionOwnerInstallsDedicatedMetadataClients(t *testing.T) {
	cfg, _ := vaultProjectionMetadataFixture(t)
	proof, w := cfg.Proof.ProjectionMetadata, cfg.Workloads[0]
	installed, err := cfg.loadProjectionMetadataClients(t.Context(), w)
	if err != nil || installed == nil || installed.lifecycle == nil || installed.plans == nil {
		t.Fatalf("exact stock Projection metadata installation rejected: %v", err)
	}
	legacy, err := w.Deployment.Controller.Connection.TLS.Load()
	if err != nil {
		t.Fatal(err)
	}
	peers := []string{proof.Coordinator.PeerURI, proof.Plan.PeerURI}
	identities := []vaultRouteIdentity{{&legacy.Certificates[0], x509.ExtKeyUsageClientAuth}}
	if err := installed.checkSeparation(w, peers, identities); err != nil {
		t.Fatalf("independent role keys were rejected: %v", err)
	}
	if err := installed.checkSeparation(w, peers,
		[]vaultRouteIdentity{{&installed.plan.ClientCertificate, x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("same Plan TLS key accepted on a second role")
	}
	for _, change := range []func(*vaultProjectionMetadataOwner){
		func(p *vaultProjectionMetadataOwner) { p.PrivateClientID = w.ClientID },
		func(p *vaultProjectionMetadataOwner) { p.PrivateAudience = w.VaultAudience },
		func(p *vaultProjectionMetadataOwner) { p.Receipt.OwnerURI = "spiffe://site.test/unknown-owner" },
		func(p *vaultProjectionMetadataOwner) { p.Plan.TLS = p.Coordinator.TLS },
	} {
		bad := *proof
		change(&bad)
		cfg.Proof.ProjectionMetadata = &bad
		if rejected, err := cfg.loadProjectionMetadataClients(t.Context(), w); err == nil || rejected != nil {
			t.Error("wrong Projection metadata enrollment was installed")
		}
	}
}

func TestControllerVaultProjectionMetadataMountsOnlyWorkloadRoute(t *testing.T) {
	cfg, delivery := vaultProjectionMetadataFixture(t)
	server, err := ownerListener(cfg.Proof.Listen, "projection metadata test owner", cfg.Timeout.Value())
	if err != nil {
		t.Fatal(err)
	}
	server.TLSConfig.MinVersion = tls.VersionTLS13
	wal, err := cfg.WAL.Owner.TLS.Load()
	if err != nil {
		t.Fatal(err)
	}
	prepare, closeSlots, err := cfg.prepareControllerDeploymentProof(t.Context(), server, wal)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSlots()
	proof := scopedProjectionCertificate(t, cfg.Proof.ControllerAuthority.TLS).Leaf
	runtime := scopedProjectionCertificate(t, cfg.Runtime.TLS).Leaf
	material := scopedProjectionCertificate(t, cfg.Workloads[0].Material.MaterialAuthority.TLS).Leaf
	checkControllerProofTLSSeparation(t, cfg.checkControllerProofIdentity, proof, runtime, material,
		wal.Certificates[0].Leaf, server.TLSConfig.Certificates[0].Leaf)
	reader, err := cfg.openProofReader(inertScopedProjectionJournal{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.Handler, err = prepare(reader)
	if err != nil {
		t.Fatal(err)
	}

	for _, trial := range []struct {
		path string
		peer *x509.Certificate
		want int
	}{
		{workloadfederation.WorkloadProjectionPath, delivery, http.StatusBadRequest},
		{workloadfederation.WorkloadProjectionPath, runtime, http.StatusForbidden},
		{scopedprojection.Path, delivery, http.StatusNotFound},
		{vaultprojection.WorkloadPlanPolicyPath, delivery, http.StatusNotFound},
	} {
		req := httptest.NewRequest(http.MethodPost, trial.path, strings.NewReader("{}"))
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true,
			PeerCertificates: []*x509.Certificate{trial.peer}, VerifiedChains: [][]*x509.Certificate{{trial.peer}}}
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		server.Handler.ServeHTTP(w, req)
		if w.Code != trial.want {
			t.Errorf("%s returned %d, want %d", trial.path, w.Code, trial.want)
		}
	}
}

func checkControllerProofTLSSeparation(t *testing.T, check func(*x509.Certificate) error, proof *x509.Certificate, peers ...*x509.Certificate) {
	t.Helper()
	if check == nil || check(proof) != nil {
		t.Fatal("independent controller proof identity was rejected")
	}
	for _, peer := range peers {
		reissued := *proof
		reissued.RawSubjectPublicKeyInfo = peer.RawSubjectPublicKeyInfo
		if check(&reissued) == nil {
			t.Fatalf("controller proof certificate reused the key of %s", peer.URIs[0])
		}
		reissued = *proof
		reissued.URIs = peer.URIs
		if check(&reissued) == nil {
			t.Fatalf("controller proof certificate reused the URI of %s", peer.URIs[0])
		}
	}
}

func TestControllerVaultProjectionDeploymentProfilesAreExclusive(t *testing.T) {
	scoped, _, _ := scopedVaultProjectionFixture(t)
	metadata, _ := vaultProjectionMetadataFixture(t)
	dir := protectedFixtureDir(t)
	load := func(test string, c vaultProjectionOwnerConfig) (vaultProjectionOwnerConfig, error) {
		t.Helper()
		proof := *c.Proof
		if proof.Callers == nil {
			proof.Callers = []string{}
		}
		vault := map[string]any{
			"origin": c.Vault.Origin, "namespace": c.Vault.Namespace, "kvMount": c.Vault.KVMount,
			"profileDigest": c.Vault.ProfileDigest, "openBao": map[string]string{"issuer": c.Vault.OpenBao.Issuer},
		}
		if c.Vault.SubjectEntityIDs != nil {
			vault["subjectEntityIds"] = c.Vault.SubjectEntityIDs
		}
		raw, err := json.Marshal(map[string]any{
			"version": c.Version, "installationId": c.InstallationID, "timeout": "1s",
			"proof": proof, "vault": vault, "workloads": c.Workloads, "runtimeBindingAuthority": c.Runtime,
			"candidateAuthority": c.Authority,
		})
		if err != nil {
			t.Fatal(err)
		}
		return loadVaultProjectionConfig(writeFile(t, dir, test+".json", raw, 0400), true)
	}
	for _, trial := range []struct {
		name string
		want string
		cfg  vaultProjectionOwnerConfig
		edit func(*vaultProjectionOwnerConfig)
	}{
		{name: "scoped", cfg: scoped},
		{name: "metadata", cfg: metadata},
		{name: "both", want: "requires one exclusive static Deployment profile", cfg: scoped, edit: func(c *vaultProjectionOwnerConfig) {
			c.Proof.ProjectionMetadata = metadata.Proof.ProjectionMetadata
		}},
		{name: "human", want: "requires one exclusive static Deployment profile", cfg: scoped, edit: func(c *vaultProjectionOwnerConfig) {
			c.Proof.Callers = []string{"spiffe://site.test/human-caller"}
		}},
		{name: "job", want: "requires one exclusive static Deployment profile", cfg: metadata, edit: func(c *vaultProjectionOwnerConfig) {
			c.Proof.PlanPolicyCaller = "spiffe://site.test/job-caller"
		}},
		{name: "legacy-identity", want: "requires an enrolled static Deployment", cfg: metadata, edit: func(c *vaultProjectionOwnerConfig) {
			c.Workloads[0].ServiceAccountID = "fixture-service"
			c.Vault.SubjectEntityIDs = map[string]string{"service_account:fixture-service": "fixture-entity"}
		}},
		{name: "kubernetes", want: "requires an enrolled static Deployment", cfg: metadata, edit: func(c *vaultProjectionOwnerConfig) {
			c.Workloads[0].Material.Kubernetes.Origin = "https://kubernetes.site.test"
		}},
		{name: "outside-material-api", want: "requires the installed Iori API material authority", cfg: metadata, edit: func(c *vaultProjectionOwnerConfig) {
			owner := *c.Workloads[0].Material.MaterialAuthority
			owner.Origin = "https://outside.site.test"
			c.Workloads[0].Material.MaterialAuthority = &owner
		}},
	} {
		t.Run(trial.name, func(t *testing.T) {
			cfg := trial.cfg
			proof := *cfg.Proof
			cfg.Proof = &proof
			cfg.Workloads = slices.Clone(cfg.Workloads)
			if trial.edit != nil {
				trial.edit(&cfg)
			}
			got, err := load(trial.name, cfg)
			if trial.want != "" {
				if err == nil || !strings.Contains(err.Error(), trial.want) {
					t.Fatalf("conflicting static Deployment profile returned %v, want %q", err, trial.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.projectionConfig().HumanPolicies || !got.controllerWorkloadEnrolled(got.Workloads[0]) {
				t.Fatal("loaded static Deployment profile did not retain its exclusive enrollment")
			}
		})
	}
}

func TestScopedVaultProjectionProofOwnerRejectsConflictingConfiguration(t *testing.T) {
	fixture, _, _ := scopedVaultProjectionFixture(t)
	wrongBearer := writeFile(t, protectedFixtureDir(t), "wrong.bearer", []byte("unrelated-token"), 0400)
	for _, test := range []struct {
		name   string
		change func(*vaultProjectionOwnerConfig, *scopedVaultProjectionOwner)
	}{
		{"legacy workload fallback", func(cfg *vaultProjectionOwnerConfig, _ *scopedVaultProjectionOwner) {
			cfg.Proof.WorkloadCallers = []string{"spiffe://site.test/legacy-projection-caller"}
		}},
		{"missing public audience pin", func(cfg *vaultProjectionOwnerConfig, _ *scopedVaultProjectionOwner) { cfg.Vault.workloadOpenBao = nil }},
		{"wrong receipt owner", func(_ *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) {
			p.Receipt.OwnerURI = "spiffe://site.test/wrong-receipt"
		}},
		{"missing Graph successor", func(_ *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) {
			p.Opening.Steps = p.Opening.Steps[:28]
		}},
		{"same receipt and proof key", func(_ *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) {
			p.Proof.Key.PublicKey = p.Opening.Steps[5].PublicKey
		}},
		{"same receipt and bearer file", func(_ *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) { p.BearerFile = p.Receipt.SeedFile }},
		{"missing Guard SPKI", func(_ *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) { p.GuardPeerKeySHA256 = "" }},
		{"wrong claim SPKI", func(_ *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) {
			p.ClaimPeerKeySHA256 = strings.Repeat("d", 64)
		}},
		{"wrong private bearer", func(_ *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) { p.BearerFile = wrongBearer }},
		{"runtime binding directed to claim peer", func(cfg *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) {
			cfg.Runtime.Origin, cfg.Runtime.PeerURI = p.Coordinator.Origin, p.Coordinator.PeerURI
		}},
		{"shared claim and runtime listener", func(cfg *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) {
			cfg.Runtime.Origin = p.Coordinator.Origin
		}},
		{"shared claim and runtime server identity", func(cfg *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) {
			cfg.Runtime.PeerURI = p.Coordinator.PeerURI
		}},
		{"shared listener with explicit default port", func(cfg *vaultProjectionOwnerConfig, p *scopedVaultProjectionOwner) {
			p.Coordinator.Origin, cfg.Runtime.Origin = "https://api.site.test", "https://api.site.test:443"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := fixture
			proof, scoped := *fixture.Proof, *fixture.Proof.ScopedObservation
			runtime := *fixture.Runtime
			proof.ScopedObservation = &scoped
			cfg.Proof = &proof
			cfg.Runtime = &runtime
			test.change(&cfg, &scoped)
			server, err := ownerListener(cfg.Proof.Listen, "projection test owner", cfg.Timeout.Value())
			if err != nil {
				t.Fatal(err)
			}
			if got, err := cfg.loadScopedProjectionOwner(t.Context(), server, scopedProjectionWALCertificate(t, cfg)); err == nil || got != nil {
				t.Fatal("conflicting scoped Projection configuration admitted")
			}
		})
	}
}

func scopedVaultProjectionFixture(t *testing.T) (vaultProjectionOwnerConfig, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	var serial int64 = 40
	identity := func(name, uri string, usage x509.ExtKeyUsage) MTLS {
		t.Helper()
		serial++
		return effectTestCertificate(t, dir, ca, caKey, name, uri, usage, serial)
	}
	leaf := func(tls MTLS) *x509.Certificate {
		t.Helper()
		loaded, err := tls.Load()
		if err != nil {
			t.Fatal(err)
		}
		return loaded.Certificates[0].Leaf
	}
	spki := func(cert *x509.Certificate) string {
		digest := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		return hex.EncodeToString(digest[:])
	}
	owner := func(name, origin, peer string) ReadOwner {
		t.Helper()
		return ReadOwner{Origin: "https://" + origin + ".site.test", PeerURI: "spiffe://site.test/" + peer,
			TLS: identity(name, "spiffe://site.test/"+name, x509.ExtKeyUsageClientAuth)}
	}
	guardURI := "spiffe://site.test/guard-to-projection"
	guard := leaf(identity("guard-to-projection", guardURI, x509.ExtKeyUsageClientAuth))
	other := leaf(identity("other-guard-to-projection", guardURI, x509.ExtKeyUsageClientAuth))
	listener := identity("projection-listener", "spiffe://site.test/projection-listener", x509.ExtKeyUsageServerAuth)
	coordinator := owner("projection-to-claim", "api", "private-iori")
	coordinator.Origin += ":9443"
	runtime := owner("projection-to-runtime", "api", "vault-projection-authority-iori")
	runtime.Origin += ":11443"
	const account = "acc00000000000000000"
	const privateClaims = `{"sub":"controller-a","kaname_principal_id":"controller-a","kaname_principal_type":"service_account","kaname_account_id":"acc00000000000000000","kaname_active_account":"acc00000000000000000","aud":"private-iori"}`
	bearer := "header." + base64.RawURLEncoding.EncodeToString([]byte(privateClaims)) + ".signature"
	digest := "sha256:" + strings.Repeat("a", 64)
	scoped := &scopedVaultProjectionOwner{
		Slot: "deployment-slot", GuardPeerURI: guardURI, GuardPeerKeySHA256: spki(guard),
		ClaimPeerURI: "spiffe://site.test/projection-to-claim", ClaimPeerKeySHA256: spki(leaf(coordinator.TLS)), Coordinator: coordinator,
		PrivateAudience: "private-iori", BearerFile: writeFile(t, dir, "claim.bearer", []byte(bearer), 0400),
		Opening: scopedObservationOpeningConfig{CoordinatorURI: "spiffe://site.test/guard-to-api", IssuerURI: "spiffe://site.test/opening-issuer",
			KeyID: "opening-key", PublicKey: scopedProjectionPublicKey(100), AuthoritySHA256: strings.Repeat("b", 64), Steps: scopedProjectionTestSteps()},
		Receipt: scopedPlanReceiptConfig{OwnerURI: "spiffe://site.test/projection-receipt", KeyID: "projection-key",
			SeedFile: writeFile(t, dir, "projection.seed", bytes.Repeat([]byte{104}, ed25519.SeedSize), 0400)},
		Proof: scopedGuardProofConfig{ProfileID: "profile-a", ProfileDigest: digest, Audience: "delivery-route",
			Key: VaultRoleKey{Issuer: "delivery-a", KeyID: "delivery-key", PublicKey: scopedProjectionPublicKey(106)}},
		Plan: owner("projection-to-plan", "plan", "plan-server"), Profile: owner("projection-to-profile", "profile", "profile-server"),
		Effect: owner("projection-to-effect", "effect", "effect-server"),
	}
	proofCertificate := identity("projection-to-proof", apiruntime.ScopedVaultProofCaller, x509.ExtKeyUsageClientAuth)
	proofAuthority := ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer, TLS: proofCertificate}
	materialCertificate := identity("projection-to-material", deliveryProjectionCaller, x509.ExtKeyUsageClientAuth)
	materialAuthority := ReadOwner{Origin: cnpgKindWriterFenceOrigin, PeerURI: cnpgKindWriterFenceServer, TLS: materialCertificate}
	const service = "sva00000000000000000"
	const client = "soc00000000000000000"
	const app = "iap-00000000000000001"
	cfg := vaultProjectionOwnerConfig{Version: 1, InstallationID: "iori-mvp", Timeout: Duration(time.Second),
		Database: Database{DSNFile: dir + "/reader.dsn"}, Runtime: &runtime,
		WAL: WALConfig{Owner: owner("projection-to-wal", "wal", "wal-server"), Timeout: Duration(time.Second)},
		Proof: &projectionOwnerProof{ControllerObservation: true, ControllerAuthority: &proofAuthority,
			Listen: ControllerListener{Address: "127.0.0.1:8443", CertificateFile: listener.CertificateFile,
				KeyFile: listener.KeyFile, ClientCAFile: ca}, ScopedObservation: scoped},
		Vault: projectionOwnerVault{Origin: databaseOpenBaoOrigin, KVMount: "iori-kv", ProfileDigest: digest,
			OpenBao: &vaultprojection.OpenBaoJWTProfile{Issuer: "https://iam.site.test"}},
		Workloads: []projectionWorkloadSlot{{AccountID: account, ProjectID: "prj00000000000000000", ApplicationID: app,
			EnvironmentID: "ien-00000000000000001", ClusterID: kindDeliveryCluster, ComponentID: "worker", TargetID: "initial-workload", OwnerID: "effect-a",
			NamespaceUID: "e6c6d419-cdcc-4e3d-87a7-c9cd99afe1a3", ServiceAccountUID: "0726ff8f-62fa-4a7b-9123-336503d436b2",
			ServiceAccountID: service, ClientID: client, ProfileID: "profile-a", ProfileDigest: digest,
			VaultAudience: databaseOpenBaoOrigin + "/workload", FederationAudience: "https://iam.site.test",
			Material: workloadPlanMaterialAuthority{ClusterID: kindDeliveryCluster, MaterialAuthority: &materialAuthority,
				IoriKVMount: "iori-kv", KanameOrigin: "https://iam.site.test", VaultOrigin: databaseOpenBaoOrigin,
				Issuer: "https://iam.site.test", KeyID: client, ProtectedOwnerOrigin: "https://delivery.site.test",
				ProtectedOwnerCADigest: digest, Subjects: map[string]string{account + "/" + app: "service_account:" + service}},
			PlanOwner: owner("projection-to-stock-plan", "stock-plan", "stock-plan-server"),
			Deployment: &projectionWorkloadDeployment{Controller: effectController{ID: "controller-a", PrivateAudience: scoped.PrivateAudience,
				BearerFile: writeFile(t, dir, "stock.bearer", []byte(bearer), 0400),
				Connection: owner("projection-to-stock-controller", "private-iori", "private-iori")},
				ProfileOwner: owner("projection-to-stock-profile", "stock-profile", "stock-profile-server"),
				FenceOwner:   owner("projection-to-stock-fence", "stock-fence", "stock-fence-server")}}},
	}
	if err := cfg.loadControllerProofAudience(); err != nil {
		t.Fatal(err)
	}
	return cfg, guard, other
}

func scopedProjectionWALCertificate(t *testing.T, cfg vaultProjectionOwnerConfig) *tls.Certificate {
	t.Helper()
	return scopedProjectionCertificate(t, cfg.WAL.Owner.TLS)
}

func scopedProjectionCertificate(t *testing.T, material MTLS) *tls.Certificate {
	t.Helper()
	config, err := material.Load()
	if err != nil {
		t.Fatal(err)
	}
	return &config.Certificates[0]
}

func scopedProjectionPublicKey(seed byte) string {
	public := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return base64.RawURLEncoding.EncodeToString(public)
}

func scopedProjectionTestSteps() []scopedObservationStepConfig {
	roles := []string{"effect", "plan", "profile", "projection", "guard"}
	var steps []scopedObservationStepConfig
	add := func(role string, predecessors ...int) int {
		steps = append(steps, scopedObservationStepConfig{Role: role, OwnerURI: "spiffe://site.test/" + role + "-receipt",
			KeyID: role + "-key", PublicKey: scopedProjectionPublicKey(byte(101 + slices.Index(roles, role))), Predecessors: predecessors})
		return len(steps)
	}
	plan := func() int { return add("profile", add("effect", add("plan", add("effect")))) }
	projection := func(predecessor int) int {
		step := add("projection", predecessor)
		add("effect", plan())
		add("effect", plan())
		return step
	}
	add("effect", projection(add("guard", projection(add("effect", plan())))))
	return steps
}

type inertScopedProjectionJournal struct{}

func (inertScopedProjectionJournal) ReadApplied(context.Context, vaultprojection.ProjectionKey) (vaultprojection.Revision, error) {
	return vaultprojection.Revision{}, vaultprojection.ErrProjectionUnavailable
}
