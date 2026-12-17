//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/pkg/controllerclient"
)

const (
	installationFixturePodUID   = "ab5919c7-f33e-4877-a811-c6faeecc3b01"
	installationFixtureAudience = "https://kubernetes.default.svc"
	installationFixtureIssuer   = "https://kubernetes.default.svc.cluster.local"
)

func TestAssignmentControllerInstallationWorkloadStartsWithoutTenantEnrollments(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	runtime, err := OpenAssignmentController(t.Context(), writeInstallationWorkloadConfig(t, cfg), false)
	if err != nil || runtime == nil || runtime.Poll == nil || runtime.Run == nil ||
		runtime.Interval != time.Second || runtime.Close == nil || runtime.Admission != nil {
		t.Fatalf("could not open empty installation runtime: %v", err)
	}
	runtime.Close()

	for _, test := range []struct {
		name string
		edit func(*assignmentControllerConfig)
		want string
	}{
		{name: "missing installation Project opt-in", edit: func(c *assignmentControllerConfig) {
			c.AccountTemplate.InstallationProjects = false
		}, want: "federated installation Project discovery"},
		{name: "shared Kubernetes credential path", edit: func(c *assignmentControllerConfig) {
			c.AccountTemplate.InstallationWorkload.DeploymentTokenFile = c.Iori.FederatedCredential.Kubernetes.TokenFile
		}, want: "separate projected Kubernetes credentials"},
		{name: "reused Kaname audience", edit: func(c *assignmentControllerConfig) {
			c.AccountTemplate.InstallationWorkload.KubernetesAudience = c.Iori.FederatedCredential.Issuance.Origin
		}, want: "separate Kubernetes API origin and audience"},
		{name: "wrong workload inventory", edit: func(c *assignmentControllerConfig) {
			c.AccountTemplate.Owners[0].TargetID = "wrong-owner"
		}, want: "does not match its installed verification key"},
		{name: "wrong WAL endpoint", edit: func(c *assignmentControllerConfig) {
			c.AccountTemplate.Owners[0].EmbeddedWorkload.WAL.Owner.Origin = c.Iori.Connection.Origin
		}, want: "distinct pinned endpoints and mTLS identities"},
		{name: "shared status origin", edit: func(c *assignmentControllerConfig) {
			profile := installationWorkloadStatusConfig(t)
			profile.Readback.Origin = profile.Observer.Origin
			c.AccountTemplate.InstallationWorkload.OrdinaryStatus = profile
		}, want: "distinct observer and readback origins and mTLS identities"},
		{name: "shared status client identity", edit: func(c *assignmentControllerConfig) {
			profile := installationWorkloadStatusConfig(t)
			profile.Readback.TLS = profile.Observer.TLS
			c.AccountTemplate.InstallationWorkload.OrdinaryStatus = profile
		}, want: "distinct observer and readback origins and mTLS identities"},
		{name: "invalid federation time", edit: func(c *assignmentControllerConfig) {
			c.Iori.FederatedCredential.TrustExpiresAt = "next year"
		}, want: "trust expiry must be an RFC3339 time"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := installationWorkloadConfigFixture(t)
			test.edit(&cfg)
			runtime, err := OpenAssignmentController(t.Context(), writeInstallationWorkloadConfig(t, cfg), false)
			if runtime != nil {
				runtime.Close()
			}
			if runtime != nil || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("untrusted profile opened: %v", err)
			}
		})
	}
}

func TestAssignmentControllerInstallationWorkloadRegistryCredentialIsolation(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	embedded := cfg.AccountTemplate.Owners[0].EmbeddedWorkload
	embedded.Registry.BearerTokenFile = filepath.Join(protectedFixtureDir(t), "registry-token")
	configFile := writeInstallationWorkloadConfig(t, cfg)
	runtime, err := OpenAssignmentController(t.Context(), configFile, false)
	if err != nil || runtime == nil {
		t.Fatalf("embedded workload rejected its dedicated registry token path: %v", err)
	}
	runtime.Close()

	for _, other := range []string{cfg.Iori.FederatedCredential.Kubernetes.TokenFile,
		cfg.AccountTemplate.InstallationWorkload.IdentityTokenFile, embedded.Signer.SeedFile,
		embedded.Database.DSNFile, embedded.WAL.Owner.TLS.KeyFile} {
		embedded.Registry.BearerTokenFile = other
		if err := os.Remove(configFile); err != nil {
			t.Fatal(err)
		}
		runtime, err := OpenAssignmentController(t.Context(), writeInstallationWorkloadConfig(t, cfg), false)
		if runtime != nil {
			runtime.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "separate projected bearer token file") {
			t.Fatalf("a shared registry credential path was not rejected: %v", err)
		}
	}
}

func TestInstalledNativeAdmissionRequiresKubeAPIServerPeer(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	cert, key := writeInstallationCertificate(t, cfg.StateDirectory)
	const callerURI = "spiffe://fixture.test/installation/kube-apiserver"
	cfg.AccountTemplate.InstallationWorkload.NativeAdmission = &assignmentNativeCreateAdmission{
		CallerURI: callerURI,
		Listen:    ControllerListener{Address: ":8443", CertificateFile: cert, KeyFile: key, ClientCAFile: cert},
	}
	runtime, err := OpenAssignmentController(t.Context(), writeInstallationWorkloadConfig(t, cfg), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runtime.Close)
	server := runtime.Admission
	if server == nil || server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.TLSConfig.ClientCAs == nil {
		t.Fatal("configured native admission must use verified kube-apiserver mTLS")
	}
	for _, test := range []struct {
		name, path, uri, body, denial string
		want                          int
	}{
		{"CREATE without peer", nativeadmission.NativeCreatePath, "", `{}`, "", http.StatusForbidden},
		{"CREATE with other peer", nativeadmission.NativeCreatePath, "spiffe://fixture.test/installation/other", `{}`, "", http.StatusForbidden},
		{"CREATE with installed peer", nativeadmission.NativeCreatePath, callerURI, `{}`, "", http.StatusBadRequest},
		{"UPDATE without peer", nativeadmission.NativeUpdatePath, "", `{}`, "", http.StatusForbidden},
		{"UPDATE with other peer", nativeadmission.NativeUpdatePath, "spiffe://fixture.test/installation/other", `{}`, "", http.StatusForbidden},
		{"UPDATE with installed peer", nativeadmission.NativeUpdatePath, callerURI, `{}`, "", http.StatusBadRequest},
		{"scale subresource with installed peer", nativeadmission.NativeUpdatePath, callerURI,
			`{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"operation":"UPDATE",
			"uid":"33112233-4455-4677-8899-aabbccddeeff","name":"ien-11111111111111111","namespace":"acc11111111111111111",
			"subResource":"scale","kind":{"group":"autoscaling","version":"v1","kind":"Scale"},
			"resource":{"group":"apps","version":"v1","resource":"deployments"},
			"options":{"apiVersion":"meta.k8s.io/v1","kind":"UpdateOptions"}}}`,
			`"allowed":false,"status":{"code":400,`, http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, test.path+"?timeout=5s", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			if test.uri != "" {
				leaf := launchAdmissionTestPeer(t, test.uri, time.Now().Add(time.Minute))
				request.TLS = &tls.ConnectionState{
					HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf},
					VerifiedChains: [][]*x509.Certificate{{leaf}},
				}
			}
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if response.Code != test.want || !strings.Contains(response.Body.String(), test.denial) {
				t.Fatalf("HTTP status = %d, want %d, response %s", response.Code, test.want, response.Body)
			}
		})
	}
}

func TestAssignmentControllerInstallationWorkloadFactoryUsesConfirmedLifetimes(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	_, pin, err := loadControllerEndpoint(cfg.Iori.Connection, cfg.Timeout.Value())
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := cfg.loadInstallationWorkload(t.Context(), pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(baseline.embedded.close)
	cfg.AccountTemplate.InstallationWorkload.OrdinaryStatus = installationWorkloadStatusConfig(t)
	profile, err := cfg.loadInstallationWorkload(t.Context(), pin)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(profile.embedded.close)
	if profile.embedded.pin.EmbeddedBinding != baseline.embedded.pin.EmbeddedBinding {
		t.Fatal("enabling observation changed the durable slot binding")
	}
	journal, err := assignmentcontroller.OpenJournal(cfg.StateDirectory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	factory, err := profile.factory(t.Context(), cfg,
		controllerclient.Config{ControllerID: cfg.Iori.ControllerID, AccountID: cfg.Iori.AccountID}, journal, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	address := fenceproof.Address{AccountID: "personal-account", ProjectID: "personal-project",
		ApplicationID: effectTestApplication, EnvironmentID: effectTestEnvironment}
	scope := ownercontrol.Scope{InstallationID: cfg.InstallationID, ControllerID: cfg.Iori.ControllerID,
		Address: address, Target: profile.embedded.pin.Target}
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: profile.config.ClusterID, AccountID: address.AccountID,
		ApplicationID: address.ApplicationID, NamespaceUID: "namespace-uid", ServiceAccountUID: "service-account-uid"}
	component := profile.owner.WorkloadComponentID
	built, err := factory.Build(t.Context(), scope, component, identity)
	if err != nil || built.Release == nil || !built.Slot.Creator.MatchesProfileIdentity(identity) || built.Owner.Scope != scope ||
		built.OwnerBinding != profile.embedded.pin.EmbeddedBinding || built.Status == nil ||
		built.Status.Observer == nil || built.Status.Readback == nil {
		t.Fatalf("could not build the exact dormant slot for the proven pair: %+v %v", built.Owner, err)
	}
	defer built.Release()
	object, _, err := built.Slot.Creator.EnrollmentBinding(address.AccountID, address.ApplicationID)
	if err != nil || object.Name != address.EnvironmentID || object.UID != "" {
		t.Fatalf("slot needed a Deployment UID before CREATE: %+v %v", object, err)
	}
	request, err := ownercontrol.Wrap(scope, map[string]any{"version": 1, "action": "read-slot", "componentId": component,
		"pair": map[string]string{"assignmentGeneration": "1", "specRevision": "1", "protectedTargetsDigest": "sha256:" + strings.Repeat("a", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := built.Owner.Transport.PostStatus(t.Context(), request); !errors.Is(err, workloadfence.ErrUnavailable) {
		t.Fatalf("unpublished Deployment was eligible for owner control: %v", err)
	}
	foreign := scope
	foreign.ControllerID = "wrong-controller"
	if _, err := factory.Build(t.Context(), foreign, component, identity); err == nil {
		t.Fatal("wrong controller built the protected owner")
	}
	identity.AccountID = "other-account"
	if _, err := factory.Build(t.Context(), scope, component, identity); err == nil {
		t.Fatal("foreign native identity built the protected owner")
	}
}

func installationWorkloadStatusConfig(t *testing.T) *assignmentInstallationStatus {
	t.Helper()
	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	endpoint := func(name string, serial int64) ReadOwner {
		return ReadOwner{
			Origin: "https://" + name + ".fixture.test", PeerURI: "spiffe://fixture.test/" + name + "/server",
			TLS: effectTestCertificate(t, dir, caFile, caKey, name+"-client", "spiffe://fixture.test/"+name+"/client",
				x509.ExtKeyUsageClientAuth, serial),
		}
	}
	return &assignmentInstallationStatus{Observer: endpoint("observer", 5), Readback: endpoint("readback", 6)}
}

func TestAssignmentControllerInstallationWorkloadCredentialChecksRotation(t *testing.T) {
	cfg := installationWorkloadConfigFixture(t)
	profile := cfg.AccountTemplate.InstallationWorkload
	if want := cfg.Iori.FederatedCredential.Issuance.Origin; want == profile.KubernetesAudience {
		t.Fatal("fixture must separate the Kubernetes and Kaname audiences")
	}
	binding, err := openInstallationKubernetesTokenScope(cfg.Iori.FederatedCredential.Kubernetes, profile.KubernetesAudience)
	if err != nil {
		t.Fatal(err)
	}
	path := profile.IdentityTokenFile
	reader, err := binding.credential(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		name string
		edit func(map[string]any)
	}{
		{name: "Kaname assertion audience", edit: func(v map[string]any) {
			v["aud"] = []string{cfg.Iori.FederatedCredential.Issuance.Origin}
		}},
		{name: "mixed audience", edit: func(v map[string]any) {
			v["aud"] = []string{binding.audience, cfg.Iori.PrivateAudience}
		}},
		{name: "wrong Pod lifetime", edit: func(v map[string]any) {
			v["kubernetes.io"].(map[string]any)["pod"].(map[string]string)["uid"] = "another-pod-uid"
		}},
		{name: "another ServiceAccount", edit: func(v map[string]any) {
			v["sub"] = "system:serviceaccount:prt-iori:other"
		}},
		{name: "expired", edit: func(v map[string]any) {
			v["exp"] = time.Now().Add(-time.Minute).Unix()
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			writeFile(t, cfg.StateDirectory, "identity.jwt", []byte(installationAPITokenFixture(t, check.edit)), 0600)
			if token, err := reader(t.Context()); token != "" || !errors.Is(err, errInstallationKubernetesCredential) {
				t.Fatalf("the rotated credential was accepted: %v", err)
			}
		})
	}
}

func installationWorkloadConfigFixture(t *testing.T) assignmentControllerConfig {
	t.Helper()
	t.Setenv("IORI_CONTROLLER_POD_NAMESPACE", "prt-iori")
	t.Setenv("IORI_CONTROLLER_POD_NAME", "iori-controller-fixture")
	t.Setenv("IORI_CONTROLLER_POD_UID", installationFixturePodUID)
	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	target := "initial-workload"
	install := testControllerEnrollmentIntent()
	certificate := func(name, peer string, serial int64) ReadOwner {
		return ReadOwner{Origin: "https://" + name + ".fixture.test", PeerURI: "spiffe://fixture.test/" + name + "/server",
			TLS: effectTestCertificate(t, dir, caFile, caKey, name+"-client", peer, x509.ExtKeyUsageClientAuth, serial)}
	}
	pub, sign, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwtFile := func(name string) string {
		return writeFile(t, dir, name+".jwt", []byte(installationAPITokenFixture(t, nil)), 0600)
	}
	image := "registry.fixture.test/image@sha256:" + strings.Repeat("a", 64)
	owner := assignmentControllerOwner{Kind: "workloads", TargetID: target, WorkloadComponentID: "worker",
		EmbeddedWorkload: &assignmentEmbeddedWorkload{
			KubernetesTokenFile: jwtFile("effect"),
			Render:              effectRendering{CarrierImage: image, RunAsUser: 1000, RunAsGroup: 1000},
			PlanOwner:           certificate("plan", "spiffe://fixture.test/controller/plan", 3),
			Registry:            registryOwnerUpstream{Origin: "https://registry.fixture.test", CAFile: caFile},
			Signer:              effectSigner{Issuer: "workload-owner", KeyID: "v1", SeedFile: writeFile(t, dir, "owner.seed", sign.Seed(), 0400)},
			Database: Database{CAFile: caFile, DSNFile: writeFile(t, dir, "owner.dsn",
				[]byte("host=postgres.fixture.test user=owner dbname=iori sslmode=verify-full"), 0400)},
			WAL: WALConfig{Owner: certificate("wal", "spiffe://fixture.test/controller/wal", 4), Timeout: Duration(time.Second)},
		}}
	return assignmentControllerConfig{
		Version: 1, InstallationID: install.InstallationID, StateDirectory: dir, PollInterval: Duration(time.Second), Timeout: Duration(3 * time.Second),
		Iori: assignmentControllerIori{
			ControllerID: install.ServiceAccountID, AccountID: install.AccountID, PrivateAudience: install.Audience,
			Connection: certificate("iori-api", install.PeerURI, 2),
			FederatedCredential: &assignmentControllerFederation{
				ClientID: controllerEnrollmentFixtureClient, TrustExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				Issuance:    controllerHTTPSPeer{Origin: "https://kaname.fixture.test", CAFile: caFile, SPKISHA256: strings.Repeat("a", 64)},
				JWKS:        controllerHTTPSPeer{Origin: "https://kaname-internal.fixture.test:9097", CAFile: caFile, SPKISHA256: strings.Repeat("b", 64)},
				MaxTokenTTL: Duration(time.Minute),
				Kubernetes: controllerTokenRequest{Origin: "https://kube.fixture.test", Issuer: installationFixtureIssuer,
					ServiceAccount: "iori-controller", CAFile: caFile, TokenFile: jwtFile("federation"), Timeout: Duration(time.Second)},
			},
		},
		Proofs: AssignmentProof{Audience: "assignment-proof", Keys: []ProofKey[FenceScope]{{
			Issuer: "workload-owner", KeyID: "v1", PublicKey: base64.RawURLEncoding.EncodeToString(pub),
			Scopes: []FenceScope{{Kind: "workloads", TargetID: target, Mechanism: "fenced_at_owner"}},
		}}},
		AccountTemplate: &assignmentControllerAccountTemplate{InstallationProjects: true, Owners: []assignmentControllerOwner{owner},
			InstallationWorkload: &assignmentControllerInstallationWorkload{ClusterID: "cluster-a", DormantImage: image,
				KubernetesAudience: installationFixtureAudience, IdentityTokenFile: jwtFile("identity"), DeploymentTokenFile: jwtFile("deployment")}},
	}
}

func writeInstallationWorkloadConfig(t *testing.T, cfg assignmentControllerConfig) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	delete(wire, "environments")
	wire["pollInterval"], wire["timeout"] = cfg.PollInterval.Value().String(), cfg.Timeout.Value().String()
	federation := wire["iori"].(map[string]any)["federatedCredential"].(map[string]any)
	federation["maxTokenTtl"] = cfg.Iori.FederatedCredential.MaxTokenTTL.Value().String()
	federation["kubernetes"].(map[string]any)["timeout"] = cfg.Iori.FederatedCredential.Kubernetes.Timeout.Value().String()
	owner := wire["accountTemplate"].(map[string]any)["owners"].([]any)[0].(map[string]any)
	owner["embeddedWorkload"].(map[string]any)["wal"].(map[string]any)["timeout"] = cfg.AccountTemplate.Owners[0].EmbeddedWorkload.WAL.Timeout.Value().String()
	raw, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, cfg.StateDirectory, "installation-controller.json", raw, 0400)
}

func installationAPITokenFixture(t *testing.T, edit func(map[string]any)) string {
	t.Helper()
	claims := map[string]any{
		"iss": installationFixtureIssuer, "sub": "system:serviceaccount:prt-iori:iori-controller",
		"aud": []string{installationFixtureAudience}, "exp": time.Now().Add(time.Minute).Unix(),
		"kubernetes.io": map[string]any{"namespace": "prt-iori", "serviceaccount": map[string]string{"name": "iori-controller"},
			"pod": map[string]string{"name": "iori-controller-fixture", "uid": installationFixturePodUID}},
	}
	if edit != nil {
		edit(claims)
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	// These fixtures are inspected locally. Native signature validation belongs
	// to the Kubernetes server, which is not called by this fixture.
	return "eyJhbGciOiJFZERTQSJ9." + base64.RawURLEncoding.EncodeToString(raw) + ".fixture"
}
