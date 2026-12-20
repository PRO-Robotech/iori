// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/issuercontrol"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func managedIssuerEnrollmentRoute(t *testing.T) *kubeobserve.ManagedHTTPSRoute {
	t.Helper()
	fixture := newManagedHTTPSRuntimeFixture(t)
	if _, err := fixture.workload.openNativeWorkloadAdmission(fixture.config, nil); err != nil {
		t.Fatal(err)
	}
	route, err := fixture.workload.planManagedHTTPS(t.Context(), fixture.scope, "app", fixture.version)
	if err != nil {
		t.Fatal(err)
	}
	return route
}

func managedIssuerTestJournal(t *testing.T, directory, volume string) *kindidentity.ManagedHTTPSIssuerJournal {
	t.Helper()
	journal, err := kindidentity.OpenManagedHTTPSIssuerJournal(directory, volume, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	return journal
}

func TestManagedIssuerPlatformRetainsExactEnrollment(t *testing.T) {
	route := managedIssuerEnrollmentRoute(t)
	profile := route.IssuerProfile()
	config := profile
	config.GatewayClass.UID = ""
	actual := profile.GatewayClass
	authorized := false
	volume := protectedFixtureDir(t)
	directory := filepath.Join(volume, "journal")
	if err := os.Mkdir(directory, 0700); err != nil {
		t.Fatal(err)
	}
	journal := managedIssuerTestJournal(t, directory, "")
	receipt := filepath.Join(directory, issuerPlatformReceipt)
	platform := newManagedIssuerPlatform(config, journal,
		func(_ context.Context, requester kubeobserve.RouteReferenceObject) (kubeobserve.RouteReferenceObject, error) {
			if requester != profile.CertificateRequester {
				t.Error("reader got a different cert-manager identity")
			}
			return actual, nil
		},
		func(_ context.Context, bound *kubeobserve.ManagedHTTPSRoute) error {
			if bound.IssuerPlan() != route.IssuerPlan() || bound.IssuerProfile() != profile {
				t.Error("authority checked a different installation or workload")
			}
			if !authorized {
				return errors.New("signing authority unavailable")
			}
			return nil
		},
	)
	if resolved, err := platform.resolve(t.Context()); err != nil || resolved != profile {
		t.Fatalf("unable to resolve initial profile: %v", err)
	}
	if err := platform.confirm(t.Context(), route, false); err == nil {
		t.Fatal("retirement was able to enroll an installation")
	}
	if err := platform.confirm(t.Context(), route, true); err == nil {
		t.Fatal("enrolled without confirmed signing authority")
	}
	if _, err := os.Lstat(receipt); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only resolution or failed authorization wrote a receipt: %v", err)
	}
	authorized = true
	if err := platform.confirm(t.Context(), route, true); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	restart := *platform
	restart.journal = managedIssuerTestJournal(t, "", volume)
	restart.verifyAuthority = func(context.Context, *kubeobserve.ManagedHTTPSRoute) error {
		t.Error("existing installation enrollment tried to enroll again")
		return errors.New("already enrolled")
	}
	if err := restart.confirm(t.Context(), route, false); err != nil {
		t.Fatal(err)
	}
	actual.UID = managedHTTPSFixtureNS
	if _, err := restart.resolve(t.Context()); err == nil {
		t.Fatal("replacement GatewayClass was resolved as the installed class")
	}
	if err := restart.confirm(t.Context(), route, true); err == nil {
		t.Fatal("replacement GatewayClass overwrote the receipt")
	}
	actual = profile.GatewayClass
	if err := os.WriteFile(receipt, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := restart.resolve(t.Context()); err == nil {
		t.Fatal("corrupt receipt treated as missing")
	}
	if err := restart.confirm(t.Context(), route, true); err == nil {
		t.Fatal("corrupt receipt was replaced")
	}
}

func TestManagedIssuerPlatformConcurrentDifferentUIDsHaveOneWinner(t *testing.T) {
	first := managedIssuerEnrollmentRoute(t)
	config := first.IssuerProfile()
	config.GatewayClass.UID = ""
	secondProfile := first.IssuerProfile()
	secondProfile.GatewayClass.UID = managedHTTPSFixtureNS
	second, err := kubeobserve.PlanManagedHTTPSRoute(secondProfile, first.IssuerTarget())
	if err != nil {
		t.Fatal(err)
	}
	type key struct{}
	var active sync.WaitGroup
	active.Add(2)
	platform := newManagedIssuerPlatform(config, managedIssuerTestJournal(t, "", protectedFixtureDir(t)),
		func(ctx context.Context, _ kubeobserve.RouteReferenceObject) (kubeobserve.RouteReferenceObject, error) {
			return ctx.Value(key{}).(kubeobserve.RouteReferenceObject), nil
		},
		func(context.Context, *kubeobserve.ManagedHTTPSRoute) error {
			active.Done()
			active.Wait()
			return nil
		},
	)
	type result struct {
		route *kubeobserve.ManagedHTTPSRoute
		err   error
	}
	results := make(chan result, 2)
	for _, route := range []*kubeobserve.ManagedHTTPSRoute{first, second} {
		go func() {
			ctx := context.WithValue(t.Context(), key{}, route.IssuerProfile().GatewayClass)
			results <- result{route: route, err: platform.confirm(ctx, route, true)}
		}()
	}
	a, b := <-results, <-results
	if (a.err == nil) == (b.err == nil) {
		t.Fatalf("expected exactly one UID to be enrolled, got %v and %v", a.err, b.err)
	}
	for _, attempt := range []result{a, b} {
		ctx := context.WithValue(t.Context(), key{}, attempt.route.IssuerProfile().GatewayClass)
		if _, err := platform.resolve(ctx); (err == nil) != (attempt.err == nil) {
			t.Fatalf("readback did not preserve the winning UID: %v", err)
		}
	}
}

const managedIssuerV4Fixture = `{
		"version":4,"timeout":"45s","stateVolume":"/var/lib/iori-managed-https-issuer/state",
		"assignmentApi":{
			"caFile":"/etc/iori/openbao-pki/backend-servers-ca.crt",
			"certificateFile":"/etc/iori/managed-https-tls/tls.crt",
			"keyFile":"/etc/iori/managed-https-tls/tls.key"
		},
		"kubernetes":{"origin":"https://192.0.2.10:6443","caFile":"/var/run/iori/kubernetes/ca.crt","tokenFile":"/var/run/iori/kubernetes/token"},
		"vaultReaderTokenFile":"/var/run/iori/kubernetes/reader.jwt",
		"vaultWriterTokenFile":"/var/run/iori/kubernetes/writer.jwt",
		"vaultCaFile":"/etc/iori/openbao/ca.crt","signingRootFile":"/etc/iori/openbao-pki/root.crt",
		"profile":{
			"installationId":"iori-mvp","clusterId":"iori-kind","gatewayClass":{"name":"envoy"},
			"certificateRequester":{"namespace":"prt-cert-manager","name":"cert-manager","uid":"a7abf8c8-1683-462b-9ae2-738a0d031902"},
			"controllerName":"gateway.envoyproxy.io/prt-envoy","envoyNamespace":"prt-envoy","clusterDomain":"cluster.local",
			"vaultOrigin":"https://openbao.prt-openbao.svc.cluster.local:8200","vaultPkiMount":"pki-managed-https","vaultAuthMount":"/v1/auth/k8s-managed-https"
		}
	}`

func TestManagedIssuerRuntimeProfileIsClientOnlyAndDefersGatewayEnrollment(t *testing.T) {
	cfg, profile, err := parseManagedHTTPSIssuer([]byte(managedIssuerV4Fixture))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AssignmentAPI.CertificateFile != "/etc/iori/managed-https-tls/tls.crt" || profile.GatewayClass.Name != "envoy" || profile.GatewayClass.UID != "" ||
		cfg.StateDirectory != "" || cfg.StateVolume != "/var/lib/iori-managed-https-issuer/state" {
		t.Fatal("startup did not defer GatewayClass enrollment or use the projected client credential")
	}
	for name, value := range map[string]any{
		"version": 3, "vaultReaderSocket": "/tmp/obsolete.sock", "vaultWriterTokenFile": "/var/run/iori/kubernetes/reader.jwt",
		"vaultReaderTokenFile": "/var/run/iori/kubernetes/token", "listen": map[string]string{"address": ":8443"}, "controllerUri": managedControllerURI, "assignmentApi": nil,
		"stateDirectory": "/var/lib/iori-managed-https-issuer/other", "stateVolume": "relative/path",
	} {
		var input map[string]any
		if err := json.Unmarshal([]byte(managedIssuerV4Fixture), &input); err != nil {
			t.Fatal(err)
		}
		input[name] = value
		encoded, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := parseManagedHTTPSIssuer(encoded); err == nil {
			t.Errorf("accepted an invalid or former server configuration key %s", name)
		}
	}
}

type managedIssuerAssignmentFixture struct {
	intent    issuercontrol.AssignmentIntent
	pullErr   error
	permitErr error
	pulled    chan struct{}
	rechecked chan struct{}
}

func (a managedIssuerAssignmentFixture) Pull(ctx context.Context) ([]issuercontrol.AssignmentIntent, error) {
	select {
	case a.pulled <- struct{}{}:
	default:
	}
	if a.pullErr != nil {
		return nil, a.pullErr
	}
	return []issuercontrol.AssignmentIntent{a.intent}, ctx.Err()
}

func (a managedIssuerAssignmentFixture) Recheck(ctx context.Context, ref issuercontrol.AssignmentRef) (issuercontrol.AssignmentPermit, error) {
	select {
	case a.rechecked <- struct{}{}:
	default:
	}
	if a.permitErr != nil || ref != a.intent.Ref {
		return issuercontrol.AssignmentPermit{}, issuercontrol.ErrInvalidAssignment
	}
	return issuercontrol.AssignmentPermit{Ref: ref, ValidUntil: time.Now().UTC().Add(time.Second)}, ctx.Err()
}

func (a managedIssuerAssignmentFixture) Report(context.Context, issuercontrol.AssignmentResult) error {
	return errors.New("managed HTTPS owner cannot report an uninstalled Issuer")
}

func TestManagedIssuerV4StartsBeforeCentralIoriAndGatewayAPI(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pullErr   error
		permitErr error
		wantGET   bool
		badVolume bool
	}{
		{name: "Iori has not started", pullErr: errors.New("Iori API unavailable")},
		{name: "withdrawn assignment", permitErr: issuercontrol.ErrInvalidAssignment},
		{name: "authorized assignment before Gateway API", wantGET: true},
		{name: "journal is a symlink", badVolume: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, profile, err := parseManagedHTTPSIssuer([]byte(managedIssuerV4Fixture))
			if err != nil {
				t.Fatal(err)
			}
			dir := protectedFixtureDir(t)
			cfg.StateVolume = filepath.Join(dir, "volume")
			if err := os.Mkdir(cfg.StateVolume, 0777); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(cfg.StateVolume, 0777); err != nil {
				t.Fatal(err)
			}
			journal := filepath.Join(cfg.StateVolume, "journal")
			if tc.badVolume {
				if err := os.Symlink(dir, journal); err != nil {
					t.Fatal(err)
				}
			}
			cfg.AssignmentAPI = managedIssuerFixtureIdentity(t, dir)
			cfg.SigningRootFile, cfg.VaultCAFile = cfg.AssignmentAPI.CAFile, cfg.AssignmentAPI.CAFile
			cfg.VaultReaderTokenFile, cfg.VaultWriterTokenFile = filepath.Join(dir, "reader.jwt"), filepath.Join(dir, "writer.jwt")
			getClass := make(chan struct{}, 1)
			kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !tc.wantGET || r.Method != http.MethodGet || r.URL.Path != "/apis/gateway.networking.k8s.io/v1/gatewayclasses/envoy" {
					t.Errorf("unexpected Kubernetes %s for an uninstalled Gateway API", r.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}`))
				select {
				case getClass <- struct{}{}:
				default:
				}
			}))
			defer kube.Close()
			apiCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw})
			cfg.Kubernetes.Origin, cfg.Kubernetes.CAFile = kube.URL, writeFile(t, dir, "kubernetes.pem", apiCA, 0644)
			token := installationAPITokenFixture(t, func(claims map[string]any) {
				const namespace = "prt-openbao"
				const name = kindidentity.ManagedHTTPSIssuerOwnerRole
				claims["sub"] = "system:serviceaccount:" + namespace + ":" + name
				claims["jti"] = managedHTTPSFixtureAudit
				kubernetes := claims["kubernetes.io"].(map[string]any)
				kubernetes["namespace"] = namespace
				kubernetes["serviceaccount"] = map[string]string{"name": name, "uid": managedHTTPSFixtureWriter}
			})
			cfg.Kubernetes.TokenFile = writeFile(t, dir, "projected-token", []byte(token), 0600)
			raw, err := json.Marshal(struct {
				managedIssuerConfiguration
				Timeout string `json:"timeout"`
			}{managedIssuerConfiguration: cfg, Timeout: "45s"})
			if err != nil {
				t.Fatal(err)
			}
			path := writeFile(t, dir, "issuer.json", raw, 0644)
			if err := ManagedHTTPSIssuerReady(path); err == nil {
				t.Fatal("issuer was ready before startup")
			}
			if !tc.badVolume {
				if _, err := os.Lstat(journal); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("readiness created a journal: %v", err)
				}
			}
			if _, err := managedHTTPSAssignmentClient(cfg.AssignmentAPI, profile); err != nil {
				t.Fatal(err)
			}
			api := managedIssuerAssignmentFixture{
				intent: managedIssuerFixtureIntent(t, profile), pullErr: tc.pullErr, permitErr: tc.permitErr,
				pulled: make(chan struct{}, 1), rechecked: make(chan struct{}, 1),
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if tc.badVolume {
				if err := runManagedHTTPSIssuer(ctx, cfg, profile, api); err == nil {
					t.Fatal("issuer started through a symlinked journal")
				}
				select {
				case <-api.pulled:
					t.Fatal("issuer contacted Iori with an unsafe journal")
				default:
				}
				return
			}
			stopped := make(chan error, 1)
			go func() { stopped <- runManagedHTTPSIssuer(ctx, cfg, profile, api) }()
			select {
			case <-api.pulled:
			case err := <-stopped:
				t.Fatalf("issuer exited before polling Iori: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if err := ManagedHTTPSIssuerReady(path); err != nil {
				t.Fatalf("local readiness depended on Iori or Gateway API: %v", err)
			}
			if tc.wantGET {
				select {
				case <-getClass:
				case <-ctx.Done():
					t.Fatal("active assignment did not attempt to resolve the GatewayClass")
				}
			} else {
				if tc.permitErr != nil {
					select {
					case <-api.rechecked:
					case <-ctx.Done():
						t.Fatal("issuer did not check the withdrawn assignment")
					}
				}
				select {
				case <-getClass:
					t.Fatal("issuer reached Kubernetes without a fresh Iori permit")
				case <-time.After(20 * time.Millisecond):
				}
			}
			cancel()
			if err := <-stopped; err != nil {
				t.Fatal(err)
			}
			if err := ManagedHTTPSIssuerReady(path); err == nil {
				t.Fatal("stopped issuer remained ready from the old PVC lock file")
			}
		})
	}
}

func managedIssuerFixtureIntent(t *testing.T, profile kubeobserve.ManagedHTTPSProfile) issuercontrol.AssignmentIntent {
	t.Helper()
	const account = "acc0123456789abcdefg"
	const environment = "ien-0123456789abcdefg"
	intent, err := issuercontrol.NewAssignmentIntent(issuercontrol.AssignmentIntent{
		Ref: issuercontrol.AssignmentRef{ID: "fixture-assignment"}, InstallationID: profile.InstallationID, ClusterID: profile.ClusterID,
		Action: issuercontrol.AssignmentEnsure, SpecDigest: "sha256:" + strings.Repeat("1", 64),
		Revision: kubeobserve.ManagedHTTPSRevision{Generation: 1, Revision: 1, TargetsDigest: "sha256:" + strings.Repeat("2", 64)},
		Target: kubeobserve.ManagedHTTPSTarget{
			Address: kubeobserve.RouteReferenceAddress{
				AccountID: account, ProjectID: "prj0123456789abcdefg", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: environment,
			},
			Deployment: workloadfence.Object{ClusterID: profile.ClusterID, Namespace: account, Name: environment,
				NamespaceUID: managedHTTPSFixtureNS, UID: managedHTTPSFixtureWorkload},
			ComponentID: "app", ServiceAccountUID: managedHTTPSFixtureApp, Port: 8080, ProbePath: "/ready",
			Selector: map[string]string{"iori.pro-robotech.io/environment-id": environment},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return intent
}

func managedIssuerFixtureIdentity(t *testing.T, dir string) MTLS {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(issuercontrol.AssignmentIssuerURI)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Iori Kind Root CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), MaxPathLen: 1, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	client := &x509.Certificate{SerialNumber: big.NewInt(2), URIs: []*url.URL{uri},
		NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, client, root, &clientKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	return MTLS{
		CAFile:          writeFile(t, dir, "issuer-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0644),
		CertificateFile: writeFile(t, dir, "issuer-client.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}), 0644),
		KeyFile:         writeFile(t, dir, "issuer-client-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600),
	}
}
