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
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/issuercontrol"
	"github.com/PRO-Robotech/iori/internal/kindidentity"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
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

func TestManagedIssuerPlatformRetainsExactEnrollment(t *testing.T) {
	route := managedIssuerEnrollmentRoute(t)
	profile := route.IssuerProfile()
	config := profile
	config.GatewayClass.UID = ""
	actual := profile.GatewayClass
	authorized := false
	platform := newManagedIssuerPlatform(config, protectedFixtureDir(t),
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
	if _, err := os.Lstat(platform.receipt); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only resolution or failed authorization wrote a receipt: %v", err)
	}
	authorized = true
	if err := platform.confirm(t.Context(), route, true); err != nil {
		t.Fatal(err)
	}
	restart := *platform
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
	if err := os.WriteFile(restart.receipt, []byte("{}"), 0600); err != nil {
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
	platform := newManagedIssuerPlatform(config, protectedFixtureDir(t),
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

func TestManagedIssuerPlatformEnrollsOnlyAfterAnAuthorizedMTLSChallenge(t *testing.T) {
	route := managedIssuerEnrollmentRoute(t)
	profile := route.IssuerProfile()
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	serving := effectTestCertificate(t, dir, ca, key, "issuer", managedIssuerURI, x509.ExtKeyUsageServerAuth, 2,
		"iori-managed-https-issuer-owner.prt-openbao.svc.cluster.local")
	for _, tc := range []struct {
		name           string
		classAvailable bool
		badProfile     bool
		untrustedPeer  bool
		wrongWorkload  bool
		withdrawn      bool
		retire         bool
		enrolls        bool
	}{
		{name: "first matching authorized request", classAvailable: true, enrolls: true},
		{name: "no GatewayClass installed"},
		{name: "request bound to a different UID", classAvailable: true, badProfile: true},
		{name: "unrelated client identity", classAvailable: true, untrustedPeer: true},
		{name: "wrong Kubernetes workload", classAvailable: true, wrongWorkload: true},
		{name: "withdrawn by live controller before its first echo", classAvailable: true, withdrawn: true},
		{name: "retirement cannot enroll", classAvailable: true, retire: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientURI := managedControllerURI
			if tc.untrustedPeer {
				clientURI += "-other"
			}
			pair, err := effectTestCertificate(t, protectedFixtureDir(t), ca, key, "controller", clientURI, x509.ExtKeyUsageClientAuth, 3).Load()
			if err != nil {
				t.Fatal(err)
			}
			config := profile
			config.GatewayClass.UID = ""
			var authorityCalls atomic.Int32
			platform := newManagedIssuerPlatform(config, protectedFixtureDir(t),
				func(context.Context, kubeobserve.RouteReferenceObject) (kubeobserve.RouteReferenceObject, error) {
					if !tc.classAvailable {
						return kubeobserve.RouteReferenceObject{}, kubeobserve.ErrManagedHTTPSPending
					}
					return profile.GatewayClass, nil
				},
				func(context.Context, *kubeobserve.ManagedHTTPSRoute) error {
					authorityCalls.Add(1)
					return nil
				},
			)
			owner := &testHTTPSIssuerOwner{result: managedHTTPSFixtureCert}
			handler, err := issuercontrol.NewHandler(issuercontrol.Config{
				ControllerURI: managedControllerURI, Timeout: 3 * time.Second,
				ResolveProfile: platform.resolve, ConfirmProfile: platform.confirm,
				VerifyWorkload: func(ctx context.Context, _ *kubeobserve.ManagedHTTPSRoute) error {
					if tc.wrongWorkload {
						return kubeobserve.ErrManagedHTTPSMismatch
					}
					return ctx.Err()
				},
			}, owner)
			if err != nil {
				t.Fatal(err)
			}
			listener := effectTestListener(t)
			server, err := managedIssuerServer(ControllerListener{
				Address: listener.Addr().String(), CertificateFile: serving.CertificateFile,
				KeyFile: serving.KeyFile, ClientCAFile: ca,
			}, 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			server.Handler = handler
			effectTestServe(t, server, listener)
			client, err := issuercontrol.NewClient(ownerhttp.Config{Origin: "https://" + listener.Addr().String(),
				PeerURI: managedIssuerURI, RootCAs: pair.RootCAs, ClientCertificate: pair.Certificates[0], Timeout: 4 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			planned := route
			if tc.badProfile {
				alternate := profile
				alternate.GatewayClass.UID = managedHTTPSFixtureNS
				planned, err = kubeobserve.PlanManagedHTTPSRoute(alternate, route.IssuerTarget())
				if err != nil {
					t.Fatal(err)
				}
			}
			checks := 0
			check := func(ctx context.Context) error {
				checks++
				if tc.withdrawn && checks > 1 {
					return errors.New("no longer authorized by IAM")
				}
				return ctx.Err()
			}
			if tc.retire {
				err = client.Retire(t.Context(), planned, check)
			} else {
				_, err = client.Ensure(t.Context(), planned, check)
			}
			if (err == nil) != tc.enrolls || (authorityCalls.Load() == 1) != tc.enrolls ||
				(owner.effects.Load() == 2) != tc.enrolls || owner.retired.Load() != 0 {
				t.Fatalf("unexpected enrollment outcome: %v, auth %d effects %d retire %d", err,
					authorityCalls.Load(), owner.effects.Load(), owner.retired.Load())
			}
			if _, err := os.Lstat(platform.receipt); (err == nil) != tc.enrolls {
				t.Fatalf("unexpected durable receipt: %v", err)
			}
		})
	}
}

func TestManagedIssuerV2OpensControlServerBeforeGatewayAPIExists(t *testing.T) {
	route := managedIssuerEnrollmentRoute(t)
	profile := route.IssuerProfile()
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	serving := effectTestCertificate(t, dir, ca, key, "owner", managedIssuerURI, x509.ExtKeyUsageServerAuth, 2,
		"iori-managed-https-issuer-owner.prt-openbao.svc.cluster.local")
	controller := effectTestCertificate(t, dir, ca, key, "controller", managedControllerURI, x509.ExtKeyUsageClientAuth, 3)
	var requests atomic.Int32
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.URL.Path != "/apis/gateway.networking.k8s.io/v1/gatewayclasses/envoy" {
			t.Error("unexpected request before the Gateway API was installed")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}`))
	}))
	defer kube.Close()
	apiCA := writeFile(t, dir, "kubernetes.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kube.Certificate().Raw}), 0644)
	token := installationAPITokenFixture(t, func(claims map[string]any) {
		const namespace = "prt-openbao"
		const name = kindidentity.ManagedHTTPSIssuerOwnerRole
		claims["sub"] = "system:serviceaccount:" + namespace + ":" + name
		claims["jti"] = managedHTTPSFixtureAudit
		kubernetes := claims["kubernetes.io"].(map[string]any)
		kubernetes["namespace"] = namespace
		kubernetes["serviceaccount"] = map[string]string{"name": name, "uid": managedHTTPSFixtureWriter}
	})
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "Iori Kind Root CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), MaxPathLen: 1,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &signingKey.PublicKey, signingKey)
	if err != nil {
		t.Fatal(err)
	}
	rootPath := writeFile(t, dir, "signing-root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644)
	listener := effectTestListener(t)
	cfg := managedIssuerConfiguration{
		Version: 2, Timeout: Duration(3 * time.Second), ControllerURI: managedControllerURI,
		Listen:         ControllerListener{Address: listener.Addr().String(), CertificateFile: serving.CertificateFile, KeyFile: serving.KeyFile, ClientCAFile: ca},
		StateDirectory: dir, VaultReaderSocket: filepath.Join(dir, "reader.sock"), VaultWriterSocket: filepath.Join(dir, "writer.sock"), VaultCAFile: ca, SigningRootFile: rootPath,
		Profile: managedIssuerProfile{
			InstallationID: profile.InstallationID, ClusterID: profile.ClusterID,
			GatewayClass:         kubeobserve.RouteReferenceObject{Name: "envoy"},
			CertificateRequester: profile.CertificateRequester,
			ControllerName:       "gateway.envoyproxy.io/prt-envoy", EnvoyNamespace: "prt-envoy", ClusterDomain: "cluster.local",
			VaultOrigin: "https://openbao.prt-openbao.svc.cluster.local:8200", VaultPKIMount: kubeobserve.ManagedHTTPSVaultPKIMount, VaultAuthMount: kubeobserve.ManagedHTTPSVaultAuthMount,
		},
	}
	cfg.Kubernetes.CAFile, cfg.Kubernetes.Origin = apiCA, kube.URL
	cfg.Kubernetes.TokenFile = writeFile(t, dir, "projected-token", []byte(token), 0600)
	raw, err := json.Marshal(struct {
		managedIssuerConfiguration
		Timeout string `json:"timeout"`
	}{managedIssuerConfiguration: cfg, Timeout: "3s"})
	if err != nil {
		t.Fatal(err)
	}
	server, closeOwner, err := OpenManagedHTTPSIssuer(t.Context(), writeFile(t, dir, "owner.json", raw, 0644))
	if err != nil {
		t.Fatal(err)
	}
	defer closeOwner()
	effectTestServe(t, server, listener)
	if requests.Load() != 0 {
		t.Fatal("starting the owner attempted discovery before serving")
	}

	pair, err := controller.Load()
	if err != nil {
		t.Fatal(err)
	}
	client, err := issuercontrol.NewClient(ownerhttp.Config{Origin: "https://" + listener.Addr().String(),
		PeerURI: managedIssuerURI, RootCAs: pair.RootCAs, ClientCertificate: pair.Certificates[0], Timeout: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Ensure(t.Context(), route, func(ctx context.Context) error { return ctx.Err() }); err == nil || requests.Load() != 1 {
		t.Fatalf("business request should fail closed only at named GatewayClass GET, got %v and %d reads", err, requests.Load())
	}
	if _, err := os.Lstat(filepath.Join(dir, issuerPlatformReceipt)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing Gateway API unexpectedly enrolled a class: %v", err)
	}
}
