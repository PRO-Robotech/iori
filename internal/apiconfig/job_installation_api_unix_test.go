//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiserver"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/jobplatform"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const installedJobCreator = "10000000-0000-4000-8000-000000000071"

func testJobIdentity() kubeobserve.ProfileIdentityQuery {
	return kubeobserve.ProfileIdentityQuery{ClusterID: "iori-kind", AccountID: "acc0123456789abcdefg",
		ApplicationID: "iap-0123456789abcdefg", NamespaceUID: "10000000-0000-4000-8000-000000000072",
		ServiceAccountUID: "10000000-0000-4000-8000-000000000073"}
}

func testJobAdmission(t *testing.T, q kubeobserve.ProfileIdentityQuery) kubeobserve.JobAdmissionSnapshot {
	t.Helper()
	digest := func(text string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(text))) }
	v, m := digest("validating"), digest("mutating")
	profile := digest("iori/job-admission-profile/v1\x00" + v + "\x00" + m)
	observation := kubeobserve.JobAdmissionObservation{
		InstallationID: "iori-mvp", ClusterID: q.ClusterID, Namespace: q.AccountID, NamespaceUID: q.NamespaceUID,
		CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: installedJobCreator, ProfileDigest: profile,
		Validating: kubeobserve.JobAdmissionWebhookRevision{UID: "10000000-0000-4000-8000-000000000074", ResourceVersion: "1", Digest: v},
		Mutating:   kubeobserve.JobAdmissionWebhookRevision{UID: "10000000-0000-4000-8000-000000000075", ResourceVersion: "7", Digest: m},
	}
	s, err := observation.Snapshot(kubeobserve.JobAdmissionActivation{
		InstallationID: "iori-mvp", ClusterID: q.ClusterID, Namespace: q.AccountID, NamespaceUID: string(q.NamespaceUID),
		CreatorName: kubeobserve.NativeJobPodCreator, CreatorUID: installedJobCreator, ProfileDigest: profile,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestJobInstallationAPIThroughController(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	roots, err := LoadRoots(ca)
	if err != nil {
		t.Fatal(err)
	}
	proxy := effectTestCertificate(t, dir, ca, key, "proxy", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 391, "iori-vault-projection-proof.prt-iori.svc.cluster.local")
	serverConfig, err := ownerListener(ControllerListener{Address: "127.0.0.1:1", CertificateFile: proxy.CertificateFile,
		KeyFile: proxy.KeyFile, ClientCAFile: ca}, "Vault projection proof owner", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig.TLSConfig.MinVersion = tls.VersionTLS13
	cert := serverConfig.TLSConfig.Certificates[0]
	if err := refreshJobPlanServer(serverConfig.TLSConfig, ControllerListener{CertificateFile: proxy.CertificateFile, KeyFile: proxy.KeyFile}); err != nil {
		t.Fatal(err)
	}
	peer := orderAdmissionTestClientPair(t, dir, ca, key, "controller", installationControllerProxyURI, 392)
	pin := sha256.Sum256(peer.Leaf.RawSubjectPublicKeyInfo)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cfg := NativeJobActivationConfig{InstallationID: "iori-mvp", ClusterID: "iori-kind", PodCreatorUID: installedJobCreator, Timeout: Duration(3 * time.Second)}
	api, handler, err := cfg.observationAPI(ctx, pin)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverConfig.Handler = handler
	serverDone := make(chan error, 1)
	go func() { serverDone <- apiserver.ServeBoundOwner(ctx, listener, serverConfig, "Job observations") }()
	defer func() {
		cancel()
		select {
		case err := <-serverDone:
			if err != nil {
				t.Errorf("server shutdown: %v", err)
			}
		case <-time.After(3 * time.Second):
			_ = serverConfig.Close()
			t.Error("server blocked on an idle observer")
		}
	}()
	profile := ownerhttp.Config{
		Origin: "https://" + listener.Addr().String(), Path: jobObservationPath, PeerURI: installationProxyServerURI, RootCAs: roots,
		ClientCertificate: peer, PeerSPKISHA256: sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo),
		ReadClientCertificate: func(context.Context) (tls.Certificate, error) { return peer, nil },
	}
	q := testJobIdentity()
	admission := testJobAdmission(t, q)
	material := testJobDeliveryMaterial(t, q)
	digest := workloaddelivery.ProtectedMaterialDigest(material.Config, material.OwnerCA)
	read := func(ctx context.Context, identity kubeobserve.ProfileIdentityQuery, name string) (kubeobserve.DeliveryMaterial, error) {
		if identity != q || name != "iori-delivery."+digest[7:39]+"."+digest[39:] {
			return kubeobserve.DeliveryMaterial{}, kubeobserve.ErrProfileIdentityMismatch
		}
		return material, ctx.Err()
	}
	var identities, admissions atomic.Int32
	controller, stop := startJobInstallationController(ctx, func(context.Context) error { return nil },
		func(_ context.Context, ns string, uid kubeobserve.UID) (kubeobserve.JobAdmissionSnapshot, error) {
			admissions.Add(1)
			if ns != q.AccountID || uid != q.NamespaceUID {
				return kubeobserve.JobAdmissionSnapshot{}, kubeobserve.ErrProfileIdentityMismatch
			}
			return admission, nil
		}, func(_ context.Context, account, app string) (kubeobserve.ProfileIdentityQuery, error) {
			seen := q
			if account != q.AccountID || app != q.ApplicationID {
				return seen, jobledger.ErrDenied
			}
			switch identities.Add(1) {
			case 1:
			case 2:
				seen.ServiceAccountUID = "10000000-0000-4000-8000-000000000099"
			default:
				return seen, errors.Join(jobledger.ErrDenied, kubeobserve.ErrUnavailable)
			}
			return seen, nil
		})
	defer stop()
	done := make(chan error, 1)
	go func() { done <- ownerhttp.RunObserver(ctx, profile, 2, controller.answer(installedJobCreator, read)) }()
	if err := api.version(ctx); err != nil {
		t.Fatalf("version: %v", err)
	}
	if err := api.Check(ctx, q); err != nil {
		t.Fatalf("identity: %v", err)
	}
	if err := api.Check(ctx, q); !errors.Is(err, jobledger.ErrStale) {
		t.Fatalf("replaced service account: %v", err)
	}
	if err := api.Check(ctx, q); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("unavailable observation: %v", err)
	}
	for range 2 {
		if s, err := api.admission(ctx, q.AccountID, q.NamespaceUID); err != nil || s != admission {
			t.Fatalf("admission: %+v %v", s, err)
		}
	}
	if ok, err := api.material(ctx, q, digest); !ok || err != nil {
		t.Fatalf("delivery ConfigMap: %v %v", ok, err)
	}
	if admissions.Load() != 2 {
		t.Fatal("reused the pre-commit result")
	}
	if _, err := api.admission(ctx, q.AccountID, q.ServiceAccountUID); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("moved namespace: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("observer did not stop")
	}
	if err := api.version(t.Context()); !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("observation after shutdown: %v", err)
	}
}

func TestJobInstallationAPIPeer(t *testing.T) {
	cfg := NativeJobActivationConfig{InstallationID: "iori-mvp", ClusterID: "iori-kind", PodCreatorUID: installedJobCreator, Timeout: Duration(time.Second)}
	for _, tc := range []struct {
		uri, path string
		replace   bool
	}{
		{installationAPIProxyURI, jobObservationPath, false},
		{installationControllerProxyURI, jobObservationPath, true},
		{installationControllerProxyURI, jobObservationPath + "?other", false},
	} {
		leaf := launchAdmissionTestPeer(t, tc.uri, time.Now().Add(time.Minute))
		pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if tc.replace {
			pin[0] ^= 1
		}
		_, h, err := cfg.observationAPI(t.Context(), pin)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, tc.path, nil)
		r.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatal("untrusted observer", w.Code)
		}
	}
}

func TestJobInstallationAPIBindsEachResult(t *testing.T) {
	for _, change := range []func(*jobObservationReply){
		func(r *jobObservationReply) { r.ID = installedJobCreator },
		func(r *jobObservationReply) { past := time.Now().Add(-time.Second); r.VersionUntil = &past },
		func(r *jobObservationReply) { future := time.Now().Add(time.Minute); r.VersionUntil = &future },
		func(r *jobObservationReply) { r.Identity = &kubeobserve.ProfileIdentityQuery{} },
		func(r *jobObservationReply) { r.Result = "denied" },
	} {
		api := jobInstallationAPI{creator: installedJobCreator, observe: func(ctx context.Context, payload []byte) ([]byte, error) {
			var request jobObservationRequest
			if !decodeDatabaseOwnerPacket(payload, &request) {
				t.Fatal("bad local request")
			}
			until := time.Now().Add(time.Second)
			r := jobObservationReply{ID: request.ID, Result: "ok", VersionUntil: &until}
			change(&r)
			return json.Marshal(r)
		}}
		if err := api.version(t.Context()); !errors.Is(err, jobledger.ErrUnavailable) {
			t.Fatal("accepted invalid reply", err)
		}
	}
	q := testJobIdentity()
	observe := (&jobInstallationObservations{}).answer(installedJobCreator, nil)
	r := jobObservationRequest{ID: string(q.NamespaceUID), CreatorUID: installedJobCreator, Version: jobplatform.ProtectedKindJobTemplateKubernetesVersion, Kind: observeJobVersion}
	wire, _ := json.Marshal(r)
	r.Account = q.AccountID
	cross, _ := json.Marshal(r)
	r.Kind = observeJobAdmission
	noUID, _ := json.Marshal(r)
	for _, invalid := range [][]byte{cross, noUID, append(wire, ' '), append(wire[:len(wire)-1], []byte(`,"kind":"version"}`)...)} {
		if b, err := observe(t.Context(), invalid); !errors.Is(err, jobledger.ErrDenied) || b != nil {
			t.Fatal("accepted invalid request")
		}
	}
}
