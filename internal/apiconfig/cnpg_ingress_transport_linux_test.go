//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestCNPGIngressTransportUsesInstalledAuthority(t *testing.T) {
	w, cfg, kubeLeaf := cnpgIngressTransportFixture(t)
	reads := 0
	credential := installationAPITokenFixture(t, func(claims map[string]any) {
		claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = "edc7849f-943c-4f7b-b46b-a3911a6ce7ba"
	})
	w.effectCredential = func(context.Context) (string, error) {
		reads++
		return credential, nil
	}
	peer, kube, err := w.openCNPGIngressTransport(cfg, &databaseInstallationChecks{})
	if err != nil || kube == nil || reads != 0 {
		t.Fatalf("opening the ingress transport read a credential or failed: reads=%d, err=%v", reads, err)
	}
	installedPeer := w.databaseNative.admission.peer
	if peer.Origin != installationProxyDatabaseOrigin || peer.PeerURI != installationProxyServerURI ||
		peer.PeerSPKISHA256 != installedPeer.PeerSPKISHA256 || !peer.RootCAs.Equal(installedPeer.RootCAs) ||
		peer.MinTLSVersion != tls.VersionTLS13 || peer.Timeout != workloaddelivery.MaxPrepareDuration || !peer.CancelDialWithRequest ||
		!ownerhttp.MatchesPeerURI(peer.ClientCertificate.Leaf, installationControllerProxyURI) ||
		peer.Path != "" || peer.RequestLimit != 0 || peer.ResponseLimit != 0 || peer.ReadClientCertificate == nil {
		t.Fatal("ingress metadata transport did not preserve its installed mTLS authority")
	}
	if peerLeaf, err := peer.ReadClientCertificate(t.Context()); err != nil || !peerLeaf.Leaf.Equal(peer.ClientCertificate.Leaf) {
		t.Fatalf("could not reread the installed provisioner: %v", err)
	}
	if err := os.Remove(cfg.DatabaseOrderRuntime.Admission.Owner.TLS.CertificateFile); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.ReadClientCertificate(t.Context()); err == nil {
		t.Fatal("missing provisioner projection was hidden by a cached certificate")
	}
	if kube.origin != w.embedded.effect.Kubernetes.Origin || kube.namespaceUID != w.config.DatabaseOrderRegistry.InfraNamespaceUID ||
		kube.timeout != w.databaseNative.cnpg.file.Kubernetes.Timeout.Value() ||
		!errors.Is(kube.client.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Fatal("ingress Kubernetes transport omitted its installed target or request bounds")
	}
	transport := kube.client.Transport.(*http.Transport)
	verify := transport.TLSClientConfig.VerifyConnection
	kubeRoots, err := LoadRoots(w.embedded.effect.Kubernetes.CAFile)
	if err != nil || !transport.TLSClientConfig.RootCAs.Equal(kubeRoots) || transport.TLSClientConfig.RootCAs.Equal(installedPeer.RootCAs) ||
		verify(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{kubeLeaf}}, PeerCertificates: []*x509.Certificate{kubeLeaf}}) != nil ||
		verify(tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{kubeLeaf}}, PeerCertificates: []*x509.Certificate{peer.ClientCertificate.Leaf}}) == nil {
		t.Fatal("ingress transport omitted the Kubernetes API CA or serving key pin")
	}
	if token, err := kube.credentials(t.Context()); err != nil || token != credential || reads != 1 {
		t.Fatalf("could not read the current controller effect credential: reads=%d, err=%v", reads, err)
	}
	credential = installationAPITokenFixture(t, func(claims map[string]any) {
		claims["sub"] = "system:serviceaccount:prt-iori:iori-proxy"
		claims["kubernetes.io"].(map[string]any)["serviceaccount"] = map[string]string{
			"name": "iori-proxy", "uid": "119a3a60-e018-46ab-86f4-92e9568b0459",
		}
	})
	if _, err := kube.credentials(t.Context()); err == nil || reads != 2 {
		t.Fatalf("ingress transport accepted the proxy token: reads=%d, err=%v", reads, err)
	}
}

func TestCNPGIngressTransportRejectsMismatchedEnrollment(t *testing.T) {
	w, cfg, _ := cnpgIngressTransportFixture(t)
	if proxy, kube, err := w.openCNPGIngressTransport(assignmentControllerConfig{}, nil); err != nil || kube != nil || proxy.Origin != "" {
		t.Fatalf("disabled native runtime initialized transports: %v", err)
	}
	if _, _, err := w.openCNPGIngressTransport(cfg, nil); err == nil {
		t.Fatal("native runtime accepted missing database installation checks")
	}
	for name, edit := range map[string]func(*loadedAssignmentInstallationWorkload){
		"another proxy listener": func(w *loadedAssignmentInstallationWorkload) {
			w.databaseNative.admission.peer.Origin = installationProxyPolicyOrigin
		},
		"missing proxy pin": func(w *loadedAssignmentInstallationWorkload) {
			w.databaseNative.admission.peer.PeerSPKISHA256 = [sha256.Size]byte{}
		},
		"namespace replaced": func(w *loadedAssignmentInstallationWorkload) {
			w.databaseNative.cnpg.file.Kubernetes.NamespaceUID = "647cbb5a-5f3b-45ad-88b3-0f9758421f84"
		},
		"qualification reader token": func(w *loadedAssignmentInstallationWorkload) {
			w.embedded.effect.Kubernetes.TokenFile = "/var/run/iori/database-qualification/profile-reader-token"
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, cfg, _ := cnpgIngressTransportFixture(t)
			edit(w)
			if peer, kube, err := w.openCNPGIngressTransport(cfg, &databaseInstallationChecks{}); !errors.Is(err, dborderowner.ErrDenied) ||
				kube != nil || peer.Origin != "" {
				t.Fatalf("mismatched enrollment returned a transport: %v", err)
			}
		})
	}
}

func cnpgIngressTransportFixture(t *testing.T) (*loadedAssignmentInstallationWorkload, assignmentControllerConfig, *x509.Certificate) {
	t.Helper()
	dir := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, dir)
	controller := effectTestCertificate(t, dir, ca, caKey, "controller", installationControllerProxyURI, x509.ExtKeyUsageClientAuth, 101)
	proxy := effectTestCertificate(t, dir, ca, caKey, "proxy", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 102)
	kubeCA, kubeCAKey := writeTLSFiles(t, protectedFixtureDir(t))
	kubeServing := effectTestCertificate(t, dir, kubeCA, kubeCAKey, "kube", "spiffe://iori-kind.local/kube", x509.ExtKeyUsageServerAuth, 103)
	kubeLeaf := scopedOwnerTestLeaf(t, kubeServing)
	profile := assignmentDatabaseNativeRuntime{Admission: assignmentDatabaseAdmission{Owner: ReadOwner{
		Origin: installationProxyDatabaseOrigin, PeerURI: installationProxyServerURI, TLS: controller,
	}}}
	peer, _, err := loadControllerEndpoint(profile.Admission.Owner, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	peer.PeerSPKISHA256 = sha256.Sum256(scopedOwnerTestLeaf(t, proxy).RawSubjectPublicKeyInfo)
	peer.CancelDialWithRequest = true
	const kubeOrigin = "https://172.18.0.2:6443"
	const namespaceUID = "73d992fb-c8b7-4aa9-9e0d-ef082ec60c5c"
	w := &loadedAssignmentInstallationWorkload{
		config: assignmentControllerInstallationWorkload{DatabaseOrderRegistry: &assignmentDatabaseOrderRegistry{InfraNamespaceUID: namespaceUID}},
		embedded: &loadedAssignmentEmbeddedWorkload{effect: workloadEffectConfiguration{Kubernetes: effectKubernetes{
			Origin: kubeOrigin, CAFile: kubeCA, TokenFile: databaseControllerMount + "effect-token",
		}}},
		databaseNative: &loadedAssignmentDatabaseNative{
			profile: profile, admission: &loadedAssignmentDatabaseAdmission{peer: peer},
			cnpg: &AssignmentDatabaseCNPG{
				file: assignmentDatabaseCNPGFile{Kubernetes: qualificationKube{Origin: kubeOrigin, CAFile: kubeCA,
					Namespace: databaseInfrastructureNamespace, NamespaceUID: namespaceUID,
					Timeout: Duration(3 * time.Second), ManagedQualification: true}},
				serverPin: sha256.Sum256(kubeLeaf.RawSubjectPublicKeyInfo),
			},
		},
		tokenScope: installationKubernetesTokenScope{namespace: "prt-iori", serviceAccount: "iori-controller",
			podName: "iori-controller-fixture", podUID: installationFixturePodUID},
		effectCredential: func(context.Context) (string, error) {
			t.Fatal("effect credential was requested during construction")
			return "", nil
		},
	}
	return w, assignmentControllerConfig{DatabaseOrderRuntime: &profile}, kubeLeaf
}
