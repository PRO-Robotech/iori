//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestLaunchAdmissionAuthenticatesInstalledAPIServer(t *testing.T) {
	dir := protectedFixtureDir(t)
	cert, key := writeInstallationCertificate(t, dir)
	const peer = "spiffe://fixture.test/installation/kube-apiserver"
	config := launchAdmissionConfiguration{
		Version: 1, CallerURI: peer,
		Listen:          ControllerListener{Address: ":8443", CertificateFile: cert, KeyFile: key, ClientCAFile: cert},
		Namespaces:      []string{"fixture-account"},
		CarrierImage:    "registry.fixture.test/platform/iori-launch-init@sha256:" + strings.Repeat("a", 64),
		VaultAgentImage: "registry.fixture.test/platform/vault@sha256:" + strings.Repeat("b", 64),
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	server, err := OpenLaunchAdmission(writeFile(t, dir, "launch-admission.json", data, 0600))
	if err != nil {
		t.Fatal(err)
	}
	if server.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert || server.TLSConfig.ClientCAs == nil {
		t.Fatal("launcher admission must verify client TLS")
	}
	now := time.Now()
	for _, test := range []struct {
		name string
		leaf *x509.Certificate
		want int
	}{
		{name: "no peer", want: http.StatusForbidden},
		{name: "other URI from trusted CA", leaf: launchAdmissionTestPeer(t, "spiffe://fixture.test/other", now.Add(time.Minute)), want: http.StatusForbidden},
		{name: "expired on an existing connection", leaf: launchAdmissionTestPeer(t, peer, now.Add(-time.Minute)), want: http.StatusForbidden},
		{name: "installed peer reaches request parser", leaf: launchAdmissionTestPeer(t, peer, now.Add(time.Minute)), want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/validate?timeout=3s", strings.NewReader("{}"))
			request.Header.Set("Content-Type", "application/json")
			if test.leaf != nil {
				request.TLS = &tls.ConnectionState{
					HandshakeComplete: true, PeerCertificates: []*x509.Certificate{test.leaf},
					VerifiedChains: [][]*x509.Certificate{{test.leaf}},
				}
			}
			reply := httptest.NewRecorder()
			server.Handler.ServeHTTP(reply, request)
			if reply.Code != test.want {
				t.Fatalf("HTTP status = %d, want %d", reply.Code, test.want)
			}
		})
	}
}

func TestLaunchAdmissionLoadsDirectOnlyProfile(t *testing.T) {
	dir := protectedFixtureDir(t)
	cert, key := writeInstallationCertificate(t, dir)
	digest := "sha256:" + strings.Repeat("a", 64)
	cfg := launchAdmissionConfiguration{
		Version: 1, CallerURI: "spiffe://fixture.test/installation/kube-apiserver",
		Listen:       ControllerListener{Address: ":8443", CertificateFile: cert, KeyFile: key, ClientCAFile: cert},
		Namespaces:   []string{"fixture-account"},
		CarrierImage: "registry.fixture.test/platform/iori-launch-init@" + digest,
		DirectApprovals: []launchadmission.DirectApproval{{
			Namespace: "fixture-account", ServiceAccount: "iap-0123456789abcdefg", ProfileID: "approved",
			ProfileDigest: digest, LaunchPlanDigest: digest, AssignmentGeneration: "1", Revision: "5",
			ConfigMap: "delivery.approved", MaterialDigest: digest, SubjectTokenAudience: "kaname:workload",
			RuntimeClassName: "iori-protected", RunAsUser: 65532, RunAsGroup: 65532,
			ApplicationImage: "registry.fixture.test/tenant/worker@" + digest,
			ApplicationArgs:  []string{"--value-file", "SECRET=1:" + workloaddelivery.OutputDirectory + "/value.json", "--", "/app"},
		}},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLaunchAdmission(writeFile(t, dir, "direct-admission.json", raw, 0600)); err != nil {
		t.Fatalf("direct-only profile rejected: %v", err)
	}
	bad := strings.Replace(string(raw), `"runAsUser":65532`, `"runAsUser":"65532"`, 1)
	if bad == string(raw) {
		t.Fatal("invalid UID probe did not change the configuration")
	}
	if _, err := OpenLaunchAdmission(writeFile(t, dir, "bad-direct-admission.json", []byte(bad), 0600)); err == nil {
		t.Fatal("direct-only configuration accepted a non-integer runAsUser")
	}
}

func TestLaunchAdmissionRequiresAnExactRegistrationOwnerForEachJob(t *testing.T) {
	dir := protectedFixtureDir(t)
	ca, key := writeTLSFiles(t, dir)
	const listenerPeer = "spiffe://fixture.test/installation/launcher-webhook"
	const caller = "spiffe://fixture.test/installation/kube-apiserver"
	const outboundPeer = "spiffe://fixture.test/installation/launcher-registration"
	const ownerPeer = "spiffe://fixture.test/installation/job-effect-owner"
	listener := effectTestCertificate(t, dir, ca, key, "launcher", listenerPeer, x509.ExtKeyUsageServerAuth, 7)
	outbound := effectTestCertificate(t, dir, ca, key, "outbound", outboundPeer, x509.ExtKeyUsageClientAuth, 8)
	digest := "sha256:" + strings.Repeat("a", 64)
	job := "iori-job-" + strings.Repeat("a", 52)
	approval := launchadmission.DirectApproval{
		Namespace: "fixture-account", ServiceAccount: "iap-0123456789abcdefg", ProfileID: "approved",
		ProfileDigest: digest, LaunchPlanDigest: digest, AssignmentGeneration: "1", Revision: "5",
		ConfigMap: "delivery.approved", MaterialDigest: digest, SubjectTokenAudience: "kaname:workload",
		FederationTokenAudience: "https://kaname.test/federation", VaultAudience: "https://vault.test",
		RuntimeClassName: "iori-protected", RunAsUser: 65532, RunAsGroup: 65532,
		ApplicationImage: "registry.fixture.test/tenant/worker@" + digest,
		ApplicationArgs:  []string{"--value-file", "SECRET=1:" + workloaddelivery.OutputDirectory + "/value.json", "--", "/app"},
		Job: &launchadmission.DirectJobApproval{Name: job,
			Creator: "system:serviceaccount:kube-system:job-controller", CreatorUID: "native-job-controller"},
	}
	connection := ReadOwner{Origin: "https://127.0.0.1:8443", PeerURI: ownerPeer, TLS: outbound}
	route := launchJobPodRegistration{Namespace: approval.Namespace, JobName: job, Connection: connection}
	for _, test := range []struct {
		name  string
		alter func(*launchAdmissionConfiguration)
	}{
		{name: "exact route"},
		{name: "unapproved Job", alter: func(c *launchAdmissionConfiguration) { c.JobPodRegistrations[0].JobName += "0" }},
		{name: "duplicate owner", alter: func(c *launchAdmissionConfiguration) {
			c.JobPodRegistrations = append(c.JobPodRegistrations, route)
		}},
		{name: "same caller on both sides", alter: func(c *launchAdmissionConfiguration) { c.CallerURI = outboundPeer }},
		{name: "owner distinct from launcher listener", alter: func(c *launchAdmissionConfiguration) {
			c.JobPodRegistrations[0].Connection.PeerURI = listenerPeer
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := launchAdmissionConfiguration{Version: 1, CallerURI: caller,
				Listen:     ControllerListener{Address: ":8443", CertificateFile: listener.CertificateFile, KeyFile: listener.KeyFile, ClientCAFile: ca},
				Namespaces: []string{approval.Namespace}, CarrierImage: "registry.fixture.test/platform/iori-launch-init@" + digest,
				DirectApprovals: []launchadmission.DirectApproval{approval}, JobPodRegistrations: []launchJobPodRegistration{route}}
			if test.alter != nil {
				test.alter(&cfg)
			}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			_, err = OpenLaunchAdmission(writeFile(t, dir, "launcher-job-owners.json", raw, 0600))
			if (err != nil) != (test.alter != nil) {
				t.Fatalf("installed Job Pod routes yielded %v", err)
			}
		})
	}
}

func launchAdmissionTestPeer(t *testing.T, uri string, expires time.Time) *x509.Certificate {
	t.Helper()
	identity, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), URIs: []*url.URL{identity},
		NotBefore: expires.Add(-time.Hour), NotAfter: expires}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}
