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
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

func TestLaunchAdmissionServesHTTPSWithoutClientCredentials(t *testing.T) {
	dir := protectedFixtureDir(t)
	now := time.Now()
	ca := newProjectionTestCA(t, "launcher admission fixture", 1, now, nil)
	cert, key := writeAdmissionTestPair(t, dir, ca, 2, now)
	config := directLaunchAdmissionConfig(cert, key)
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	server, err := OpenLaunchAdmission(writeFile(t, dir, "launch-admission.json", data, 0600))
	if err != nil {
		t.Fatal(err)
	}
	if server.TLSConfig.ClientAuth != tls.NoClientCert || server.TLSConfig.ClientCAs != nil {
		t.Fatal("launcher admission must only present a serving certificate")
	}
	listener := effectTestListener(t)
	effectTestServe(t, server, listener)
	url := "https://" + listener.Addr().String() + launchadmission.ValidatePath + "?timeout=3s"
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	trust := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: admissionTestDNS}
	client := admissionTestClient(t, trust)
	resp, err := postAdmissionReview(t, client, url, "{}")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unauthenticated HTTPS client must reach review parser, got HTTP %d", resp.StatusCode)
	}
	for _, test := range []struct{ filename, json string }{
		{"legacy-caller.json", strings.Replace(string(data), `"listen":`, `"callerUri":"spiffe://fixture.test/apiserver","listen":`, 1)},
		{"legacy-client-ca.json", strings.Replace(string(data), `"address":`, `"clientCAFile":"/run/obsolete-ca.crt","address":`, 1)},
	} {
		if _, err := OpenLaunchAdmission(writeFile(t, dir, test.filename, []byte(test.json), 0600)); err == nil {
			t.Fatalf("installed configuration accepted obsolete field in %s", test.filename)
		}
	}
}

func directLaunchAdmissionConfig(cert, key string) launchAdmissionConfiguration {
	digest := "sha256:" + strings.Repeat("a", 64)
	return launchAdmissionConfiguration{
		Version:      1,
		Listen:       HTTPSListener{Address: ":8443", CertificateFile: cert, KeyFile: key},
		Namespaces:   []string{"fixture-account"},
		CarrierImage: "registry.fixture.test/platform/iori-launch-init@" + digest,
		DirectApprovals: []launchadmission.DirectApproval{{
			Namespace: "fixture-account", ServiceAccount: "iap-0123456789abcdefg", ProfileID: "approved",
			ProfileDigest: digest, LaunchPlanDigest: digest, AssignmentGeneration: "1", Revision: "5",
			ConfigMap: "delivery.approved", MaterialDigest: digest, SubjectTokenAudience: "kaname:workload",
			FederationTokenAudience: "https://kaname.fixture.test", VaultAudience: "vault:workload",
			RuntimeClassName: "iori-protected", RunAsUser: 65532, RunAsGroup: 65532,
			ApplicationImage: "registry.fixture.test/tenant/worker@" + digest,
			ApplicationArgs:  []string{"--value-file", "SECRET=1:" + workloaddelivery.OutputDirectory + "/value.json", "--", "/app"},
		}},
	}
}

func TestLaunchAdmissionLoadsDirectOnlyProfile(t *testing.T) {
	dir := protectedFixtureDir(t)
	cert, key := writeInstallationCertificate(t, dir)
	cfg := directLaunchAdmissionConfig(cert, key)
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLaunchAdmission(writeFile(t, dir, "direct-admission.json", raw, 0600)); err != nil {
		t.Fatalf("direct-only profile rejected: %v", err)
	}
	cfg.VaultAgentImage = "registry.fixture.test/platform/vault@sha256:" + strings.Repeat("b", 64)
	legacy, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLaunchAdmission(writeFile(t, dir, "legacy-agent.json", legacy, 0600)); err == nil ||
		!strings.Contains(err.Error(), "vaultAgentImage is retired") {
		t.Fatalf("launcher admission accepted the former Vault Injector setting: %v", err)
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
	const outboundPeer = "spiffe://fixture.test/installation/launcher-registration"
	const ownerPeer = "spiffe://fixture.test/installation/job-effect-owner"
	listener := effectTestCertificate(t, dir, ca, key, "launcher", listenerPeer, x509.ExtKeyUsageServerAuth, 7)
	now := time.Now()
	servingCA := newProjectionTestCA(t, "launcher serving CA", 1, now, nil)
	servingCert, servingKey := writeAdmissionTestPair(t, dir, servingCA, 2, now)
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
		{name: "same identity on both sides", alter: func(c *launchAdmissionConfiguration) {
			c.JobPodRegistrations[0].Connection.PeerURI = outboundPeer
		}},
		{name: "owner distinct from launcher listener", alter: func(c *launchAdmissionConfiguration) {
			c.Listen.CertificateFile, c.Listen.KeyFile = listener.CertificateFile, listener.KeyFile
			c.JobPodRegistrations[0].Connection.PeerURI = listenerPeer
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := launchAdmissionConfiguration{Version: 1,
				Listen:     HTTPSListener{Address: ":8443", CertificateFile: servingCert, KeyFile: servingKey},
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
