// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/workloadobservation"
)

func TestInstallationObservationUsesSeparateMTLSListeners(t *testing.T) {
	const sampleURI = "spiffe://test.iori/controller/sample"
	const statusURI = "spiffe://test.iori/controller/readback"
	const apiURI = "spiffe://test.iori/api/readback"
	dir := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, dir)
	sampleTLS := effectTestCertificate(t, dir, caFile, caKey, "sample-server", "spiffe://test.iori/proxy/sampler", x509.ExtKeyUsageServerAuth, 2)
	readTLS := effectTestCertificate(t, dir, caFile, caKey, "status-server", "spiffe://test.iori/proxy/readback", x509.ExtKeyUsageServerAuth, 3)
	sampleSocket, readSocket := effectTestListener(t), effectTestListener(t)
	cfg := installationObservationConfiguration{
		Version: 1, FenceConfigFile: filepath.Join(dir, "native-fence.json"), WorkloadGuardConfigFile: filepath.Join(dir, "native-guard.json"),
		Sampler: installationObservationListener{CallerURIs: []string{sampleURI}, Listen: ControllerListener{
			Address: sampleSocket.Addr().String(), CertificateFile: sampleTLS.CertificateFile, KeyFile: sampleTLS.KeyFile, ClientCAFile: caFile,
		}},
		Readback: installationObservationListener{CallerURIs: []string{apiURI, statusURI}, Listen: ControllerListener{
			Address: readSocket.Addr().String(), CertificateFile: readTLS.CertificateFile, KeyFile: readTLS.KeyFile, ClientCAFile: caFile,
		}},
	}
	payload, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err = loadInstallationObservationConfiguration(writeFile(t, dir, "observation.json", payload, 0400))
	if err != nil {
		t.Fatal(err)
	}
	const readBudget = 3 * time.Second
	sample, readback, _, _, err := cfg.openListeners(readBudget)
	if err != nil {
		t.Fatal(err)
	}
	window := workloadobservation.SnapshotWindowLifetime
	if window != 15*time.Second || installationOrdinarySampleServerTimeout < 9*time.Second ||
		installationOrdinarySampleClientTimeout <= installationOrdinarySampleServerTimeout ||
		sample.WriteTimeout <= installationOrdinarySampleClientTimeout || sample.WriteTimeout >= window ||
		readback.WriteTimeout != readback.ReadTimeout+readBudget || sample.ReadTimeout != readback.ReadTimeout {
		t.Fatalf("window=%v sampler RPC=%v/%v, sampler write=%v read=%v, readback write=%v read=%v",
			window, installationOrdinarySampleServerTimeout, installationOrdinarySampleClientTimeout,
			sample.WriteTimeout, sample.ReadTimeout, readback.WriteTimeout, readback.ReadTimeout)
	}
	samplerClient := effectTestCertificate(t, dir, caFile, caKey, "configured-sampler-client", sampleURI, x509.ExtKeyUsageClientAuth, 5)
	readbackClient := effectTestCertificate(t, dir, caFile, caKey, "configured-readback-client", statusURI, x509.ExtKeyUsageClientAuth, 6)
	status := assignmentInstallationStatus{
		Observer: ReadOwner{Origin: "https://" + sampleSocket.Addr().String(), PeerURI: "spiffe://test.iori/proxy/sampler", TLS: samplerClient},
		Readback: ReadOwner{Origin: "https://" + readSocket.Addr().String(), PeerURI: "spiffe://test.iori/proxy/readback", TLS: readbackClient},
	}
	observerTrust, readbackTrust, err := status.loadTransports(readBudget, &controllerEndpointClaims{
		origins: make(map[string]bool), identities: make(map[string]bool), installed: true,
	})
	if err != nil || observerTrust.Timeout != installationOrdinarySampleClientTimeout || readbackTrust.Timeout != readBudget {
		t.Fatalf("configuration yielded observer RPC=%v, readback RPC=%v, error=%v",
			observerTrust.Timeout, readbackTrust.Timeout, err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	sample.Handler, readback.Handler = handler, handler
	effectTestServe(t, sample, sampleSocket)
	effectTestServe(t, readback, readSocket)

	for n, tc := range []struct {
		uri             string
		sampler, reader bool
	}{
		{sampleURI, true, false},
		{statusURI, false, true},
		{apiURI, false, true},
		{"spiffe://test.iori/unrelated", false, false},
	} {
		t.Run(tc.uri, func(t *testing.T) {
			cert := effectTestCertificate(t, dir, caFile, caKey, filepath.Base(tc.uri)+"-client", tc.uri, x509.ExtKeyUsageClientAuth, int64(n+10))
			config, err := cert.Load()
			if err != nil {
				t.Fatal(err)
			}
			transport := &http.Transport{TLSClientConfig: config}
			t.Cleanup(transport.CloseIdleConnections)
			client := &http.Client{Transport: transport, Timeout: time.Second}
			for _, call := range []struct {
				address string
				accept  bool
			}{
				{sampleSocket.Addr().String(), tc.sampler},
				{readSocket.Addr().String(), tc.reader},
			} {
				response, err := client.Get("https://" + call.address)
				if err == nil {
					response.Body.Close()
				}
				if call.accept != (err == nil) || (err == nil && response.StatusCode != http.StatusNoContent) {
					t.Fatalf("listener %s acceptance = %v, error = %v", call.address, call.accept, err)
				}
			}
			if tc.sampler {
				legacy := config.Clone()
				legacy.MaxVersion = tls.VersionTLS12
				legacyClient := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: legacy}}
				if response, err := legacyClient.Get("https://" + sampleSocket.Addr().String()); err == nil {
					response.Body.Close()
					t.Fatal("sampler accepted TLS 1.2")
				}
			}
		})
	}
	cfg.Readback.CallerURIs = []string{apiURI, sampleURI}
	if _, _, _, _, err := cfg.openListeners(time.Second); err == nil {
		t.Fatal("configuration accepted a caller shared by both listeners")
	}
	cfg.Readback.CallerURIs = []string{apiURI, statusURI}
	cfg.Readback.Listen.CertificateFile, cfg.Readback.Listen.KeyFile = cfg.Sampler.Listen.CertificateFile, cfg.Sampler.Listen.KeyFile
	if _, _, _, _, err := cfg.openListeners(time.Second); err == nil {
		t.Fatal("configuration accepted a shared listener identity")
	}
}

func TestInstalledObservationSharesProxyTLSWithRoleSpecificCallers(t *testing.T) {
	dir := protectedFixtureDir(t)
	serverCA, serverCAKey := writeTLSFiles(t, dir)
	clientDir := protectedFixtureDir(t)
	clientCA, clientCAKey := writeTLSFiles(t, clientDir)
	proxy := effectTestCertificate(t, dir, serverCA, serverCAKey, "proxy", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 2)
	otherProxy := effectTestCertificate(t, dir, serverCA, serverCAKey, "other-proxy", installationProxyServerURI, x509.ExtKeyUsageServerAuth, 3)
	cfg := installationObservationConfiguration{
		Sampler: installationObservationListener{CallerURIs: []string{installationControllerProxyURI}, Listen: ControllerListener{
			Address: ":17443", CertificateFile: proxy.CertificateFile, KeyFile: proxy.KeyFile, ClientCAFile: clientCA,
		}},
		Readback: installationObservationListener{CallerURIs: []string{installationAPIProxyURI, installationControllerProxyURI}, Listen: ControllerListener{
			Address: ":18443", CertificateFile: proxy.CertificateFile, KeyFile: proxy.KeyFile, ClientCAFile: clientCA,
		}},
	}
	sample, readback, peers, identities, err := cfg.openListeners(time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 2 || len(identities) != 1 {
		t.Fatalf("shared listener material reserved %d callers and %d certificates", len(peers), len(identities))
	}
	for n, tc := range []struct {
		uri     string
		sampler bool
	}{
		{installationControllerProxyURI, true},
		{installationAPIProxyURI, false},
	} {
		credential := effectTestCertificate(t, clientDir, clientCA, clientCAKey, "caller-"+filepath.Base(tc.uri), tc.uri, x509.ExtKeyUsageClientAuth, int64(n+10))
		trust, err := credential.Load()
		if err != nil {
			t.Fatal(err)
		}
		leaf := trust.Certificates[0].Leaf
		state := tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}, PeerCertificates: []*x509.Certificate{leaf}}
		if err := sample.TLSConfig.VerifyConnection(state); (err == nil) != tc.sampler {
			t.Fatalf("sampler caller %s: %v", tc.uri, err)
		}
		if err := readback.TLSConfig.VerifyConnection(state); err != nil {
			t.Fatalf("readback caller %s: %v", tc.uri, err)
		}
	}
	for name, edit := range map[string]func(*installationObservationConfiguration){
		"different leaf": func(c *installationObservationConfiguration) {
			c.Readback.Listen.CertificateFile, c.Readback.Listen.KeyFile = otherProxy.CertificateFile, otherProxy.KeyFile
		},
		"different CA": func(c *installationObservationConfiguration) { c.Readback.Listen.ClientCAFile = serverCA },
		"another port": func(c *installationObservationConfiguration) { c.Readback.Listen.Address = ":19443" },
		"another caller": func(c *installationObservationConfiguration) {
			c.Readback.CallerURIs = []string{"spiffe://test.iori/unrelated", installationControllerProxyURI}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := cfg
			edit(&changed)
			if _, _, _, _, err := changed.openListeners(time.Second); err == nil {
				t.Fatal("listener accepted shared material outside its installed proxy profile")
			}
		})
	}
}
