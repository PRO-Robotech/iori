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
	observerTrust, readbackTrust, err := status.loadTransports(readBudget, make(map[string]bool), make(map[string]bool))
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
