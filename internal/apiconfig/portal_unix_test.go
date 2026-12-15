//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstalledPublicPortalClientIDFile(t *testing.T) {
	const id = "oic-00000000000000000"
	for _, candidate := range []struct {
		name string
		data string
		id   string
		ok   bool
	}{
		{name: "valid", data: id, ok: true},
		{name: "administrative ID", data: "ic-00000000000000000"},
		{name: "unexpected newline", data: id + "\n"},
		{name: "competing literal", data: id, id: id},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			config := RuntimeConfig{
				PublicPortalClientIDFile: writeFile(t, protectedFixtureDir(t), "client-id", []byte(candidate.data), 0644),
				PublicKaname:             KanameAdmission{PortalClientID: candidate.id},
			}
			err := config.loadPublicPortalClientID()
			if candidate.ok != (err == nil) || candidate.ok && config.PublicKaname.PortalClientID != id {
				t.Fatalf("unexpected installed public login profile: %v", err)
			}
		})
	}
}

func TestOpenPortalRequiresProtectedInstallation(t *testing.T) {
	dir := protectedFixtureDir(t)
	cert, key := writeInstallationCertificate(t, dir)
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded})
	publicKey := writeFile(t, dir, "signer.pem", publicPEM, 0644)
	secret := writeFile(t, dir, "client.secret", []byte("fixture-secret-for-cli-login\n"), 0600)
	const origin = "https://portal.test"
	const issuer = "https://kaname.test"
	config := map[string]any{
		"version": 1, "origin": origin, "apiOrigin": "https://iori.test", "allowedAcrs": []string{"1", "2"},
		"https": HTTPSListener{Address: ":8443", CertificateFile: cert, KeyFile: key},
		"kaname": map[string]any{
			"origin": issuer, "issuer": issuer, "audience": "iori-dev", "clientId": "console-iori", "clientSecretFile": secret,
			"oauthCaFile": cert, "keys": []map[string]string{{"id": "verify", "algorithm": "EdDSA", "pemFile": publicKey}},
			"introspectionUrl": "https://kaname-internal.test/internal/tokens/introspect", "iamAddress": "kaname-internal.test:9443",
			"inspectionTls": MTLS{CertificateFile: cert, KeyFile: key, CAFile: cert}, "timeout": "1s",
		},
	}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	server, closeServer, err := OpenPortal(writeFile(t, dir, "portal.json", data, 0600))
	if err != nil {
		t.Fatal(err)
	}
	defer closeServer()
	if server.Addr != ":8443" || server.TLSConfig == nil || len(server.TLSConfig.Certificates) != 1 || server.ReadHeaderTimeout <= 0 {
		t.Fatal("installation lost the configured HTTPS listener or its bounds")
	}
	for _, req := range []struct {
		url  string
		want int
	}{{origin + "/cli/v1/sessions", http.StatusBadRequest}, {"http://portal.test/cli/v1/sessions", http.StatusNotFound},
		{"https://other.test/cli/v1/sessions", http.StatusNotFound}} {
		reply := httptest.NewRecorder()
		server.Handler.ServeHTTP(reply, httptest.NewRequest(http.MethodPost, req.url, nil))
		if reply.Code != req.want {
			t.Fatalf("portal install response = %d, want %d", reply.Code, req.want)
		}
	}
	loginConfig := maps.Clone(config)
	loginConfig["loginOnly"] = true
	loginOnly, err := json.Marshal(loginConfig)
	if err != nil {
		t.Fatal(err)
	}
	loginServer, closeLogin, err := OpenPortal(writeFile(t, dir, "login-only.json", loginOnly, 0600))
	if err != nil {
		t.Fatal(err)
	}
	defer closeLogin()
	for _, request := range []struct {
		method string
		path   string
		status int
	}{
		{http.MethodPost, "/cli/v1/sessions", http.StatusBadRequest},
		{http.MethodGet, "/assets/revision.js", http.StatusNotFound},
		{http.MethodGet, "/environments/ien-00000000000000000/revisions/1", http.StatusNotFound},
	} {
		response := httptest.NewRecorder()
		loginServer.Handler.ServeHTTP(response, httptest.NewRequest(request.method, origin+request.path, nil))
		if response.Code != request.status || len(response.Result().Cookies()) != 0 {
			t.Fatalf("login-only portal %s returned %d, want %d without cookies", request.path, response.Code, request.status)
		}
	}
	loginConfig["apiCaFile"] = cert
	withAPICA, err := json.Marshal(loginConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenPortal(writeFile(t, dir, "login-with-api-ca.json", withAPICA, 0600)); err == nil || !strings.Contains(err.Error(), "Iori API CA") {
		t.Fatalf("login-only portal accepted revision transport: %v", err)
	}
	unsafePath := writeFile(t, dir, "unsafe.secret", []byte("unprotected-oauth-client-secret"), 0644)
	unsafeConfig := []byte(strings.Replace(string(data), secret, unsafePath, 1))
	if _, _, err := OpenPortal(writeFile(t, dir, "unsafe.json", unsafeConfig, 0600)); err == nil || !strings.Contains(err.Error(), "trusted Kaname OAuth client secret") {
		t.Fatalf("portal accepted an unsafe OAuth credential file: %v", err)
	}

	for _, mode := range []string{"public", "vault"} {
		t.Run(mode+" starts with an enrolled client before the API", func(t *testing.T) {
			installed := maps.Clone(config)
			installed["apiOrigin"] = "https://127.0.0.1:1"
			installed["loginOnly"] = mode == "vault"
			kaname := maps.Clone(config["kaname"].(map[string]any))
			delete(kaname, "clientId")
			mount := protectedFixtureDir(t)
			generation := filepath.Join(mount, testGeneration)
			if err := os.Mkdir(generation, 0o755); err != nil {
				t.Fatal(err)
			}
			link(t, testGeneration, filepath.Join(mount, "..data"))
			link(t, "..data/client-id", filepath.Join(mount, "client-id"))
			kaname["clientIdFile"] = filepath.Join(mount, "client-id")
			const id = "oic-00000000000000000"
			kaname["enrollmentReceipt"] = writeFile(t, dir, "confirmed-id", []byte(id), 0o600)
			installed["kaname"] = kaname
			payload, err := json.Marshal(installed)
			if err != nil {
				t.Fatal(err)
			}
			path := writeFile(t, dir, "enrolled-"+mode+".json", payload, 0o600)
			if _, _, err := OpenPortal(path); err == nil {
				t.Fatal("portal accepted a missing client ID projection")
			}
			writeFile(t, generation, "client-id", []byte("oic-10000000000000000"), 0o600)
			if _, _, err := OpenPortal(path); err == nil {
				t.Fatal("portal accepted a client ID from a different enrollment")
			}
			writeFile(t, generation, "client-id", []byte(id), 0o600)
			enrolled, closeEnrolled, err := OpenPortal(path)
			if err != nil {
				t.Fatal(err)
			}
			defer closeEnrolled()
			if enrolled.Addr != ":8443" || enrolled.TLSConfig == nil {
				t.Fatal("enrolled portal did not prepare its HTTPS listener")
			}
		})
	}

	for _, test := range []struct {
		name, visible, data, payload string
		mode                         os.FileMode
		accepted                     bool
	}{
		{name: "projected signing key", mode: 0644, accepted: true},
		{name: "group writable signing key", mode: 0664},
		{name: "world writable signing key", mode: 0646},
		{name: "direct signing key symlink", visible: publicKey},
		{name: "escaping generation link", data: filepath.Dir(publicKey)},
		{name: "symlink inside generation", payload: publicKey},
	} {
		t.Run(test.name, func(t *testing.T) {
			mount := protectedFixtureDir(t)
			generation := filepath.Join(mount, testGeneration)
			if err := os.Mkdir(generation, 0755); err != nil {
				t.Fatal(err)
			}
			dataTarget := test.data
			if dataTarget == "" {
				dataTarget = testGeneration
			}
			link(t, dataTarget, filepath.Join(mount, "..data"))
			keyTarget := test.visible
			if keyTarget == "" {
				keyTarget = "..data/signer.pem"
			}
			projectedKey := filepath.Join(mount, "signer.pem")
			link(t, keyTarget, projectedKey)
			if test.payload != "" {
				link(t, test.payload, filepath.Join(generation, "signer.pem"))
			} else {
				payload := writeFile(t, generation, "signer.pem", publicPEM, 0644)
				if test.mode != 0 {
					if err := os.Chmod(payload, test.mode); err != nil {
						t.Fatal(err)
					}
				}
			}
			projectedConfig := []byte(strings.Replace(string(data), publicKey, projectedKey, 1))
			_, closePortal, err := OpenPortal(writeFile(t, mount, "portal.json", projectedConfig, 0600))
			if closePortal != nil {
				defer closePortal()
			}
			if test.accepted {
				if err != nil || closePortal == nil {
					t.Fatalf("protected projected JWT key did not open the portal: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "invalid Kaname OAuth token profile") || strings.Contains(err.Error(), mount) {
				t.Fatalf("unsafe signing-key source result: %v", err)
			}
		})
	}

	t.Run("projected Iori API CA", func(t *testing.T) {
		mount := protectedFixtureDir(t)
		generation := filepath.Join(mount, testGeneration)
		if err := os.Mkdir(generation, 0755); err != nil {
			t.Fatal(err)
		}
		link(t, testGeneration, filepath.Join(mount, "..data"))
		ca, err := os.ReadFile(cert)
		if err != nil {
			t.Fatal(err)
		}
		payload := writeFile(t, generation, "api-ca.pem", ca, 0644)
		projected := filepath.Join(mount, "api-ca.pem")
		link(t, filepath.Join("..data", "api-ca.pem"), projected)
		config["apiCaFile"] = projected
		defer delete(config, "apiCaFile")
		encoded, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		path := writeFile(t, mount, "portal.json", encoded, 0600)
		_, closePortal, err := OpenPortal(path)
		if err != nil || closePortal == nil {
			t.Fatalf("portal could not load the installed API CA: %v", err)
		}
		_ = closePortal()
		if err := os.Chmod(payload, 0664); err != nil {
			t.Fatal(err)
		}
		if _, _, err := OpenPortal(path); err == nil || !strings.Contains(err.Error(), "trusted Iori API CA") {
			t.Fatalf("portal accepted untrusted API CA material: %v", err)
		}
	})

	t.Run("dedicated session revocation", func(t *testing.T) {
		revocationCert, revocationKey := writeInstallationCertificate(t, protectedFixtureDir(t))
		profile := KanameSessionRevocation{
			Address: "session-owner.test:9443",
			TLS:     MTLS{CertificateFile: revocationCert, KeyFile: revocationKey, CAFile: revocationCert},
		}
		config["kaname"].(map[string]any)["sessionRevocation"] = &profile
		encoded, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		_, closePortal, err := OpenPortal(writeFile(t, dir, "portal-revocation.json", encoded, 0600))
		if err != nil || closePortal == nil {
			t.Fatalf("valid dedicated revocation profile did not open the portal: %v", err)
		}
		defer closePortal()

		for _, invalid := range []struct {
			file    string
			profile KanameSessionRevocation
		}{
			{"portal-revocation-url.json", KanameSessionRevocation{Address: "https://session-owner.test:9443", TLS: profile.TLS}},
			{"portal-revocation-no-key.json", KanameSessionRevocation{Address: profile.Address,
				TLS: MTLS{CertificateFile: revocationCert, CAFile: revocationCert}}},
		} {
			config["kaname"].(map[string]any)["sessionRevocation"] = invalid.profile
			encoded, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			_, closeInvalid, err := OpenPortal(writeFile(t, dir, invalid.file, encoded, 0600))
			if closeInvalid != nil {
				defer closeInvalid()
			}
			if err == nil {
				t.Fatalf("portal accepted an invalid dedicated revocation profile in %s", invalid.file)
			}
		}
	})
}
