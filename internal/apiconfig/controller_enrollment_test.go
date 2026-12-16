//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/corelib/tokenpolicy"
	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownerhttp"
)

const (
	controllerEnrollmentFixtureAccount = "acc0123456789abcdefg"
	controllerEnrollmentFixtureSA      = "sva0123456789abcdefg"
	controllerEnrollmentFixtureClient  = "soc0123456789abcdefg"
	controllerEnrollmentFixturePeer    = "spiffe://iori.example/ns/prt-iori/sa/iori-controller"
	controllerEnrollmentFixtureInspect = "spiffe://iori.example/ns/prt-iori/sa/iori-controller-enrollment"
	controllerEnrollmentFixtureIssuer  = "https://kaname.example:9096"
	controllerEnrollmentFixturePublic  = "https://iori.example"
	controllerEnrollmentFixturePrivate = "https://private.iori.example"
)

func TestControllerEnrollmentNativeIntrospectionIdentity(t *testing.T) {
	directory := protectedFixtureDir(t)
	ca, caKey := writeTLSFiles(t, directory)
	serverMaterial := effectTestCertificate(t, directory, ca, caKey, "kaname-introspection", "spiffe://kaname.example/introspection", x509.ExtKeyUsageServerAuth, 2)
	inspectionMaterial := effectTestCertificate(t, directory, ca, caKey, "controller-enrollment", controllerEnrollmentFixtureInspect, x509.ExtKeyUsageClientAuth, 3)
	serverIdentity, err := serverMaterial.Load()
	if err != nil {
		t.Fatal(err)
	}
	public, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intent := testControllerEnrollmentIntent()
	profile := testControllerEnrollmentProfile(intent)
	valid := testControllerEnrollmentAccessJWT(t, signing, profile, []string{profile.Audience}, profile.ClientID)
	foreignAudience := testControllerEnrollmentAccessJWT(t, signing, profile, []string{profile.Audience, controllerEnrollmentFixturePublic}, profile.ClientID)
	foreignClient := testControllerEnrollmentAccessJWT(t, signing, profile, []string{profile.Audience}, "soc1123456789abcdefg")
	var calls atomic.Int32
	var inactive atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.Method != http.MethodPost || req.URL.Path != controllerIntrospectionPath || req.URL.RawQuery != "" ||
			req.Header.Get("Authorization") != "" || req.TLS == nil || !ownerhttp.PeerValidAt(*req.TLS, time.Now()) ||
			!ownerhttp.MatchesPeerURI(req.TLS.PeerCertificates[0], controllerEnrollmentFixtureInspect) || req.ParseForm() != nil ||
			len(req.PostForm) != 1 || len(req.PostForm["token"]) != 1 || req.PostForm.Get("token") != valid {
			t.Error("native introspection did not receive the intended token and dedicated mTLS identity")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		parts := strings.Split(req.PostForm.Get("token"), ".")
		sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[2])
		if err != nil || !ed25519.Verify(public, []byte(parts[0]+"."+parts[1]), sig) {
			t.Error("fixture received a bad issuer signature")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]bool{"active": !inactive.Load()})
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: serverIdentity.Certificates, ClientCAs: serverIdentity.RootCAs,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	t.Cleanup(server.Close)
	serverPin := sha256.Sum256(serverIdentity.Certificates[0].Leaf.RawSubjectPublicKeyInfo)
	config := controllerEnrollmentAdmission{URL: server.URL + controllerIntrospectionPath,
		IAMAddress: strings.TrimPrefix(server.URL, "https://"), ClientURI: controllerEnrollmentFixtureInspect,
		ServerSPKISHA256: hex.EncodeToString(serverPin[:]), Timeout: Duration(time.Second), TLS: inspectionMaterial}
	installed, err := config.open(intent, controllerEnrollmentFixturePublic)
	if err != nil {
		t.Fatal(err)
	}
	actor, err := installed.authenticate(t.Context(), profile, valid)
	if err != nil || actor.SubjectID != profile.SubjectID() || actor.AccountID != profile.AccountID || actor.ClientID != profile.ClientID ||
		!actor.ExpiresAt.After(time.Now()) || calls.Load() != 1 {
		t.Fatalf("installed controller identity did not verify through live mTLS fixture: %v", err)
	}
	for _, bearer := range []string{foreignAudience, foreignClient} {
		if _, err := installed.authenticate(t.Context(), profile, bearer); !errors.Is(err, access.ErrUnauthenticated) || calls.Load() != 1 {
			t.Fatalf("unbound controller token was sent to introspection: %v", err)
		}
	}
	inactive.Store(true)
	if _, err := installed.authenticate(t.Context(), profile, valid); !errors.Is(err, access.ErrUnauthenticated) || calls.Load() != 2 {
		t.Fatalf("native inactive result was not enforced: %v", err)
	}
	serverPin[0] ^= 1
	wrongPin := config
	wrongPin.ServerSPKISHA256 = hex.EncodeToString(serverPin[:])
	wrongAuthority, err := wrongPin.open(intent, controllerEnrollmentFixturePublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongAuthority.authenticate(t.Context(), profile, valid); !errors.Is(err, access.ErrUnavailable) || calls.Load() != 2 {
		t.Fatalf("valid CA with wrong server key received the proof bearer: %v", err)
	}
	for _, uri := range []string{controllerEnrollmentFixturePeer, "spiffe://iori.example/incorrect-inspector"} {
		wrongClient := config
		wrongClient.ClientURI = uri
		if _, err := wrongClient.open(intent, controllerEnrollmentFixturePublic); err == nil {
			t.Fatal("introspection accepted the controller or another inspection identity")
		}
	}
}

func TestControllerEnrollmentReadyReplaySkipsAuthorityInputs(t *testing.T) {
	for _, state := range []string{"ready", "unfinished claim", "wrong installation", "wrong UID"} {
		t.Run(state, func(t *testing.T) {
			const uid = "57fcc25b-ab4b-4456-9cd3-23b6f9bc086b"
			directory := protectedFixtureDir(t)
			intent := testControllerEnrollmentIntent()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKCS8PrivateKey(key)
			if err != nil {
				t.Fatal(err)
			}
			spki, err := x509.MarshalPKIXPublicKey(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			fingerprint := sha256.Sum256(spki)
			receipt := kubeobserve.ControllerEnrollmentReceipt{Version: 1, InstallationID: intent.InstallationID, Profile: testControllerEnrollmentProfile(intent),
				KeyExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour), SPKISHA256: hex.EncodeToString(fingerprint[:])}
			if state == "wrong installation" {
				receipt.InstallationID = "other-installation"
			}
			public, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			labels := map[string]string{"iori.pro-robotech.io/installation-id": intent.InstallationID, "iori.pro-robotech.io/controller-credential-ready": "true"}
			annotations := map[string]string{
				"iori.pro-robotech.io/kaname-issuer": intent.Issuer, "iori.pro-robotech.io/kaname-audience": intent.Audience,
				"iori.pro-robotech.io/controller-peer-uri": intent.PeerURI, "iori.pro-robotech.io/controller-account-id": intent.AccountID,
				"iori.pro-robotech.io/controller-service-account-id": intent.ServiceAccountID, "iori.pro-robotech.io/controller-key-name": intent.KeyName,
				"iori.pro-robotech.io/controller-enrollment-attempt": strings.Repeat("a", 26),
				"iori.pro-robotech.io/controller-client-id":          controllerEnrollmentFixtureClient,
			}
			data := map[string][]byte{kubeobserve.ControllerCredentialProfileKey: public,
				kubeobserve.ControllerCredentialPKCS8Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}
			immutable := true
			if state == "unfinished claim" {
				labels["iori.pro-robotech.io/controller-credential-ready"] = "false"
				delete(annotations, "iori.pro-robotech.io/controller-client-id")
				immutable, data = false, nil
			}
			actualUID := uid
			if state == "wrong UID" {
				actualUID = "8aa1148d-d54f-4324-af97-829791d08bd4"
			}
			var reads atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				reads.Add(1)
				if req.Method != http.MethodGet || req.URL.Path != "/api/v1/namespaces/prt-iori/secrets/controller-credential" ||
					req.Header.Get("Authorization") != "Bearer projected-fixture-kube-token" {
					t.Error("ready replay tried to write or read outside the exact projected Secret")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque", "immutable": immutable, "data": data,
					"metadata": map[string]any{"namespace": "prt-iori", "name": "controller-credential", "uid": actualUID, "resourceVersion": "18",
						"labels": labels, "annotations": annotations}})
			}))
			t.Cleanup(server.Close)
			ca := writeFile(t, directory, "kube-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644)
			kubeToken := writeFile(t, directory, "kube-token", []byte("projected-fixture-kube-token\n"), 0400)
			// No Kaname authority material exists when replaying a complete receipt.
			config := map[string]any{"version": 1, "installationId": intent.InstallationID, "serviceAccountId": intent.ServiceAccountID,
				"accountId": intent.AccountID, "keyName": intent.KeyName, "audience": intent.Audience,
				"publicAudience": controllerEnrollmentFixturePublic, "controllerPeerUri": intent.PeerURI,
				"management": map[string]string{"origin": "https://kaname.example:9098"}, "issuance": map[string]string{"origin": intent.Issuer},
				"kubernetes": controllerEnrollmentKubernetes{Origin: server.URL, CAFile: ca, TokenFile: kubeToken,
					Namespace: "prt-iori", Secret: "controller-credential", SecretUID: uid}}
			raw, err := json.Marshal(config)
			if err != nil {
				t.Fatal(err)
			}
			path := writeFile(t, directory, "enrollment.json", raw, 0400)
			err = EnrollControllerCredential(t.Context(), path)
			if (err == nil) != (state == "ready") || reads.Load() != 1 {
				t.Fatalf("ready replay or fenced Secret returned unexpected result: %v, reads %d", err, reads.Load())
			}
			if state == "ready" {
				projection := protectedFixtureDir(t)
				writeFile(t, projection, kubeobserve.ControllerCredentialProfileKey, public, 0440)
				writeFile(t, projection, kubeobserve.ControllerCredentialPKCS8Key, data[kubeobserve.ControllerCredentialPKCS8Key], 0400)
				if err := EnrollProjectedControllerCredential(t.Context(), path, projection); err != nil || reads.Load() != 2 {
					t.Fatalf("ready projection replay changed the authority path: %v, reads %d", err, reads.Load())
				}
				receipt.Profile.ClientID = "soc" + strings.Repeat("a", 17)
				if controllerCredentialProjected(projection, receipt) {
					t.Fatal("accepted another controller client from the mounted projection")
				}
			}
		})
	}
}

func testControllerEnrollmentIntent() kanameauthority.ControllerEnrollmentIntent {
	return kanameauthority.ControllerEnrollmentIntent{InstallationID: "iori-mvp", Issuer: controllerEnrollmentFixtureIssuer,
		Audience: controllerEnrollmentFixturePrivate, ServiceAccountID: controllerEnrollmentFixtureSA, AccountID: controllerEnrollmentFixtureAccount,
		PeerURI: controllerEnrollmentFixturePeer, KeyName: "controller-key"}
}

func testControllerEnrollmentProfile(intent kanameauthority.ControllerEnrollmentIntent) kanameauthority.ControllerCredentialProfile {
	return kanameauthority.ControllerCredentialProfile{Issuer: intent.Issuer, Audience: intent.Audience,
		ServiceAccountID: intent.ServiceAccountID, AccountID: intent.AccountID, PeerURI: intent.PeerURI, ClientID: controllerEnrollmentFixtureClient}
}

func testControllerEnrollmentAccessJWT(t *testing.T, key ed25519.PrivateKey, profile kanameauthority.ControllerCredentialProfile,
	audience []string, clientID string) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"typ": tokenpolicy.TokenTypeAccess, "alg": tokenpolicy.AlgEdDSA, "kid": "fixture-issuer"})
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Now().UTC().Truncate(time.Second)
	claims, err := json.Marshal(map[string]any{
		"iss": profile.Issuer, "sub": profile.ServiceAccountID, "aud": audience, "iat": issued.Unix(),
		"nbf": issued.Unix(), "exp": issued.Add(time.Minute).Unix(), "jti": "fixture-token",
		"kaname_principal_type": "service_account", "kaname_principal_id": profile.ServiceAccountID,
		"kaname_active_account": profile.AccountID, "kaname_account_id": profile.AccountID,
		"kaname_sa_key_id": clientID, "kaname_external_id": clientID,
	})
	if err != nil {
		t.Fatal(err)
	}
	encoding := base64.RawURLEncoding
	input := encoding.EncodeToString(header) + "." + encoding.EncodeToString(claims)
	return input + "." + encoding.EncodeToString(ed25519.Sign(key, []byte(input)))
}
