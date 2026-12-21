// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

const (
	controllerFenceTestUID     = "57fcc25b-ab4b-4456-9cd3-23b6f9bc086b"
	controllerFenceTestClient  = "soc0123456789abcdefg"
	controllerFenceTestToken   = "fixture-only-controller-bearer"
	controllerFenceTestDetails = "untrusted provider response contained private details"
)

func TestControllerEnrollmentSecretExactlyOnce(t *testing.T) {
	for _, mode := range []string{"ordinary responses", "lost claim response", "lost publication response", "committed publication returned 503"} {
		t.Run(mode, func(t *testing.T) {
			world := newControllerSecretFixture(t, mode)
			fence := world.fence(t)
			intent, input := world.intent('a'), testControllerCredentialMaterial(t, world.cfg.Intent)
			private := bytes.Clone(input.PrivateKey)
			if _, ready, err := fence.ReadReady(t.Context()); ready || err != nil {
				t.Fatalf("empty seed read: ready=%v err=%v", ready, err)
			}
			if err := fence.ClaimControllerCredential(t.Context(), intent); err != nil {
				t.Fatal(err)
			}
			freshFence := world.fence(t)
			if _, ready, err := freshFence.ReadReady(t.Context()); ready || !errors.Is(err, ErrControllerEnrollmentClaimed) {
				t.Fatalf("new observer did not identify the unresolved claim: ready=%v err=%v", ready, err)
			}
			if err := freshFence.PublishControllerCredential(t.Context(), intent, input); !errors.Is(err, ErrControllerEnrollmentClaimed) {
				t.Fatalf("another process could publish this claim: %v", err)
			}
			if err := fence.PublishControllerCredential(t.Context(), intent, input); err != nil {
				t.Fatal(err)
			}
			if err := fence.PublishControllerCredential(t.Context(), intent, input); err != nil {
				t.Fatalf("same publication failed readback: %v", err)
			}
			if !bytes.Equal(input.PrivateKey, private) {
				t.Fatal("publication cleared buffer still owned by caller")
			}
			changed := testControllerCredentialMaterial(t, world.cfg.Intent)
			if err := fence.PublishControllerCredential(t.Context(), intent, changed); !errors.Is(err, ErrControllerEnrollmentUncertain) {
				t.Fatalf("idempotence accepted different private material: %v", err)
			}
			receipt, ready, err := freshFence.ReadReady(t.Context())
			if err != nil || !ready || receipt.Profile != input.Profile || receipt.InstallationID != intent.InstallationID ||
				!receipt.KeyExpiresAt.Equal(input.KeyExpiresAt) || len(receipt.SPKISHA256) != 64 {
				t.Fatalf("ready receipt failed: ready=%v err=%v", ready, err)
			}
			public, err := json.Marshal(receipt)
			if err != nil || bytes.Contains(public, []byte("PRIVATE KEY")) || bytes.Contains(public, []byte(controllerFenceTestToken)) ||
				!bytes.Contains(public, []byte(`"installationId":"iori-mvp"`)) || !bytes.Contains(public, []byte(`Z"`)) {
				t.Fatal("public receipt has an invalid or secret-bearing representation")
			}
			if err := freshFence.ClaimControllerCredential(t.Context(), world.intent('b')); !errors.Is(err, ErrControllerEnrollmentClaimed) {
				t.Fatalf("ready receipt allowed another issuer attempt: %v", err)
			}
			world.mu.Lock()
			defer world.mu.Unlock()
			if world.puts != 2 || world.commits != 2 || !world.secret.Immutable || !bytes.Equal(world.secret.Data[ControllerCredentialPKCS8Key], private) {
				t.Fatal("publication did not converge at two writes and one exact immutable credential")
			}
		})
	}
}

func TestControllerEnrollmentSecretCompetingClaims(t *testing.T) {
	world := newControllerSecretFixture(t, "contending readers")
	first, second := world.fence(t), world.fence(t)
	results := make(chan error, 2)
	go func() { results <- first.ClaimControllerCredential(t.Context(), world.intent('a')) }()
	go func() { results <- second.ClaimControllerCredential(t.Context(), world.intent('b')) }()
	var winners int
	for range 2 {
		if err := <-results; err == nil {
			winners++
		}
	}
	world.mu.Lock()
	defer world.mu.Unlock()
	if winners != 1 || world.puts != 2 || world.commits != 1 || world.secret.Immutable || len(world.secret.Data) != 0 {
		t.Fatalf("competing attempts admitted %d issuers and stored %d writes", winners, world.commits)
	}
}

func TestControllerEnrollmentSecretUnresolvedClaimsStayFenced(t *testing.T) {
	for _, mode := range []string{"response lost without commit", "claim read became unavailable", "object replaced after claim"} {
		t.Run(mode, func(t *testing.T) {
			world := newControllerSecretFixture(t, mode)
			fence := world.fence(t)
			intent := world.intent('a')
			if err := fence.ClaimControllerCredential(t.Context(), intent); !errors.Is(err, ErrControllerEnrollmentUncertain) {
				t.Fatalf("unresolved claim incorrectly authorized issuance: %v", err)
			}
			if err := fence.ClaimControllerCredential(t.Context(), world.intent('b')); !errors.Is(err, ErrControllerEnrollmentClaimed) {
				t.Fatalf("same process retried unresolved claim: %v", err)
			}
			if err := fence.PublishControllerCredential(t.Context(), intent, testControllerCredentialMaterial(t, intent)); err == nil {
				t.Fatal("unconfirmed claim allowed publication")
			}
			if mode != "response lost without commit" && world.fence(t).ClaimControllerCredential(t.Context(), world.intent('c')) == nil {
				t.Fatal("new fence overwrote an unresolved claim or replaced UID")
			}
			world.mu.Lock()
			defer world.mu.Unlock()
			if world.puts != 1 {
				t.Fatalf("unresolved claim sent %d writes", world.puts)
			}
		})
	}
}

func TestControllerEnrollmentSecretPublicationRequiresSameClaim(t *testing.T) {
	for _, mode := range []string{"changed resource version", "changed UID", "changed attempt", "partial payload", "publication not committed", "publication exact read lost"} {
		t.Run(mode, func(t *testing.T) {
			world := newControllerSecretFixture(t, mode)
			fence := world.fence(t)
			intent, input := world.intent('a'), testControllerCredentialMaterial(t, world.cfg.Intent)
			if err := fence.ClaimControllerCredential(t.Context(), intent); err != nil {
				t.Fatal(err)
			}
			world.mu.Lock()
			switch mode {
			case "changed resource version":
				world.metadata.ResourceVersion = "100"
			case "changed UID":
				world.metadata.UID = "8aa1148d-d54f-4324-af97-829791d08bd4"
			case "changed attempt":
				world.metadata.Annotations[controllerCredentialAttempt] = world.intent('b').Attempt
			case "partial payload":
				world.secret.Data = map[string][]byte{ControllerCredentialPKCS8Key: []byte(controllerFenceTestDetails)}
			}
			world.mu.Unlock()
			if err := fence.PublishControllerCredential(t.Context(), intent, input); !errors.Is(err, ErrControllerEnrollmentUncertain) ||
				strings.Contains(err.Error(), controllerFenceTestDetails) || strings.Contains(err.Error(), controllerFenceTestToken) {
				t.Fatalf("invalid or sensitive publication result: %v", err)
			}
			world.mu.Lock()
			before := world.puts
			world.mode = "ordinary responses"
			world.mu.Unlock()
			err := fence.PublishControllerCredential(t.Context(), intent, input)
			if (err == nil) != (mode == "publication exact read lost") {
				t.Fatalf("unexpected second publication result: %v", err)
			}
			world.mu.Lock()
			defer world.mu.Unlock()
			if world.puts != before || before > 2 {
				t.Fatal("unresolved publication was resent")
			}
		})
	}
}

func TestControllerEnrollmentSecretInvalidReadyIsNotReusable(t *testing.T) {
	for _, mode := range []string{"wrong installation", "partial ready data", "extra bearer", "invalid key", "not immutable", "wrong client receipt", "expired key"} {
		t.Run(mode, func(t *testing.T) {
			world := newControllerSecretFixture(t, "ordinary responses")
			fence := world.fence(t)
			intent, input := world.intent('a'), testControllerCredentialMaterial(t, world.cfg.Intent)
			if err := fence.ClaimControllerCredential(t.Context(), intent); err != nil {
				t.Fatal(err)
			}
			if err := fence.PublishControllerCredential(t.Context(), intent, input); err != nil {
				t.Fatal(err)
			}
			world.mu.Lock()
			switch mode {
			case "wrong installation":
				world.secret.Data[ControllerCredentialProfileKey] = bytes.ReplaceAll(world.secret.Data[ControllerCredentialProfileKey], []byte("iori-mvp"), []byte("another-installation"))
			case "partial ready data":
				delete(world.secret.Data, ControllerCredentialPKCS8Key)
			case "extra bearer":
				world.secret.Data["bearer"] = []byte(controllerFenceTestToken)
			case "invalid key":
				world.secret.Data[ControllerCredentialPKCS8Key] = testControllerCredentialMaterial(t, world.cfg.Intent).PrivateKey
			case "not immutable":
				world.secret.Immutable = false
			case "wrong client receipt":
				world.metadata.Annotations[controllerCredentialClientID] = "soc1123456789abcdefg"
			case "expired key":
				raw := world.secret.Data[ControllerCredentialProfileKey]
				world.secret.Data[ControllerCredentialProfileKey] = bytes.Replace(raw,
					[]byte(input.KeyExpiresAt.Format(time.RFC3339Nano)), []byte("2020-01-01T00:00:00Z"), 1)
			}
			world.mu.Unlock()
			fresh := world.fence(t)
			if receipt, ready, err := fresh.ReadReady(t.Context()); ready || !errors.Is(err, ErrInvalidResponse) || receipt != (ControllerEnrollmentReceipt{}) {
				t.Fatalf("invalid ready receipt was reusable: ready=%v err=%v", ready, err)
			}
			if err := fresh.ClaimControllerCredential(t.Context(), world.intent('b')); err == nil || strings.Contains(err.Error(), controllerFenceTestToken) {
				t.Fatalf("invalid destination allowed reissue or disclosed a bearer: %v", err)
			}
			world.mu.Lock()
			defer world.mu.Unlock()
			if world.puts != 2 {
				t.Fatalf("invalid ready receipt allowed %d writes", world.puts)
			}
		})
	}
}

func TestDecodeControllerEnrollmentReceipt(t *testing.T) {
	world := newControllerSecretFixture(t, "ordinary responses")
	material := testControllerCredentialMaterial(t, world.cfg.Intent)
	data, err := controllerPublication(world.cfg.Intent, material)
	if err != nil {
		t.Fatal(err)
	}
	defer clearControllerSecretData(data)
	raw := data[ControllerCredentialProfileKey]
	var formatted bytes.Buffer
	if err := json.Indent(&formatted, raw, "", "  "); err != nil {
		t.Fatal(err)
	}
	receipt, err := DecodeControllerEnrollmentReceipt(formatted.Bytes())
	if err != nil || receipt.Profile != material.Profile || receipt.InstallationID != world.cfg.Intent.InstallationID {
		t.Fatalf("valid projected receipt rejected: %v", err)
	}
	for name, malformed := range map[string][]byte{
		"duplicate":           bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		"unknown":             bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"bearer":"ignored"`), 1),
		"unknown nested":      bytes.Replace(raw, []byte(`"profile":{`), []byte(`"profile":{"unexpected":true,`), 1),
		"case alias":          bytes.Replace(raw, []byte(`"installationId"`), []byte(`"InstallationID"`), 1),
		"alternate offset":    bytes.Replace(raw, []byte(`Z"`), []byte(`+00:00"`), 1),
		"missing expiry":      bytes.Replace(raw, []byte(material.KeyExpiresAt.Format(time.RFC3339)), []byte("0001-01-01T00:00:00Z"), 1),
		"uppercase SPKI":      bytes.Replace(raw, []byte(receipt.SPKISHA256), []byte(strings.ToUpper(receipt.SPKISHA256)), 1),
		"zero SPKI":           bytes.Replace(raw, []byte(receipt.SPKISHA256), []byte(strings.Repeat("0", 64)), 1),
		"invalid peer":        bytes.Replace(raw, []byte(material.Profile.PeerURI), []byte("spiffe://ioritest/controller#"), 1),
		"invalid client":      bytes.Replace(raw, []byte(controllerFenceTestClient), []byte("client-without-native-id"), 1),
		"invalid account":     bytes.Replace(raw, []byte(material.Profile.AccountID), []byte("user:account"), 1),
		"wrong ID prefix":     bytes.Replace(raw, []byte(material.Profile.ServiceAccountID), []byte(material.Profile.AccountID), 1),
		"uppercase ID body":   bytes.Replace(raw, []byte(controllerFenceTestClient), []byte("soc0123456789abcdefG"), 1),
		"ambiguous ID body":   bytes.Replace(raw, []byte(material.Profile.AccountID), []byte("acc0123456789abcdefo"), 1),
		"noncanonical issuer": bytes.Replace(raw, []byte(material.Profile.Issuer), []byte(material.Profile.Issuer+":443"), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if receipt, err := DecodeControllerEnrollmentReceipt(malformed); receipt != (ControllerEnrollmentReceipt{}) || !errors.Is(err, ErrInvalidResponse) {
				t.Fatalf("invalid receipt decoded: %v", err)
			}
		})
	}
}

type controllerSecretFixture struct {
	t        *testing.T
	cfg      ControllerEnrollmentSecretConfig
	mu       sync.Mutex
	mode     string
	secret   portalEnrollmentSecret
	metadata portalEnrollmentMetadata
	puts     int
	commits  int
	reads    int
	gate     chan struct{}
}

func newControllerSecretFixture(t *testing.T, mode string) *controllerSecretFixture {
	t.Helper()
	intent := kanameauthority.ControllerEnrollmentIntent{InstallationID: "iori-mvp", Issuer: "https://kaname.example",
		Audience: "https://iori-private.example", PeerURI: "spiffe://iori.example/ns/prt-iori/sa/controller", KeyName: "controller-key",
		AccountID: "acc0123456789abcdefg", ServiceAccountID: "sva0123456789abcdefg"}
	f := &controllerSecretFixture{
		t: t, mode: mode, gate: make(chan struct{}), secret: portalEnrollmentSecret{APIVersion: "v1", Kind: "Secret", Type: "Opaque"},
		cfg: ControllerEnrollmentSecretConfig{SecretName: "iori-controller-credential", Namespace: "prt-iori", SecretUID: controllerFenceTestUID,
			Intent: intent, RequestTimeout: 2 * time.Second,
			Credential: func(context.Context) (string, error) { return controllerFenceTestToken, nil }},
		metadata: portalEnrollmentMetadata{Name: "iori-controller-credential", Namespace: "prt-iori", UID: controllerFenceTestUID, ResourceVersion: "1",
			Labels: map[string]string{controllerInstallation: intent.InstallationID, controllerCredentialReady: "false", "keep-label": "true"},
			Annotations: map[string]string{controllerIssuer: intent.Issuer, controllerAudience: intent.Audience, controllerCredentialAccount: intent.AccountID,
				controllerCredentialSA: intent.ServiceAccountID, controllerCredentialPeer: intent.PeerURI, controllerCredentialKeyName: intent.KeyName}},
	}
	server := httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(server.Close)
	f.cfg.KubernetesOrigin, f.cfg.RootCAs = server.URL, x509.NewCertPool()
	f.cfg.RootCAs.AddCert(server.Certificate())
	return f
}

func (f *controllerSecretFixture) fence(t *testing.T) *ControllerEnrollmentSecretFence {
	t.Helper()
	fence, err := NewControllerEnrollmentSecretFence(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fence.Close)
	return fence
}

func (f *controllerSecretFixture) intent(character byte) kanameauthority.ControllerEnrollmentIntent {
	intent := f.cfg.Intent
	intent.Attempt = strings.Repeat(string(character), 26)
	return intent
}

func (f *controllerSecretFixture) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/namespaces/prt-iori/secrets/iori-controller-credential" || r.URL.RawQuery != "" ||
		r.Header.Get("Authorization") != "Bearer "+controllerFenceTestToken {
		f.t.Error("request escaped the exact Secret and credential scope")
		http.Error(w, controllerFenceTestDetails, http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet {
		f.read(w, r)
		return
	}
	if r.Method != http.MethodPut {
		f.t.Error("controller publisher attempted a different Kubernetes verb")
		http.Error(w, controllerFenceTestDetails, http.StatusMethodNotAllowed)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.puts++
	var next portalEnrollmentSecret
	var metadata portalEnrollmentMetadata
	if json.NewDecoder(r.Body).Decode(&next) != nil || json.Unmarshal(next.Metadata, &metadata) != nil || metadata.Labels["keep-label"] != "true" {
		f.t.Error("controller PUT did not preserve the original object")
		http.Error(w, controllerFenceTestDetails, http.StatusBadRequest)
		return
	}
	if metadata.UID != f.metadata.UID || metadata.ResourceVersion != f.metadata.ResourceVersion || f.secret.Immutable {
		http.Error(w, controllerFenceTestDetails, http.StatusConflict)
		return
	}
	if !next.Immutable && (len(next.Data) != 0 || !controllerPending(next, metadata, metadata.Annotations[controllerCredentialAttempt])) ||
		next.Immutable && (metadata.Labels[controllerCredentialReady] != "true" || metadata.Annotations[controllerCredentialClientID] != controllerFenceTestClient ||
			metadata.Annotations[controllerCredentialAttempt] != f.metadata.Annotations[controllerCredentialAttempt] || len(next.Data) != 2 || next.Data["bearer"] != nil) {
		f.t.Error("conditional write did not carry the exact expected state transition")
		http.Error(w, controllerFenceTestDetails, http.StatusBadRequest)
		return
	}
	if !next.Immutable && f.mode == "response lost without commit" || next.Immutable && f.mode == "publication not committed" {
		dropControllerSecretResponse(f.t, w)
		return
	}
	f.commits++
	metadata.ResourceVersion = ResourceVersion(strconv.Itoa(f.commits + 1))
	if !next.Immutable && f.mode == "object replaced after claim" {
		metadata.UID = "8aa1148d-d54f-4324-af97-829791d08bd4"
	}
	f.metadata, f.secret = metadata, next
	if !next.Immutable && f.mode == "lost claim response" || next.Immutable && f.mode == "lost publication response" {
		dropControllerSecretResponse(f.t, w)
		return
	}
	if next.Immutable && f.mode == "committed publication returned 503" {
		http.Error(w, controllerFenceTestDetails, http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (f *controllerSecretFixture) read(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reads++
	if f.mode == "claim read became unavailable" && f.commits != 0 || f.mode == "publication exact read lost" && f.commits == 2 {
		f.mu.Unlock()
		http.Error(w, controllerFenceTestDetails, http.StatusServiceUnavailable)
		return
	}
	secret := f.secret
	secret.Metadata, _ = json.Marshal(f.metadata)
	response, err := json.Marshal(secret)
	contending := f.mode == "contending readers" && f.reads <= 2
	if contending && f.reads == 2 {
		close(f.gate)
	}
	f.mu.Unlock()
	if contending {
		select {
		case <-f.gate:
		case <-r.Context().Done():
			return
		}
	}
	if err != nil {
		f.t.Error("test Secret encoding failed")
		http.Error(w, controllerFenceTestDetails, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(response)
}

func dropControllerSecretResponse(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	connection, _, err := w.(http.Hijacker).Hijack()
	if err != nil {
		t.Error("could not simulate a lost Kubernetes response")
		return
	}
	_ = connection.Close()
}

func testControllerCredentialMaterial(t *testing.T, intent kanameauthority.ControllerEnrollmentIntent) kanameauthority.ControllerCredentialMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	material := kanameauthority.ControllerCredentialMaterial{Profile: kanameauthority.ControllerCredentialProfile{
		Issuer: intent.Issuer, Audience: intent.Audience, AccountID: intent.AccountID, ServiceAccountID: intent.ServiceAccountID,
		ClientID: controllerFenceTestClient, PeerURI: intent.PeerURI},
		KeyExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Hour), PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
	}
	if strings.Contains(fmt.Sprintf("%#v", material), "PRIVATE KEY") {
		t.Fatal("formatted material exposes a private key")
	}
	return material
}
