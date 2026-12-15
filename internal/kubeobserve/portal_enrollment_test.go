// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kanameauthority"
)

const testPortalUID = "3372e65e-54e6-4f70-a021-911346fc4860"
const testPortalResourceID = "ic-00000000000000000"
const testPortalClientID = "oic-00000000000000000"

type portalEnrollmentFixtureRegistrar struct {
	creates int
	checks  int
	err     error
	receipt kanameauthority.InteractiveClientSpec
}

func (f *portalEnrollmentFixtureRegistrar) Create(_ context.Context, spec kanameauthority.InteractiveClientSpec) (kanameauthority.InteractiveClientCredentials, error) {
	f.creates++
	f.receipt = spec
	return kanameauthority.InteractiveClientCredentials{
		ID: testPortalResourceID, ClientID: testPortalClientID, ClientSecret: []byte(strings.Repeat("A", 43)),
	}, f.err
}

func (f *portalEnrollmentFixtureRegistrar) Verify(_ context.Context, spec kanameauthority.InteractiveClientSpec, id, clientID string) error {
	f.checks++
	if spec.Labels["iori-enrollment-attempt"] != f.receipt.Labels["iori-enrollment-attempt"] ||
		id != testPortalResourceID || clientID != testPortalClientID {
		return errors.New("incorrect portal receipt")
	}
	return nil
}

func TestPortalEnrollmentSecretCAS(t *testing.T) {
	for _, scenario := range []struct {
		name       string
		loseClaim  bool
		loseFinish bool
		failCreate bool
		preCreate  bool
		conflict   bool
	}{
		{name: "create then verify"},
		{name: "both Kubernetes acknowledgements lost", loseClaim: true, loseFinish: true},
		{name: "Kaname response lost", failCreate: true},
		{name: "refusal before Create releases claim", preCreate: true},
		{name: "claim has a concurrent writer", conflict: true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			cfg := PortalEnrollmentConfig{
				Namespace: "prt-iori", SecretName: "iori-portal-oauth", InstallationID: "iori-mvp",
				ClientName: "iori-mvp-portal", PortalOrigin: "https://portal.test", Issuer: "https://kaname.test",
				ReleaseName: "iori-portal-enrollment",
				Audience:    "portal-audience", RequestTimeout: time.Second,
				Credential: func(context.Context) (string, error) { return "fixture-bearer", nil },
			}
			meta := portalEnrollmentMetadata{
				Namespace: cfg.Namespace, Name: cfg.SecretName, UID: testPortalUID, ResourceVersion: "1",
				Labels: map[string]string{portalInstallID: cfg.InstallationID,
					"helm-ownership": "preserve", "app.kubernetes.io/managed-by": "Helm"},
				Annotations: map[string]string{
					portalName: cfg.ClientName, portalIssuer: cfg.Issuer, portalAudience: cfg.Audience,
					portalCallback:              cfg.PortalOrigin + "/cli/v1/oauth/callback",
					"meta.helm.sh/release-name": cfg.ReleaseName, "meta.helm.sh/release-namespace": cfg.Namespace,
				},
			}
			metadata, err := json.Marshal(meta)
			if err != nil {
				t.Fatal(err)
			}
			secret := portalEnrollmentSecret{APIVersion: "v1", Kind: "Secret", Type: "Opaque", Metadata: metadata}
			var lock sync.Mutex
			updates := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				lock.Lock()
				defer lock.Unlock()
				if r.URL.Path != "/api/v1/namespaces/prt-iori/secrets/iori-portal-oauth" ||
					r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture-bearer" {
					t.Error("unexpected request scope")
					w.WriteHeader(http.StatusForbidden)
					return
				}
				if r.Method == http.MethodGet {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(secret)
					return
				}
				var next portalEnrollmentSecret
				var proposed portalEnrollmentMetadata
				if r.Method != http.MethodPut || json.NewDecoder(r.Body).Decode(&next) != nil ||
					json.Unmarshal(next.Metadata, &proposed) != nil || proposed.UID != meta.UID ||
					proposed.ResourceVersion != meta.ResourceVersion || secret.Immutable ||
					proposed.Labels["helm-ownership"] != "preserve" ||
					(!portalAttemptPattern.MatchString(proposed.Annotations[portalAttempt]) &&
						!(scenario.preCreate && updates == 1 && proposed.Annotations[portalAttempt] == "")) {
					t.Error("invalid conditional update")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if scenario.conflict {
					w.WriteHeader(http.StatusConflict)
					return
				}
				updates++
				switch updates {
				case 1:
					if next.Immutable || len(next.Data) != 0 || proposed.Labels[portalReady] != "" {
						t.Error("claim published data")
					}
				case 2:
					if scenario.preCreate {
						if next.Immutable || len(next.Data) != 0 || proposed.Labels[portalReady] != "" {
							t.Error("releasing a claim published client data")
						}
						break
					}
					if !next.Immutable || !validPortalClientData(next.Data) || proposed.Labels[portalReady] != "true" ||
						proposed.Annotations[portalAttempt] != meta.Annotations[portalAttempt] || proposed.Annotations[portalResourceID] != testPortalResourceID {
						t.Error("invalid final receipt")
					}
				default:
					t.Error("portal publisher sent an extra request")
				}
				proposed.ResourceVersion = ResourceVersion(strconv.Itoa(updates + 1))
				next.Metadata, _ = json.Marshal(proposed)
				meta, secret = proposed, next
				if updates == 1 && scenario.loseClaim || updates == 2 && scenario.loseFinish {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("cannot simulate lost acknowledgement")
						return
					}
					_ = conn.Close()
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(secret)
			}))
			t.Cleanup(server.Close)
			cfg.KubernetesOrigin = server.URL
			cfg.RootCAs = x509.NewCertPool()
			cfg.RootCAs.AddCert(server.Certificate())
			registrar := new(portalEnrollmentFixtureRegistrar)
			if scenario.failCreate {
				registrar.err = errors.New("provider-sensitive-details")
			}
			if scenario.preCreate {
				registrar.err = kanameauthority.ErrInteractiveClientNotCreated
			}
			if id, err := ReadPortalEnrollmentClientID(t.Context(), cfg); err != nil || id != "" {
				t.Fatal("a pristine Secret is awaiting native enrollment")
			}
			id, err := EnrollPortalClient(t.Context(), cfg, registrar)
			switch {
			case scenario.conflict:
				if err == nil || id != "" || registrar.creates != 0 {
					t.Fatal("losing a CAS allowed an OAuth registration")
				}
			case scenario.failCreate:
				if err == nil || id != "" || strings.Contains(err.Error(), "provider-sensitive-details") {
					t.Fatal("unknown provider outcome was accepted or exposed")
				}
				registrar.err = nil
				id, again := ReadPortalEnrollmentClientID(t.Context(), cfg)
				if again == nil || id != "" || !strings.Contains(again.Error(), "previous attempt") {
					t.Fatal("a pending claim was accepted as a delivery receipt")
				}
				id, again = EnrollPortalClient(t.Context(), cfg, registrar)
				if again == nil || id != "" || !strings.Contains(again.Error(), "previous attempt") || registrar.creates != 1 {
					t.Fatal("an unresolved previous attempt allowed another registration")
				}
			case scenario.preCreate:
				if err == nil || id != "" || !strings.Contains(err.Error(), "claim was released") {
					t.Fatal("pre-Create refusal did not release the claim")
				}
			default:
				if err != nil || id != testPortalClientID {
					t.Fatalf("confirmed client ID was unavailable: %v", err)
				}
				if id, err := ReadPortalEnrollmentClientID(t.Context(), cfg); err != nil || id != testPortalClientID {
					t.Fatalf("restart must read the exact sealed ID without the bootstrap credential: %v", err)
				}
				foreign := cfg
				foreign.ReleaseName = "other-portal-enrollment"
				if id, err := ReadPortalEnrollmentClientID(t.Context(), foreign); err == nil || id != "" {
					t.Fatal("a different Helm release accepted the delivery receipt")
				}
				if id, err := EnrollPortalClient(t.Context(), cfg, registrar); err != nil || id != testPortalClientID {
					t.Fatalf("explicit enrollment readback failed: %v", err)
				}
				if registrar.creates != 1 || registrar.checks != 1 ||
					registrar.receipt.Labels["iori-secret-uid"] != testPortalUID {
					t.Fatal("a repeat must verify the same registered client without recreating it")
				}
			}
		})
	}
}
