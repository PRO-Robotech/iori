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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
		name            string
		loseClaim       bool
		loseFinish      bool
		createErr       error
		releaseClaim    bool
		claimConflict   bool
		releaseConflict bool
	}{
		{name: "create then verify"},
		{name: "both Kubernetes acknowledgements lost", loseClaim: true, loseFinish: true},
		{name: "Kaname response lost", createErr: errors.New("provider-sensitive-details")},
		{name: "unclassified provider RPC refusal", createErr: status.Error(codes.PermissionDenied, "provider-sensitive-details")},
		{name: "duplicate client name", createErr: kanameauthority.ErrInteractiveClientExists},
		{name: "confirmed refusal releases claim",
			createErr: errors.Join(kanameauthority.ErrInteractiveClientNotCreated, errors.New("provider-sensitive-details")), releaseClaim: true},
		{name: "claim has a concurrent writer", claimConflict: true},
		{name: "release CAS conflicts", createErr: kanameauthority.ErrInteractiveClientNotCreated, releaseClaim: true, releaseConflict: true},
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
				releasing := scenario.releaseClaim && updates == 1
				claiming := updates == 0 || scenario.releaseClaim && updates == 2
				if r.Method != http.MethodPut || json.NewDecoder(r.Body).Decode(&next) != nil ||
					json.Unmarshal(next.Metadata, &proposed) != nil || proposed.UID != meta.UID ||
					proposed.ResourceVersion != meta.ResourceVersion || secret.Immutable ||
					proposed.Labels["helm-ownership"] != "preserve" ||
					(!portalAttemptPattern.MatchString(proposed.Annotations[portalAttempt]) &&
						!(releasing && proposed.Annotations[portalAttempt] == "")) {
					t.Error("invalid conditional update")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if scenario.claimConflict || releasing && scenario.releaseConflict {
					w.WriteHeader(http.StatusConflict)
					return
				}
				updates++
				switch {
				case claiming:
					if next.Immutable || len(next.Data) != 0 || proposed.Labels[portalReady] != "" {
						t.Error("claim published data")
					}
				case releasing:
					if !pristinePortalEnrollment(next, proposed) {
						t.Error("releasing a claim changed more than the attempt")
					}
				default:
					if !next.Immutable || !validPortalClientData(next.Data) || proposed.Labels[portalReady] != "true" ||
						proposed.Annotations[portalAttempt] != meta.Annotations[portalAttempt] || proposed.Annotations[portalResourceID] != testPortalResourceID {
						t.Error("invalid final receipt")
					}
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
			registrar := &portalEnrollmentFixtureRegistrar{err: scenario.createErr}
			if id, err := ReadPortalEnrollmentClientID(t.Context(), cfg); err != nil || id != "" {
				t.Fatal("a pristine Secret is awaiting native enrollment")
			}
			id, err := EnrollPortalClient(t.Context(), cfg, registrar)
			switch {
			case scenario.claimConflict:
				if err == nil || id != "" || registrar.creates != 0 {
					t.Fatal("losing a CAS allowed an OAuth registration")
				}
			case scenario.createErr != nil && (!scenario.releaseClaim || scenario.releaseConflict):
				want := "requires recovery"
				if scenario.releaseConflict {
					want = "claim release could not be confirmed"
				}
				if err == nil || id != "" || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "provider-sensitive-details") {
					t.Fatal("unresolved provider outcome or claim release was accepted or exposed")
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
			case scenario.releaseClaim:
				if err == nil || id != "" || !strings.Contains(err.Error(), "claim was released") || strings.Contains(err.Error(), "provider-sensitive-details") {
					t.Fatal("confirmed refusal did not safely release the claim")
				}
				attempt := registrar.receipt.Labels["iori-enrollment-attempt"]
				registrar.err = nil
				if id, err := EnrollPortalClient(t.Context(), cfg, registrar); err != nil || id != testPortalClientID ||
					registrar.creates != 2 || registrar.receipt.Labels["iori-enrollment-attempt"] == attempt {
					t.Fatal("released claim did not allow a new attempt")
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
