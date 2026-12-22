// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/cliportal"
	"github.com/PRO-Robotech/iori/internal/kanameauthority"
	"github.com/PRO-Robotech/iori/internal/platformsecrets"
)

var fixturePortalOAuthSecret = strings.Repeat("A", 43)

func TestOpenBaoBrowserPortalEnrollmentScope(t *testing.T) {
	const origin = "https://iori-console.prt-iori.svc.cluster.local"
	const callback = origin + "/console/oauth/callback"
	const receipt = "iori-gateway-browser-oauth-receipt"
	const attempt = "0123456789abcdef0123456789abcdef"
	roots, _, _ := managedHTTPSLeaf(t, "kubernetes.test")
	cfg := OpenBaoPortalEnrollmentConfig{
		PortalEnrollmentConfig: PortalEnrollmentConfig{
			KubernetesOrigin: "https://kubernetes.test", RootCAs: roots, RequestTimeout: time.Second,
			Credential:     func(context.Context) (string, error) { return "fixture-token", nil },
			InstallationID: "iori-mvp", Namespace: "prt-iori", ReleaseName: "iori",
			ClientName: "iori-gateway-browser", Issuer: "https://kaname.test",
			PortalOrigin: origin, Audience: "https://iori-api.prt-iori.svc.cluster.local",
		},
		ReceiptName: receipt, Purpose: platformsecrets.OAuthBrowser, Mode: platformsecrets.ModeBootstrap,
	}
	p, err := openBaoPortalReceipt(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer p.http.CloseIdleConnections()
	spec := p.spec(testPortalUID, attempt)
	if p.callback != callback || spec.Name != cfg.ClientName || spec.RedirectURI != callback || spec.Audience != cfg.Audience ||
		spec.Labels["iori-enrollment-purpose"] != "browser" || spec.Labels["iori-receipt-uid"] != testPortalUID ||
		spec.Labels["iori-enrollment-attempt"] != attempt || spec.Labels["iori-installation"] != cfg.InstallationID {
		t.Fatalf("invalid browser enrollment scope: %+v", spec)
	}
	if _, err := EnsureOpenBaoPortalClient(t.Context(), cfg, &portalOAuthFixtureKV{}, nil); !errors.Is(err, PortalEnrollmentConfiguration) {
		t.Fatalf("standalone enrollment accepted browser purpose: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*OpenBaoPortalEnrollmentConfig)
	}{
		{"foreign origin", func(c *OpenBaoPortalEnrollmentConfig) { c.PortalOrigin = "https://other.test" }},
		{"foreign audience", func(c *OpenBaoPortalEnrollmentConfig) { c.Audience = "https://other.test" }},
		{"CLI name", func(c *OpenBaoPortalEnrollmentConfig) { c.ClientName = "iori-cli-primary" }},
		{"CLI receipt", func(c *OpenBaoPortalEnrollmentConfig) { c.ReceiptName = "iori-api-oauth-primary-receipt" }},
		{"CLI purpose with browser name", func(c *OpenBaoPortalEnrollmentConfig) {
			c.Purpose, c.ReceiptName = platformsecrets.OAuthPrimary, "iori-api-oauth-primary-receipt"
		}},
		{"CLI purpose with browser receipt", func(c *OpenBaoPortalEnrollmentConfig) {
			c.Purpose, c.ClientName = platformsecrets.OAuthPrimary, "iori-cli-primary"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			altered := cfg
			tc.change(&altered)
			if _, err := openBaoPortalReceipt(altered); !errors.Is(err, PortalEnrollmentConfiguration) {
				t.Fatalf("unexpected configuration result: %v", err)
			}
		})
	}

	metadata := portalEnrollmentMetadata{
		Namespace: cfg.Namespace, Name: cfg.ReceiptName, UID: testPortalUID, ResourceVersion: "1",
		Labels: map[string]string{portalInstallID: cfg.InstallationID, "app.kubernetes.io/managed-by": "Helm"},
		Annotations: map[string]string{
			"meta.helm.sh/release-name": cfg.ReleaseName, "meta.helm.sh/release-namespace": cfg.Namespace,
			"helm.sh/resource-policy": "keep",
			portalName:                cfg.ClientName, portalIssuer: cfg.Issuer, portalAudience: cfg.Audience,
			portalCallback: callback, portalPurpose: "browser",
		},
	}
	sealed := portalPublicReceipt{APIVersion: "v1", Kind: "ConfigMap", Immutable: true, Data: map[string]string{
		receiptAttemptKey: attempt, receiptResourceKey: testPortalResourceID, portalClientIDKey: testPortalClientID,
		receiptBindingKey: platformsecrets.OAuthEnrollmentBinding(cfg.InstallationID, cfg.Namespace, cfg.ReleaseName,
			receipt, testPortalUID, platformsecrets.OAuthBrowser, cfg.ClientName, cfg.Issuer, cfg.Audience, callback),
	}}
	p.http.Transport = materialTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.Path != "/api/v1/namespaces/prt-iori/configmaps/"+receipt ||
			req.Header.Get("Authorization") != "Bearer fixture-token" {
			t.Fatalf("unexpected receipt request: %s %s", req.Method, req.URL)
		}
		reply := sealed
		reply.Metadata, _ = json.Marshal(metadata)
		recorder := httptest.NewRecorder()
		recorder.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(recorder).Encode(reply); err != nil {
			t.Fatal(err)
		}
		return recorder.Result(), nil
	})
	marker, observed, err := p.read(t.Context())
	if data, ok := p.publicReceiptData(marker, observed); err != nil || !ok || data[portalClientIDKey] != testPortalClientID {
		t.Fatalf("browser receipt readback failed: %v, %v", data, err)
	}
	cliCallback := origin + cliportal.KanameOAuthCallbackPath
	marker.Data[receiptBindingKey] = platformsecrets.OAuthEnrollmentBinding(cfg.InstallationID, cfg.Namespace, cfg.ReleaseName,
		receipt, testPortalUID, platformsecrets.OAuthBrowser, cfg.ClientName, cfg.Issuer, cfg.Audience, cliCallback)
	if _, ok := p.publicReceiptData(marker, observed); ok {
		t.Fatal("browser receipt accepted a binding to the CLI callback")
	}
	metadata.Annotations[portalCallback] = cliCallback
	if _, _, err := p.read(t.Context()); err == nil {
		t.Fatal("browser receipt accepted a CLI callback annotation")
	}
}

type portalOAuthFixture struct {
	mu          sync.Mutex
	marker      portalPublicReceipt
	metadata    portalEnrollmentMetadata
	store       portalOAuthFixtureKV
	cfg         OpenBaoPortalEnrollmentConfig
	updates     int
	dropReply   bool
	blockSeal   bool
	blockClaim  bool
	blockStage  bool
	createError error
	creates     atomic.Int32
	prepared    atomic.Int32
	released    atomic.Int32
}

type portalOAuthFixtureKV struct {
	mu           sync.Mutex
	claim        platformsecrets.OAuthEnrollmentClaim
	credentials  platformsecrets.OAuthEnrollmentCredentials
	claims       int
	writes       int
	privateReads int
	dropWrite    bool
	dropClaim    bool
}

func (s *portalOAuthFixtureKV) ReadClaim(context.Context) (platformsecrets.OAuthEnrollmentClaim, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claim.Attempt == "" {
		return s.claim, platformsecrets.ErrNotFound
	}
	return s.claim, nil
}

func (s *portalOAuthFixtureKV) ReadCredentials(context.Context) (platformsecrets.OAuthEnrollmentCredentials, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.privateReads++
	if s.credentials.Claim.Attempt == "" {
		return s.credentials, platformsecrets.ErrNotFound
	}
	result := s.credentials
	result.Client.ClientSecret = bytes.Clone(result.Client.ClientSecret)
	return result, nil
}

func (s *portalOAuthFixtureKV) ConfirmCredentials(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.credentials.Claim.Attempt == "" {
		return platformsecrets.ErrNotFound
	}
	return nil
}

func (s *portalOAuthFixtureKV) CreateClaim(_ context.Context, claim platformsecrets.OAuthEnrollmentClaim) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claim.Attempt != "" {
		return errors.New("fixture CAS mismatch")
	}
	if s.dropClaim {
		return errors.New("fixture write never reached OpenBao")
	}
	s.claim = claim
	s.claims++
	return errors.New("fixture lost claim acknowledgement")
}

func (s *portalOAuthFixtureKV) CreateCredentials(_ context.Context, credentials platformsecrets.OAuthEnrollmentCredentials) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.credentials.Claim.Attempt != "" || !credentials.Valid() || s.claim != credentials.Claim {
		return errors.New("fixture CAS mismatch")
	}
	if s.dropWrite {
		s.dropWrite = false
		return errors.New("fixture write never reached OpenBao")
	}
	s.credentials = credentials
	s.credentials.Client.ClientSecret = bytes.Clone(credentials.Client.ClientSecret)
	s.writes++
	return errors.New("fixture lost credentials acknowledgement")
}

func (f *portalOAuthFixture) Create(_ context.Context, spec kanameauthority.InteractiveClientSpec) (kanameauthority.InteractiveClientCredentials, error) {
	f.creates.Add(1)
	if f.createError != nil {
		return kanameauthority.InteractiveClientCredentials{}, f.createError
	}
	if spec.Name != f.cfg.ClientName || spec.RedirectURI != f.cfg.PortalOrigin+"/cli/v1/oauth/callback" ||
		spec.Audience != f.cfg.Audience || spec.Labels["iori-receipt-uid"] != testPortalUID ||
		spec.Labels["iori-enrollment-purpose"] != string(f.cfg.Purpose) {
		return kanameauthority.InteractiveClientCredentials{}, errors.New("wrong fixture Kaname profile")
	}
	return kanameauthority.InteractiveClientCredentials{
		ID: testPortalResourceID, ClientID: testPortalClientID, ClientSecret: []byte(fixturePortalOAuthSecret),
	}, nil
}

func (f *portalOAuthFixture) prepare(ctx context.Context, spec kanameauthority.InteractiveClientSpec) (kanameauthority.PreparedInteractiveCreate, func(), error) {
	f.prepared.Add(1)
	return func() (kanameauthority.InteractiveClientCredentials, error) {
		return f.Create(ctx, spec)
	}, func() { f.released.Add(1) }, nil
}

func newPortalOAuthFixture(t *testing.T) *portalOAuthFixture {
	t.Helper()
	f := &portalOAuthFixture{cfg: OpenBaoPortalEnrollmentConfig{
		PortalEnrollmentConfig: PortalEnrollmentConfig{
			Namespace: "prt-iori", ReleaseName: "iori-oauth", InstallationID: "iori-v1", ClientName: "iori-cli-primary",
			Issuer: "https://kaname.test", Audience: "https://api.test", PortalOrigin: "https://login.test",
			RequestTimeout: 3 * time.Second,
			Credential:     func(context.Context) (string, error) { return "oauth-fixture-token", nil },
		},
		ReceiptName: "iori-oauth-primary", Purpose: platformsecrets.OAuthPrimary, Mode: platformsecrets.ModeBootstrap,
	}}
	f.metadata = portalEnrollmentMetadata{
		Namespace: f.cfg.Namespace, Name: f.cfg.ReceiptName, UID: testPortalUID, ResourceVersion: "1",
		Labels: map[string]string{portalInstallID: f.cfg.InstallationID, "app.kubernetes.io/managed-by": "Helm"},
		Annotations: map[string]string{
			"meta.helm.sh/release-name": f.cfg.ReleaseName, "meta.helm.sh/release-namespace": f.cfg.Namespace,
			"helm.sh/resource-policy": "keep",
			portalName:                f.cfg.ClientName, portalIssuer: f.cfg.Issuer, portalAudience: f.cfg.Audience,
			portalCallback: f.cfg.PortalOrigin + "/cli/v1/oauth/callback", portalPurpose: string(f.cfg.Purpose),
		},
	}
	f.marker = portalPublicReceipt{APIVersion: "v1", Kind: "ConfigMap"}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.serve(t, w, r)
	}))
	t.Cleanup(server.Close)
	f.cfg.KubernetesOrigin = server.URL
	f.cfg.RootCAs = x509.NewCertPool()
	f.cfg.RootCAs.AddCert(server.Certificate())
	return f
}

func (f *portalOAuthFixture) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != "/api/v1/namespaces/"+f.cfg.Namespace+"/configmaps/"+f.cfg.ReceiptName || r.URL.RawQuery != "" ||
		r.Header.Get("Authorization") != "Bearer oauth-fixture-token" {
		t.Error("unexpected OAuth receipt request")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPut {
		var next portalPublicReceipt
		var meta portalEnrollmentMetadata
		if json.NewDecoder(r.Body).Decode(&next) != nil || json.Unmarshal(next.Metadata, &meta) != nil ||
			meta.UID != f.metadata.UID || next.Kind != "ConfigMap" || len(next.BinaryData) != 0 {
			t.Error("malformed OAuth receipt mutation")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if meta.ResourceVersion != f.metadata.ResourceVersion || f.marker.Immutable {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if next.Immutable {
			if f.blockSeal {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			claim := platformsecrets.OAuthEnrollmentClaim{Attempt: next.Data[receiptAttemptKey], Binding: next.Data[receiptBindingKey]}
			if len(next.Data) != 4 || next.Data[receiptAttemptKey] != f.marker.Data[receiptAttemptKey] ||
				next.Data[portalClientIDKey] != testPortalClientID || next.Data[receiptResourceKey] != testPortalResourceID ||
				!claim.Valid() {
				t.Error("sealed receipt contains fields outside the public profile")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		} else if len(next.Data) == 4 && f.marker.pending(next.Data[receiptAttemptKey]) {
			if f.blockStage {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			p := openBaoPortalEnrollment{cfg: f.cfg, callback: f.cfg.PortalOrigin + "/cli/v1/oauth/callback"}
			if _, ok := p.publicReceiptData(next, f.metadata); !ok || next.Data[portalClientIDKey] != "" {
				t.Error("unsealed OAuth data exposed a projected client ID")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		} else if f.blockClaim {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		} else if len(f.marker.Data) != 0 || !next.pending(next.Data[receiptAttemptKey]) {
			t.Error("pending receipt contains invalid fields")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.updates++
		f.metadata.ResourceVersion = ResourceVersion(strconv.Itoa(f.updates + 1))
		f.marker = next
		if f.dropReply {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
	} else if r.Method != http.MethodGet {
		t.Error("unexpected OAuth receipt method")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	f.marker.Metadata, _ = json.Marshal(f.metadata)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(f.marker)
}

func TestOpenBaoPortalEnrollmentVerifiesSealedReceiptAfterLostAcknowledgements(t *testing.T) {
	f := newPortalOAuthFixture(t)
	f.mu.Lock()
	f.dropReply = true
	f.mu.Unlock()
	verify := f.cfg
	verify.Mode = platformsecrets.ModeVerify
	if id, err := EnsureOpenBaoPortalClient(t.Context(), verify, &f.store, f.prepare); err == nil || id != "" || f.creates.Load() != 0 {
		t.Fatal("verify mode authorized an installation")
	}
	if id, err := EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare); id != testPortalClientID || err != nil {
		t.Fatalf("lost write acknowledgements could not be reconciled: %v", err)
	}
	for _, cfg := range []OpenBaoPortalEnrollmentConfig{verify, f.cfg} {
		if id, err := EnsureOpenBaoPortalClient(t.Context(), cfg, &f.store, nil); id != testPortalClientID || err != nil {
			t.Fatalf("sealed receipt required bootstrap credentials: %v", err)
		}
	}
	f.mu.Lock()
	sealed, updates := f.marker.Immutable, f.updates
	f.mu.Unlock()
	if f.prepared.Load() != 1 || f.released.Load() != 1 || f.creates.Load() != 1 ||
		f.store.claims != 1 || f.store.writes != 1 || updates != 2 || !sealed {
		t.Fatal("expected one registration, one write per KV record, and one immutable public receipt")
	}
	f.store.credentials = platformsecrets.OAuthEnrollmentCredentials{}
	if id, err := EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare); err == nil || id != "" || f.creates.Load() != 1 {
		t.Fatal("a sealed public receipt with missing KV was treated as a new installation")
	}
}

func TestOpenBaoPortalEnrollmentRecoversPublicationWithoutKaname(t *testing.T) {
	f := newPortalOAuthFixture(t)
	f.mu.Lock()
	f.blockSeal = true
	f.mu.Unlock()
	f.store.dropWrite = true
	if id, err := EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare); !errors.Is(err, PortalEnrollmentReceiptPublish) || id != "" {
		t.Fatal("the failed seal did not report the publication phase")
	}
	verify := f.cfg
	verify.Mode = platformsecrets.ModeVerify
	if id, err := EnsureOpenBaoPortalClient(t.Context(), verify, &f.store, nil); !errors.Is(err, PortalEnrollmentReceiptVerify) || id != "" {
		t.Fatal("verify mode did not report the unsealed receipt")
	}
	f.mu.Lock()
	f.blockSeal = false
	f.mu.Unlock()
	if id, err := EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, nil); err != nil || id != testPortalClientID || f.creates.Load() != 1 || f.store.writes != 1 {
		t.Fatalf("restored Job could not seal a confirmed KV receipt: %v", err)
	}
}

func TestOpenBaoPortalEnrollmentReportsWhichClaimFailed(t *testing.T) {
	for _, test := range []struct {
		name      string
		phase     PortalEnrollmentPhase
		configure func(*portalOAuthFixture)
	}{
		{"ConfigMap claim", PortalEnrollmentConfigMapClaim, func(f *portalOAuthFixture) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.blockClaim = true
		}},
		{"OpenBao KV claim", PortalEnrollmentKVClaim, func(f *portalOAuthFixture) { f.store.dropClaim = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPortalOAuthFixture(t)
			test.configure(f)
			id, err := EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare)
			if id != "" || PortalEnrollmentPhaseOf(err) != test.phase || f.creates.Load() != 0 {
				t.Fatalf("claim failure did not stop before Create with the expected phase: %v", err)
			}
		})
	}
}

func TestOpenBaoPortalEnrollmentNeverReissuesARecordedKanameAttempt(t *testing.T) {
	const private = "synthetic bearer, client ID, socket path and response body"
	for _, test := range []struct {
		name    string
		outcome error
		phase   PortalEnrollmentPhase
	}{
		{"unclassified upstream error", nil, PortalEnrollmentCreateUnconfirmed},
		{"unknown outcome", kanameauthority.ErrInteractiveClientOutcomeUnknown, PortalEnrollmentCreateUnconfirmed},
		{"confirmed absence", kanameauthority.ErrInteractiveClientNotCreated, PortalEnrollmentCreateNotCreated},
		{"duplicate", kanameauthority.ErrInteractiveClientExists, PortalEnrollmentCreateConflict},
		{"unknown takes precedence over conflicting hints",
			errors.Join(kanameauthority.ErrInteractiveClientOutcomeUnknown, kanameauthority.ErrInteractiveClientNotCreated),
			PortalEnrollmentCreateUnconfirmed},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newPortalOAuthFixture(t)
			f.createError = errors.Join(errors.New(private), test.outcome)
			id, err := EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare)
			if id != "" || PortalEnrollmentPhaseOf(err) != test.phase || strings.Contains(err.Error(), private) ||
				f.store.writes != 0 {
				t.Fatal("failed Create did not report its safe outcome")
			}
			if test.phase == PortalEnrollmentCreateUnconfirmed && !strings.Contains(err.Error(), "Reconcile the recorded Kaname Create attempt") {
				t.Fatal("unknown Create outcome omitted reconciliation guidance")
			}

			f.createError = nil
			id, err = EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare)
			if id != "" || !errors.Is(err, PortalEnrollmentRecoveryCredentials) || f.creates.Load() != 1 {
				t.Fatal("an earlier attempt without credentials was reissued or did not report recovery")
			}
			f.mu.Lock()
			f.marker.Data = nil
			f.metadata.UID = "restored-marker-different-uid"
			f.mu.Unlock()
			id, err = EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare)
			if id != "" || !errors.Is(err, PortalEnrollmentClaimCheck) || f.creates.Load() != 1 {
				t.Fatal("a recreated public marker bypassed the existing KV claim")
			}
		})
	}
}

func TestOpenBaoPortalEnrollmentPreparesBeforeEitherClaim(t *testing.T) {
	for _, mode := range []string{"timeout", "identity refused", "no action", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f := newPortalOAuthFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			prepare := func(ctx context.Context, spec kanameauthority.InteractiveClientSpec) (kanameauthority.PreparedInteractiveCreate, func(), error) {
				create, release, _ := f.prepare(ctx, spec)
				switch mode {
				case "timeout":
					return nil, release, context.DeadlineExceeded
				case "identity refused":
					return nil, release, errors.New("private identity diagnostic")
				case "no action":
					return nil, release, nil
				default:
					cancel()
					return create, release, nil
				}
			}
			id, err := EnsureOpenBaoPortalClient(ctx, f.cfg, &f.store, prepare)
			if !errors.Is(err, PortalEnrollmentPrepare) || id != "" || strings.Contains(err.Error(), "private identity diagnostic") {
				t.Fatal("invalid preparation succeeded or exposed private diagnostics")
			}
			f.mu.Lock()
			pristine := f.updates == 0 && len(f.marker.Data) == 0 && !f.marker.Immutable
			f.mu.Unlock()
			if !pristine || f.prepared.Load() != 1 || f.released.Load() != 1 || f.creates.Load() != 0 ||
				f.store.claims != 0 || f.store.writes != 0 {
				t.Fatal("failed bootstrap left a claim, created a client or retained its actor")
			}
			id, err = EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, f.prepare)
			if err != nil || id != testPortalClientID || f.prepared.Load() != 2 || f.released.Load() != 2 ||
				f.creates.Load() != 1 || f.store.claims != 1 || f.store.writes != 1 {
				t.Fatalf("next Job attempt did not complete exactly one registration: %v", err)
			}
		})
	}
}

func TestOpenBaoPortalEnrollmentFencesTwoSimultaneousInstallers(t *testing.T) {
	f := newPortalOAuthFixture(t)
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	prepare := func(ctx context.Context, spec kanameauthority.InteractiveClientSpec) (kanameauthority.PreparedInteractiveCreate, func(), error) {
		entered <- struct{}{}
		<-release
		return f.prepare(ctx, spec)
	}
	results := make(chan string, 2)
	for range 2 {
		go func() {
			id, _ := EnsureOpenBaoPortalClient(t.Context(), f.cfg, &f.store, prepare)
			results <- id
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			close(release)
			t.Fatal("both installers must observe the pristine state before competing")
		}
	}
	close(release)
	first, second := <-results, <-results
	if first != testPortalClientID && second != testPortalClientID || f.creates.Load() != 1 ||
		f.store.claims != 1 || f.store.writes != 1 || f.prepared.Load() != 2 || f.released.Load() != 2 {
		t.Fatal("concurrent installers did not converge on one OAuth registration")
	}
}
