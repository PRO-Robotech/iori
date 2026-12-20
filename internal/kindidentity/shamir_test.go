// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOpenBaoPlatformInitializesAndPostStartRestores(t *testing.T) {
	for _, lostAcknowledgments := range []bool{false, true} {
		name := "normal acknowledgments"
		if lostAcknowledgments {
			name = "create and patch responses lost after commit"
		}
		t.Run(name, func(t *testing.T) {
			f, bao, api := newShamirFixture(t)
			f.mu.Lock()
			f.loseAcknowledgments = lostAcknowledgments
			f.mu.Unlock()
			plan, err := readBootstrapPlan(writeBaoPlan(t, fixtureBaoRequests()))
			if err != nil {
				t.Fatal("the fixture bootstrap plan was rejected")
			}
			if err := bao.restore(t.Context(), api); err != nil {
				t.Fatal(err)
			}
			f.checkEvents(t, nil)
			if err := runBaoStart(t, bao, api, plan); err != nil {
				f.checkError(t, err, "")
				t.Fatal("initial start failed")
			}
			want := []string{"create", "patch initializing", "read initializing", "init", "patch pending", "read pending", "unseal 1", "unseal 2", "unseal 3"}
			for _, request := range plan {
				want = append(want, "POST "+request.Path)
				switch request.Path {
				case "sys/auth/iori-kind":
					want = append(want, "GET sys/mounts/auth/iori-kind")
				case "sys/auth/iori-projection-cert":
					want = append(want, "GET sys/mounts/auth/iori-projection-cert")
				}
			}
			want = append(want, "revoke", "patch ready", "read ready")
			f.checkEvents(t, want)
			f.mu.Lock()
			bound := f.secret.Immutable && f.secret.Metadata.Annotations[shamirCluster] == f.storageCluster &&
				maps.EqualFunc(f.secret.Data, f.issued, bytes.Equal)
			f.sealed = true
			f.unsealedWith = 0
			f.events = nil
			f.mu.Unlock()
			if !bound {
				t.Fatal("the five original shares were not sealed to the actual storage identity")
			}
			prepare := func() (initialSetup, error) {
				t.Fatal("starting from persisted shares must not read application setup")
				return nil, nil
			}
			f.checkError(t, bao.start(t.Context(), api, prepare), "waiting for the local OpenBao restart hook")
			f.checkEvents(t, []string{"read ready"})
			if err := bao.restore(t.Context(), api); err != nil {
				t.Fatal(err)
			}
			if err := bao.start(t.Context(), api, prepare); err != nil {
				t.Fatal(err)
			}
			f.checkEvents(t, []string{"read ready", "read ready", "unseal 1", "unseal 2", "unseal 3", "read ready"})
		})
	}
}

func TestOpenBaoPostStartRefusesIncompleteForeignOrUnmatchedShares(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*shamirFixture)
		want   string
		events []string
	}{
		{"pending", func(f *shamirFixture) { f.secret.Metadata.Annotations[shamirPhase] = "pending" },
			"requires its original completed", []string{"read pending"}},
		{"missing share", func(f *shamirFixture) { delete(f.secret.Data, "share-5") },
			"requires its original completed", []string{"read ready"}},
		{"mutable share set", func(f *shamirFixture) { f.secret.Immutable = false },
			"requires its original completed", []string{"read ready"}},
		{"repeated share index", func(f *shamirFixture) { f.secret.Data["share-3"][32] = f.secret.Data["share-2"][32] },
			"requires its original completed", []string{"read ready"}},
		{"wrong owner", func(f *shamirFixture) { f.secret.Metadata.Labels[shamirOwnerLabel] = "foreign" },
			"unexpected owner, type or version", []string{"read ready"}},
		{"unknown format", func(f *shamirFixture) { f.secret.Metadata.Annotations[shamirVersion] = "2" },
			"unexpected owner, type or version", []string{"read ready"}},
		{"no resource version", func(f *shamirFixture) { f.secret.Metadata.ResourceVersion = "" },
			"unexpected owner, type or version", []string{"read ready"}},
		{"supplied share rejected by OpenBao", func(f *shamirFixture) { f.secret.Data["share-1"][0] ^= 1 },
			"OpenBao sys/unseal returned HTTP 400", []string{"read ready", "bad share"}},
		{"wrong storage binding", func(f *shamirFixture) { f.secret.Metadata.Annotations[shamirCluster] = "foreign-storage" },
			"belongs to different OpenBao storage", []string{"read ready", "unseal 1", "unseal 2", "unseal 3"}},
		{"shares already exist for uninitialized storage", func(f *shamirFixture) { f.initialized = false },
			"requires initialized storage", []string{"read ready"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, bao, api := newShamirFixture(t)
			f.mu.Lock()
			f.initialized = true
			f.hasSecret = true
			f.secret.Immutable = true
			f.secret.Data = cloneFixtureShares(f.issued)
			f.secret.Metadata.Annotations[shamirPhase] = "ready"
			f.secret.Metadata.Annotations[shamirAttempt] = "fixture-attempt"
			f.secret.Metadata.Annotations[shamirCluster] = f.storageCluster
			tc.change(f)
			f.mu.Unlock()
			f.checkError(t, bao.restore(t.Context(), api), tc.want)
			f.checkEvents(t, tc.events)
		})
	}
}

func TestOpenBaoPostStartDoesNotCreateAfterAnInvalidSecretRead(t *testing.T) {
	for _, tc := range []struct {
		name        string
		initialized bool
		status      int
		want        string
	}{
		{"initialized storage with no Secret", true, http.StatusNotFound, "original Shamir Secret, which is missing"},
		{"forbidden read on uninitialized storage", false, http.StatusForbidden, "rejected resource GET (HTTP 403)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, bao, api := newShamirFixture(t)
			f.mu.Lock()
			f.initialized = tc.initialized
			f.readStatus = tc.status
			f.mu.Unlock()
			f.checkError(t, runBaoStart(t, bao, api, fixtureBaoRequests()), tc.want)
			f.checkEvents(t, nil)
		})
	}
}

func TestOpenBaoPostStartValidatesTheFoundationBeforeFirstInit(t *testing.T) {
	f, bao, api := newShamirFixture(t)
	err := bao.start(t.Context(), api, func() (initialSetup, error) {
		return nil, errors.New("bootstrap plan unavailable")
	})
	f.checkError(t, err, "bootstrap plan unavailable")
	f.checkEvents(t, nil)
}

func TestOpenBaoPostStartLosesTheInitializationClaimToAnotherCaller(t *testing.T) {
	f, bao, api := newShamirFixture(t)
	f.mu.Lock()
	f.createCollision = true
	f.claimCollision = true
	f.mu.Unlock()
	f.checkError(t, runBaoStart(t, bao, api, fixtureBaoRequests()), "could not confirm exclusive OpenBao initialization")
	f.checkEvents(t, []string{"create", "read initializing"})
	f.checkError(t, runBaoStart(t, bao, api, fixtureBaoRequests()), "existing or claimed Shamir Secret")
	f.checkEvents(t, []string{"create", "read initializing", "read initializing"})
}

func TestOpenBaoPostStartDoesNotRepeatInitAfterALostResponse(t *testing.T) {
	f, bao, api := newShamirFixture(t)
	f.mu.Lock()
	f.loseInitResponse = true
	f.mu.Unlock()
	f.checkError(t, runBaoStart(t, bao, api, fixtureBaoRequests()), "OpenBao initialization could not be confirmed")
	f.checkEvents(t, []string{"create", "patch initializing", "read initializing", "init"})
	f.checkError(t, runBaoStart(t, bao, api, fixtureBaoRequests()), "requires its original completed Shamir Secret")
	f.checkEvents(t, []string{"create", "patch initializing", "read initializing", "init", "read initializing"})
}

func TestOpenBaoPostStartRejectsSecretReplacementAndContradictionAfterPatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*projectionSecret)
		want   string
	}{
		{"changed UID", func(s *projectionSecret) { s.Metadata.UID = "different-uid" }, "was replaced"},
		{"changed share", func(s *projectionSecret) { s.Data["share-1"][0] ^= 1 }, "contradictory Shamir Secret update"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, bao, api := newShamirFixture(t)
			f.mu.Lock()
			f.mutatePending = tc.change
			f.mu.Unlock()
			f.checkError(t, runBaoStart(t, bao, api, fixtureBaoRequests()), tc.want)
			f.checkEvents(t, []string{"create", "patch initializing", "read initializing", "init", "patch pending", "read pending"})
		})
	}
}

func TestOpenBaoPostStartRevokesRootAfterConfigurationFailure(t *testing.T) {
	f, bao, api := newShamirFixture(t)
	f.mu.Lock()
	f.failPath = "sys/mounts/iori-kv"
	f.mu.Unlock()
	f.checkError(t, runBaoStart(t, bao, api, fixtureBaoRequests()), "OpenBao sys/mounts/iori-kv returned HTTP 500")
	f.checkEvents(t, []string{"create", "patch initializing", "read initializing", "init", "patch pending", "read pending", "unseal 1", "unseal 2", "unseal 3", "POST sys/mounts/iori-kv", "revoke"})
	// A later start cannot claim the failed configuration or run it again.
	f.checkError(t, runBaoStart(t, bao, api, fixtureBaoRequests()), "requires its original completed")
	f.checkEvents(t, []string{"create", "patch initializing", "read initializing", "init", "patch pending", "read pending", "unseal 1", "unseal 2", "unseal 3", "POST sys/mounts/iori-kv", "revoke", "read pending"})
}

func TestOpenBaoPostStartRevokesRootWithCanceledConfigurationContext(t *testing.T) {
	f, bao, api := newShamirFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f.mu.Lock()
	f.failPath = "sys/mounts/iori-kv"
	f.cancelConfiguration = cancel
	f.mu.Unlock()
	f.checkError(t, bao.start(ctx, api, fixtureSetup(bao, fixtureBaoRequests())), "local OpenBao listener unavailable")
	f.checkEvents(t, []string{"create", "patch initializing", "read initializing", "init", "patch pending", "read pending", "unseal 1", "unseal 2", "unseal 3", "POST sys/mounts/iori-kv", "revoke"})
}

func runBaoStart(t *testing.T, bao baoClient, api *kubernetesAPI, plan []baoRequest) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return bao.start(ctx, api, fixtureSetup(bao, plan))
}

func fixtureSetup(bao baoClient, plan []baoRequest) func() (initialSetup, error) {
	return func() (initialSetup, error) {
		return func(ctx context.Context, token string) error { return bao.configure(ctx, plan, token) }, nil
	}
}

type shamirFixture struct {
	nativeStorage       *baoClient
	restoreCredential   string
	t                   *testing.T
	mu                  sync.Mutex
	secret              projectionSecret
	admission           map[string]map[string]any
	hasSecret           bool
	readStatus          int
	createCollision     bool
	claimCollision      bool
	loseInitResponse    bool
	issued              projectedFiles
	rootToken           string
	serviceToken        string
	storageCluster      string
	initialized         bool
	sealed              bool
	revoked             bool
	unsealedWith        int
	events              []string
	loseAcknowledgments bool
	mutatePending       func(*projectionSecret)
	failPath            string
	cancelConfiguration context.CancelFunc
}

func newShamirFixture(t *testing.T) (*shamirFixture, baoClient, *kubernetesAPI) {
	t.Helper()
	newToken := func() string {
		raw := make([]byte, 24)
		_, _ = rand.Read(raw)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	f := &shamirFixture{
		t: t, rootToken: newToken(), serviceToken: newToken(), storageCluster: "fixture-storage-cluster", sealed: true,
		secret: projectionSecret{
			APIVersion: "v1", Kind: "Secret", Type: "Opaque",
			Metadata: configMetadata{Name: "openbao-shamir", Namespace: "prt-openbao", UID: "fixture-secret-uid", ResourceVersion: "1",
				Labels:      map[string]string{"app.kubernetes.io/managed-by": "iori-openbao"},
				Annotations: map[string]string{"iori.pro-robotech.io/shamir-format": "1"}},
		},
		issued:    projectedFiles{},
		admission: shamirAdmissionFixture(t),
	}
	for i, name := range []string{"share-1", "share-2", "share-3", "share-4", "share-5"} {
		raw := make([]byte, 33)
		_, _ = rand.Read(raw[:32])
		raw[32] = byte(i + 1)
		f.issued[name] = raw
	}
	bao := httptest.NewTLSServer(http.HandlerFunc(f.handleBao))
	kube := httptest.NewTLSServer(http.HandlerFunc(f.handleKubernetes))
	t.Cleanup(bao.Close)
	t.Cleanup(kube.Close)
	origin, err := url.Parse(kube.URL)
	if err != nil {
		t.Fatal("invalid test Kubernetes origin")
	}
	return f, baoClient{origin: bao.URL, http: bao.Client()}, &kubernetesAPI{origin: *origin, client: kube.Client(), token: f.serviceToken}
}

func cloneFixtureShares(source projectedFiles) projectedFiles {
	cloned := make(projectedFiles, len(source))
	for name, data := range source {
		cloned[name] = bytes.Clone(data)
	}
	return cloned
}

func (f *shamirFixture) checkError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected postStart to reject the operation")
	}
	text := err.Error()
	for _, token := range []string{f.rootToken, f.serviceToken} {
		if strings.Contains(text, token) {
			t.Fatal("postStart error contains a credential")
		}
	}
	for _, raw := range f.issued {
		if strings.Contains(text, hex.EncodeToString(raw)) || strings.Contains(text, base64.StdEncoding.EncodeToString(raw)) {
			t.Fatal("postStart error contains a Shamir share")
		}
	}
	if !strings.Contains(text, want) {
		t.Fatalf("postStart error did not match %q", want)
	}
}

func (f *shamirFixture) checkEvents(t *testing.T, want []string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.events, want) {
		t.Fatalf("operation sequence: got %v, want %v", f.events, want)
	}
}

func (f *shamirFixture) handleKubernetes(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	credential := r.Header.Get("Authorization")
	readOnly := f.restoreCredential != "" && credential == "Bearer "+f.restoreCredential
	if (credential != "Bearer "+f.serviceToken && (!readOnly || r.Method != http.MethodGet || r.URL.Path != shamirPath)) || r.Header.Get("X-Vault-Token") != "" {
		f.t.Error("unexpected Kubernetes credential")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.Method == http.MethodGet && r.URL.RawQuery == "" && (r.URL.Path == shamirPolicyPath || r.URL.Path == shamirBindingPath) {
		if object := f.admission[r.URL.Path]; object != nil {
			writeShamirAdmissionFixture(w, http.StatusOK, object)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	if r.URL.Query().Get("dryRun") == "All" {
		requireShamirDryRun(f.t, r)
		writeShamirAdmissionFixture(w, http.StatusForbidden, shamirDenialFixture(shamirAdmissionDeny))
		return
	}
	if r.Method == http.MethodPatch && r.URL.RawQuery == "fieldManager="+shamirFieldManager {
		var request projectionSecret
		if r.URL.Path != shamirPath || r.Header.Get("Content-Type") != "application/apply-patch+yaml" ||
			f.initialized || json.NewDecoder(r.Body).Decode(&request) != nil ||
			request.Kind != "Secret" || request.APIVersion != "v1" || request.Type != "Opaque" ||
			request.Metadata.Name != shamirName || request.Metadata.Namespace != openBaoNamespace ||
			request.Metadata.UID != "" || request.Metadata.ResourceVersion != "" || request.Immutable || len(request.Data) != 0 ||
			!maps.Equal(request.Metadata.Labels, f.secret.Metadata.Labels) ||
			!maps.Equal(request.Metadata.Annotations, f.secret.Metadata.Annotations) {
			f.t.Error("invalid empty Shamir reservation")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.events = append(f.events, "create")
		f.hasSecret = true
		if f.createCollision {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if f.loseAcknowledgments {
			f.dropResponse(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(f.secret)
		return
	}
	if r.URL.Path != shamirPath || r.URL.RawQuery != "" {
		f.t.Error("unexpected Kubernetes destination")
		w.WriteHeader(http.StatusNotFound)
		return
	}
	phase := f.secret.Metadata.Annotations[shamirPhase]
	if r.Method == http.MethodGet {
		if f.readStatus != 0 {
			w.WriteHeader(f.readStatus)
			return
		}
		if !f.hasSecret {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if phase != "" {
			f.events = append(f.events, "read "+phase)
		}
		writeBaoFixtureJSON(w, f.secret)
		return
	}
	var patch struct {
		Metadata  configMetadata `json:"metadata"`
		Immutable *bool          `json:"immutable"`
		Data      projectedFiles `json:"data"`
	}
	if r.Method != http.MethodPatch || r.Header.Get("Content-Type") != "application/merge-patch+json" ||
		json.NewDecoder(r.Body).Decode(&patch) != nil || patch.Metadata.UID != f.secret.Metadata.UID ||
		patch.Metadata.ResourceVersion != f.secret.Metadata.ResourceVersion {
		f.t.Error("invalid Kubernetes compare-and-swap")
		w.WriteHeader(http.StatusConflict)
		return
	}
	newPhase := patch.Metadata.Annotations[shamirPhase]
	if f.nativeStorage != nil {
		status, err := f.nativeStorage.status(r.Context())
		if err != nil {
			f.t.Error("could not observe native OpenBao Shamir state")
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.initialized, f.sealed = status.Initialized, status.Sealed
		if newPhase == "pending" && validShares(patch.Data) {
			f.issued = patch.Data
		}
		if newPhase == "ready" {
			f.storageCluster, f.revoked = status.Cluster, true
		}
	}
	switch newPhase {
	case "initializing":
		if !f.hasSecret || f.initialized || phase != "" || patch.Immutable != nil || patch.Data != nil ||
			len(patch.Metadata.Annotations) != 2 || len(patch.Metadata.Annotations[shamirAttempt]) != 32 {
			f.t.Error("initialization must exclusively claim the empty reservation")
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.secret.Metadata.ResourceVersion = "2"
		if f.claimCollision {
			f.secret.Metadata.Annotations[shamirPhase] = "initializing"
			f.secret.Metadata.Annotations[shamirAttempt] = "competing-attempt"
			w.WriteHeader(http.StatusConflict)
			return
		}
	case "pending":
		if !f.initialized || !f.sealed || phase != "initializing" || f.secret.Immutable || patch.Immutable == nil || !*patch.Immutable ||
			!maps.EqualFunc(patch.Data, f.issued, bytes.Equal) || patch.Metadata.Annotations[shamirCluster] != "" {
			f.t.Error("the pending write must seal the exact shares before unseal")
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.secret.Immutable, f.secret.Data, f.secret.Metadata.ResourceVersion = true, patch.Data, "3"
	case "ready":
		if phase != "pending" || f.sealed || !f.revoked || patch.Immutable != nil || patch.Data != nil ||
			patch.Metadata.Annotations[shamirCluster] != f.storageCluster {
			f.t.Error("the ready write must bind the storage identity after root revocation")
			w.WriteHeader(http.StatusConflict)
			return
		}
		f.secret.Metadata.ResourceVersion = "4"
	default:
		f.t.Error("unexpected phase update")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	maps.Copy(f.secret.Metadata.Annotations, patch.Metadata.Annotations)
	f.events = append(f.events, "patch "+newPhase)
	if newPhase == "pending" && f.mutatePending != nil {
		f.mutatePending(&f.secret)
	}
	if f.loseAcknowledgments {
		f.dropResponse(w)
		return
	}
	writeBaoFixtureJSON(w, f.secret)
}

func (f *shamirFixture) dropResponse(w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		f.t.Error("could not simulate a lost commit response")
		return
	}
	_ = conn.Close()
}

func (f *shamirFixture) handleBao(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	token := r.Header.Get("X-Vault-Token")
	if path == r.URL.Path || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "" {
		f.t.Error("unexpected OpenBao destination or credential")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch path {
	case "sys/seal-status":
		if r.Method != http.MethodGet || token != "" {
			f.t.Error("seal status must be read without credentials")
		}
		status := baoStatus{Type: "shamir", Initialized: f.initialized, Sealed: f.sealed, Threshold: 3, Shares: 5}
		if !f.sealed {
			status.Cluster = f.storageCluster
		}
		writeBaoFixtureJSON(w, status)
	case "sys/init":
		var input map[string]int
		if r.Method != http.MethodPut || token != "" || f.initialized || !f.hasSecret ||
			f.secret.Metadata.Annotations[shamirPhase] != "initializing" || json.NewDecoder(r.Body).Decode(&input) != nil ||
			len(input) != 2 || input["secret_shares"] != 5 || input["secret_threshold"] != 3 {
			f.t.Error("unexpected or repeated Shamir initialization")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.initialized = true
		f.events = append(f.events, "init")
		if f.loseInitResponse {
			f.dropResponse(w)
			return
		}
		writeBaoFixtureJSON(w, map[string]any{"root_token": f.rootToken, "keys_base64": [][]byte{
			f.issued["share-1"], f.issued["share-2"], f.issued["share-3"], f.issued["share-4"], f.issued["share-5"],
		}})
	case "sys/unseal":
		var input map[string]string
		if r.Method != http.MethodPut || token != "" || !f.sealed || !f.secret.Immutable ||
			json.NewDecoder(r.Body).Decode(&input) != nil || len(input) != 1 {
			f.t.Error("unseal must occur after shares are persisted")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		index := strconv.Itoa(f.unsealedWith + 1)
		name := "share-" + index
		if input["key"] != hex.EncodeToString(f.issued[name]) {
			f.events = append(f.events, "bad share")
			f.rejectWithSensitiveBody(w, http.StatusBadRequest)
			return
		}
		f.events = append(f.events, "unseal "+index)
		f.unsealedWith++
		f.sealed = f.unsealedWith < 3
		w.WriteHeader(http.StatusNoContent)
	case "auth/token/revoke-self":
		if r.Method != http.MethodPost || token != f.rootToken || f.revoked || f.sealed {
			f.t.Error("unexpected root token revocation")
		}
		f.revoked = true
		f.events = append(f.events, "revoke")
		w.WriteHeader(http.StatusNoContent)
	default:
		if f.sealed || f.revoked || token != f.rootToken {
			f.t.Error("unexpected privileged configuration request")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		isWrite := slices.ContainsFunc(fixtureBaoRequests(), func(step baoRequest) bool { return step.Path == path })
		isRead := path == "sys/mounts/auth/iori-kind" || path == "sys/mounts/auth/iori-projection-cert"
		if !(isWrite && r.Method == http.MethodPost || isRead && r.Method == http.MethodGet) {
			f.t.Error("unexpected OpenBao configuration path or method")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.events = append(f.events, r.Method+" "+path)
		if path == f.failPath {
			if f.cancelConfiguration != nil {
				// HTTP/1 observes a disconnected client only after the request
				// body has been consumed and the server can read again.
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					f.t.Error("cannot consume configuration request body")
					return
				}
				f.cancelConfiguration()
				select {
				case <-r.Context().Done():
				case <-time.After(time.Second):
					f.t.Error("OpenBao fixture request did not observe cancellation")
				}
				return
			}
			f.rejectWithSensitiveBody(w, http.StatusInternalServerError)
			return
		}
		answerBaoConfiguration(w, path)
	}
}

func (f *shamirFixture) rejectWithSensitiveBody(w http.ResponseWriter, status int) {
	w.WriteHeader(status)
	_, _ = w.Write([]byte(f.rootToken + " " + f.serviceToken + " " + hex.EncodeToString(f.issued["share-1"]) +
		" " + base64.StdEncoding.EncodeToString(f.issued["share-2"])))
}

func writeBaoFixtureJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}
