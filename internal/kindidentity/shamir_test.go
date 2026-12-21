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
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	fixtureStorageCluster = "d0745a11-6048-4c00-8286-13af0820310d"
	fixtureForeignCluster = "21f6d3cc-1124-4ea2-acf8-414d2e9ed540"
	fixtureShamirUID      = "fd774c67-36c3-4e2d-ba81-39f08a12070b"
	fixtureForeignUID     = "f6aec94f-740f-4e0b-a882-cd5cde49ed90"
	fixtureUnsealState    = "openbao-unseal-state"
	fixtureEscrowPin      = "iori.pro-robotech.io/shamir-secret-uid"
	fixtureUnsealPath     = "/api/v1/namespaces/prt-openbao/configmaps/" + fixtureUnsealState
	fixtureZeroUUID       = "00000000-0000-0000-0000-000000000000"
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
			if err := bao.restore(t.Context(), t.TempDir()); err != nil {
				t.Fatal(err)
			}
			f.checkEvents(t, nil)
			f.checkUnsealState(t, nil, false)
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
			f.checkUnsealState(t, []string{"GET", "PATCH", "GET"}, true)
			f.mu.Lock()
			bound := f.secret.Immutable && f.secret.Metadata.Annotations[shamirCluster] == f.storageCluster &&
				maps.EqualFunc(f.secret.Data, f.issued, bytes.Equal)
			f.sealed = true
			f.unsealedWith = 0
			f.events = nil
			f.unsealStateEvents = nil
			f.mu.Unlock()
			if !bound {
				t.Fatal("the five original shares were not sealed to the actual storage identity")
			}
			prepare := unusedBootstrap(t)
			f.checkError(t, bao.start(t.Context(), api, prepare), "waiting for the local OpenBao restart hook")
			f.checkEvents(t, []string{"read ready"})
			f.checkUnsealState(t, []string{"GET"}, true)
			kubernetesRequests := f.kubernetesRequestCount()
			projection := writeShamirProjection(t, fixtureShamirProjection(f.storageCluster, f.issued))
			if err := bao.restore(t.Context(), projection); err != nil {
				t.Fatal(err)
			}
			f.checkEvents(t, []string{"read ready", "unseal 1", "unseal 2", "unseal 3"})
			f.checkUnsealState(t, []string{"GET"}, true)
			if f.kubernetesRequestCount() != kubernetesRequests {
				t.Fatal("the local restart hook contacted Kubernetes")
			}
			if err := bao.start(t.Context(), api, prepare); err != nil {
				t.Fatal(err)
			}
			f.checkEvents(t, []string{"read ready", "unseal 1", "unseal 2", "unseal 3", "read ready"})
			f.checkUnsealState(t, []string{"GET", "GET"}, true)
		})
	}
}

func TestOpenBaoControllerRefusesIncompleteForeignOrUnmatchedShares(t *testing.T) {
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
		{"extra share", func(f *shamirFixture) { f.secret.Data["share-6"] = make([]byte, 33) },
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
		{"invalid escrow UID", func(f *shamirFixture) { f.secret.Metadata.UID = "not-a-uuid" },
			"cannot publish an incomplete OpenBao storage identity", []string{"read ready"}},
		{"noncanonical escrow UID", func(f *shamirFixture) { f.secret.Metadata.UID = strings.ToUpper(fixtureShamirUID) },
			"cannot publish an incomplete OpenBao storage identity", []string{"read ready"}},
		{"zero escrow UID", func(f *shamirFixture) { f.secret.Metadata.UID = fixtureZeroUUID },
			"cannot publish an incomplete OpenBao storage identity", []string{"read ready"}},
		{"invalid storage identity", func(f *shamirFixture) { f.secret.Metadata.Annotations[shamirCluster] = "not-a-uuid" },
			"cannot publish an incomplete OpenBao storage identity", []string{"read ready"}},
		{"noncanonical storage identity", func(f *shamirFixture) {
			f.secret.Metadata.Annotations[shamirCluster] = strings.ToUpper(fixtureStorageCluster)
		},
			"cannot publish an incomplete OpenBao storage identity", []string{"read ready"}},
		{"zero storage identity", func(f *shamirFixture) { f.secret.Metadata.Annotations[shamirCluster] = fixtureZeroUUID },
			"cannot publish an incomplete OpenBao storage identity", []string{"read ready"}},
		{"wrong storage binding", func(f *shamirFixture) {
			f.sealed = false
			f.secret.Metadata.Annotations[shamirCluster] = fixtureForeignCluster
		}, "belongs to different OpenBao storage", []string{"read ready"}},
		{"shares already exist for uninitialized storage", func(f *shamirFixture) { f.initialized = false },
			"requires initialized storage", []string{"read ready"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, bao, api := newShamirFixture(t)
			f.mu.Lock()
			f.setReadyEscrow()
			tc.change(f)
			f.mu.Unlock()
			f.checkError(t, bao.start(t.Context(), api, unusedBootstrap(t)), tc.want)
			f.checkEvents(t, tc.events)
			f.checkUnsealState(t, nil, false)
		})
	}
}

func TestOpenBaoPostStartSkipsPendingProjectionWithoutClusterIdentity(t *testing.T) {
	f, bao, _ := newShamirFixture(t)
	f.mu.Lock()
	f.initialized, f.hasSecret, f.secret.Immutable = true, true, true
	f.secret.Metadata.Annotations[shamirPhase] = "pending"
	f.secret.Data = cloneFixtureShares(f.issued)
	f.mu.Unlock()

	files := fixtureShamirProjection(f.storageCluster, f.issued)
	delete(files, "cluster-id")
	if err := bao.restore(t.Context(), writeShamirProjection(t, files)); err != nil {
		t.Fatal(err)
	}
	f.checkEvents(t, nil)
	f.checkUnsealState(t, nil, false)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.baoStatusReads != 0 || f.kubernetesRequests != 0 {
		t.Fatal("the hook accessed a listener without a projected cluster identity")
	}
}

func TestOpenBaoPostStartRefusesInvalidProjectedIdentityOrShares(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*shamirFixture, projectedFiles)
		want   string
		events []string
	}{
		{"empty identity", func(_ *shamirFixture, files projectedFiles) { files["cluster-id"] = nil },
			"invalid projected OpenBao cluster identity", nil},
		{"malformed identity", func(_ *shamirFixture, files projectedFiles) { files["cluster-id"] = []byte("not-a-uuid") },
			"invalid projected OpenBao cluster identity", nil},
		{"noncanonical identity", func(_ *shamirFixture, files projectedFiles) {
			files["cluster-id"] = []byte(strings.ToUpper(fixtureStorageCluster))
		}, "invalid projected OpenBao cluster identity", nil},
		{"zero identity", func(_ *shamirFixture, files projectedFiles) { files["cluster-id"] = []byte(fixtureZeroUUID) },
			"invalid projected OpenBao cluster identity", nil},
		{"missing share", func(f *shamirFixture, files projectedFiles) {
			delete(files, "share-2")
			files["share-4"] = f.issued["share-4"]
		}, "expected three distinct projected Shamir shares", nil},
		{"short share", func(_ *shamirFixture, files projectedFiles) { files["share-1"] = files["share-1"][:32] },
			"expected three distinct projected Shamir shares", nil},
		{"long share", func(_ *shamirFixture, files projectedFiles) { files["share-1"] = append(files["share-1"], 0) },
			"expected three distinct projected Shamir shares", nil},
		{"repeated share index", func(_ *shamirFixture, files projectedFiles) { files["share-3"][32] = files["share-2"][32] },
			"expected three distinct projected Shamir shares", nil},
		{"supplied share rejected by OpenBao", func(_ *shamirFixture, files projectedFiles) { files["share-1"][0] ^= 1 },
			"OpenBao sys/unseal returned HTTP 400", []string{"bad share"}},
		{"unseal cannot fall back to extra files", func(f *shamirFixture, files projectedFiles) {
			f.staySealed = true
			files["share-4"], files["share-5"] = f.issued["share-4"], f.issued["share-5"]
		}, "could not confirm OpenBao unseal", []string{"unseal 1", "unseal 2", "unseal 3"}},
		{"wrong storage identity", func(_ *shamirFixture, files projectedFiles) { files["cluster-id"] = []byte(fixtureForeignCluster) },
			"Shamir Secret belongs to different OpenBao storage", []string{"unseal 1", "unseal 2", "unseal 3"}},
		{"wrong identity when already unsealed", func(f *shamirFixture, files projectedFiles) {
			f.sealed = false
			files["cluster-id"] = []byte(fixtureForeignCluster)
		}, "Shamir Secret belongs to different OpenBao storage", nil},
		{"projected shares for uninitialized storage", func(f *shamirFixture, _ projectedFiles) { f.initialized = false },
			"the existing Shamir Secret requires initialized storage", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, bao, _ := newShamirFixture(t)
			f.mu.Lock()
			f.setReadyEscrow()
			files := fixtureShamirProjection(f.storageCluster, f.issued)
			tc.change(f, files)
			f.mu.Unlock()
			f.checkError(t, bao.restore(t.Context(), writeShamirProjection(t, files)), tc.want)
			f.checkEvents(t, tc.events)
			f.checkUnsealState(t, nil, false)
			if f.kubernetesRequestCount() != 0 {
				t.Fatal("the local restart hook contacted Kubernetes")
			}
		})
	}
}

func TestOpenBaoControllerPublishesReadyEscrowBeforeWaitingForRestartHook(t *testing.T) {
	f, bao, api := newShamirFixture(t)
	f.mu.Lock()
	f.setReadyEscrow()
	f.loseUnsealStateResponse = true
	f.mu.Unlock()

	prepare := unusedBootstrap(t)
	f.checkError(t, bao.start(t.Context(), api, prepare), "waiting for the local OpenBao restart hook")
	f.checkEvents(t, []string{"read ready"})
	f.checkUnsealState(t, []string{"GET", "PATCH", "GET"}, true)
	f.checkError(t, bao.start(t.Context(), api, prepare), "waiting for the local OpenBao restart hook")
	f.checkEvents(t, []string{"read ready", "read ready"})
	f.checkUnsealState(t, []string{"GET", "PATCH", "GET", "GET"}, true)
}

func TestOpenBaoControllerRejectsUnsealStateConflict(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*shamirFixture)
		want   string
		events []string
	}{
		{"missing Helm reservation", func(f *shamirFixture) { f.unsealStateReadStatus = http.StatusNotFound },
			"resource was not found", []string{"GET"}},
		{"wrong Helm owner", func(f *shamirFixture) { f.unsealState.Metadata.Annotations["meta.helm.sh/release-name"] = "foreign" },
			"unexpected owner or type", []string{"GET"}},
		{"conflicting storage binding", func(f *shamirFixture) {
			f.unsealState.Immutable = true
			f.unsealState.Data = map[string]string{"cluster-id": fixtureForeignCluster}
			f.unsealState.Metadata.Annotations[fixtureEscrowPin] = fixtureShamirUID
		}, "already contains a different publication", []string{"GET"}},
		{"conflicting escrow UID", func(f *shamirFixture) {
			f.unsealState.Immutable = true
			f.unsealState.Data = map[string]string{"cluster-id": f.storageCluster}
			f.unsealState.Metadata.Annotations[fixtureEscrowPin] = fixtureForeignUID
		}, "already contains a different publication", []string{"GET"}},
		{"rejected compare and swap", func(f *shamirFixture) { f.unsealStatePatchConflict = true },
			"could not confirm the OpenBao public CA publication", []string{"GET", "PATCH", "GET"}},
		{"ConfigMap replaced after PATCH", func(f *shamirFixture) {
			f.mutateUnsealState = func(cm *publishedConfigMap) { cm.Metadata.UID = fixtureForeignUID }
		}, "could not confirm the OpenBao public CA publication", []string{"GET", "PATCH", "GET"}},
		{"escrow UID changed after PATCH", func(f *shamirFixture) {
			f.mutateUnsealState = func(cm *publishedConfigMap) { cm.Metadata.Annotations[fixtureEscrowPin] = fixtureForeignUID }
		}, "could not confirm the OpenBao public CA publication", []string{"GET", "PATCH", "GET"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, bao, api := newShamirFixture(t)
			f.mu.Lock()
			f.setReadyEscrow()
			tc.change(f)
			f.mu.Unlock()

			f.checkError(t, bao.start(t.Context(), api, unusedBootstrap(t)), tc.want)
			f.checkEvents(t, []string{"read ready"})
			f.checkUnsealStateEvents(t, tc.events)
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
		{"changed UID", func(s *projectionSecret) { s.Metadata.UID = fixtureForeignUID }, "was replaced"},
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
	f.checkUnsealState(t, nil, false)
	// A later start cannot claim the failed configuration or run it again.
	f.checkError(t, runBaoStart(t, bao, api, fixtureBaoRequests()), "requires its original completed")
	f.checkEvents(t, []string{"create", "patch initializing", "read initializing", "init", "patch pending", "read pending", "unseal 1", "unseal 2", "unseal 3", "POST sys/mounts/iori-kv", "revoke", "read pending"})
	f.checkUnsealState(t, nil, false)
}

func TestOpenBaoPostStartLeavesPendingSharesWhenRevokeFails(t *testing.T) {
	f, bao, api := newShamirFixture(t)
	f.mu.Lock()
	f.failRevoke = true
	f.mu.Unlock()
	prepare := func() (initialSetup, error) {
		return func(context.Context, string) error { return nil }, nil
	}

	f.checkError(t, bao.start(t.Context(), api, prepare), "OpenBao auth/token/revoke-self returned HTTP 500")
	f.checkEvents(t, []string{"create", "patch initializing", "read initializing", "init", "patch pending", "read pending", "unseal 1", "unseal 2", "unseal 3", "revoke"})
	f.checkUnsealState(t, nil, false)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secret.Metadata.Annotations[shamirPhase] != "pending" || f.secret.Metadata.Annotations[shamirCluster] != "" {
		t.Fatal("a failed revocation advanced the pending Shamir escrow")
	}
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
	f.checkUnsealState(t, nil, false)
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

func unusedBootstrap(t *testing.T) func() (initialSetup, error) {
	t.Helper()
	return func() (initialSetup, error) {
		t.Fatal("starting from persisted shares must not read application setup")
		return nil, nil
	}
}

func fixtureShamirProjection(cluster string, escrow projectedFiles) projectedFiles {
	return projectedFiles{
		"cluster-id": []byte(cluster),
		"share-1":    bytes.Clone(escrow["share-1"]),
		"share-2":    bytes.Clone(escrow["share-2"]),
		"share-3":    bytes.Clone(escrow["share-3"]),
	}
}

func writeShamirProjection(t *testing.T, files projectedFiles) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

type shamirFixture struct {
	nativeStorage            *baoClient
	t                        *testing.T
	mu                       sync.Mutex
	secret                   projectionSecret
	unsealState              publishedConfigMap
	unsealStateEvents        []string
	unsealStateReadStatus    int
	unsealStatePatchConflict bool
	loseUnsealStateResponse  bool
	mutateUnsealState        func(*publishedConfigMap)
	kubernetesRequests       int
	baoStatusReads           int
	admission                map[string]map[string]any
	hasSecret                bool
	readStatus               int
	createCollision          bool
	claimCollision           bool
	loseInitResponse         bool
	issued                   projectedFiles
	rootToken                string
	serviceToken             string
	storageCluster           string
	initialized              bool
	sealed                   bool
	revoked                  bool
	failRevoke               bool
	staySealed               bool
	unsealedWith             int
	events                   []string
	loseAcknowledgments      bool
	mutatePending            func(*projectionSecret)
	failPath                 string
	cancelConfiguration      context.CancelFunc
}

func newShamirFixture(t *testing.T) (*shamirFixture, baoClient, *kubernetesAPI) {
	t.Helper()
	newToken := func() string {
		raw := make([]byte, 24)
		_, _ = rand.Read(raw)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	f := &shamirFixture{
		t: t, rootToken: newToken(), serviceToken: newToken(), storageCluster: fixtureStorageCluster, sealed: true,
		secret: projectionSecret{
			APIVersion: "v1", Kind: "Secret", Type: "Opaque",
			Metadata: configMetadata{Name: "openbao-shamir", Namespace: "prt-openbao", UID: fixtureShamirUID, ResourceVersion: "1",
				Labels:      map[string]string{"app.kubernetes.io/managed-by": "iori-openbao"},
				Annotations: map[string]string{"iori.pro-robotech.io/shamir-format": "1"}},
		},
		unsealState: publishedConfigMap{
			APIVersion: "v1", Kind: "ConfigMap",
			Metadata: configMetadata{Name: fixtureUnsealState, Namespace: "prt-openbao",
				UID: "e1ab96d7-7a79-428a-83b9-be71b7859caa", ResourceVersion: "1",
				Labels: map[string]string{"app.kubernetes.io/managed-by": "Helm"},
				Annotations: map[string]string{
					"meta.helm.sh/release-name":      "openbao",
					"meta.helm.sh/release-namespace": "prt-openbao",
				}},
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

func (f *shamirFixture) setReadyEscrow() {
	f.initialized, f.hasSecret, f.revoked = true, true, true
	f.secret.Immutable = true
	f.secret.Data = cloneFixtureShares(f.issued)
	f.secret.Metadata.Annotations[shamirPhase] = "ready"
	f.secret.Metadata.Annotations[shamirAttempt] = "fixture-attempt"
	f.secret.Metadata.Annotations[shamirCluster] = f.storageCluster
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
		t.Fatal("expected the OpenBao operation to fail")
	}
	text := err.Error()
	for _, token := range []string{f.rootToken, f.serviceToken} {
		if strings.Contains(text, token) {
			t.Fatal("OpenBao error contains a credential")
		}
	}
	for _, raw := range f.issued {
		if strings.Contains(text, hex.EncodeToString(raw)) || strings.Contains(text, base64.StdEncoding.EncodeToString(raw)) {
			t.Fatal("OpenBao error contains a Shamir share")
		}
	}
	if !strings.Contains(text, want) {
		t.Fatalf("OpenBao error did not match %q", want)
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

func (f *shamirFixture) kubernetesRequestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.kubernetesRequests
}

func (f *shamirFixture) checkUnsealStateEvents(t *testing.T, want []string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.unsealStateEvents, want) {
		t.Fatalf("unseal state ConfigMap operations: got %v, want %v", f.unsealStateEvents, want)
	}
}

func (f *shamirFixture) checkUnsealState(t *testing.T, events []string, published bool) {
	t.Helper()
	f.checkUnsealStateEvents(t, events)
	f.mu.Lock()
	defer f.mu.Unlock()
	cm := f.unsealState
	if published {
		if !cm.Immutable || !maps.Equal(cm.Data, map[string]string{"cluster-id": f.storageCluster}) ||
			cm.Metadata.Annotations[fixtureEscrowPin] != f.secret.Metadata.UID {
			t.Fatal("the immutable unseal state was not bound to the escrow UID and OpenBao cluster")
		}
	} else if cm.Immutable || len(cm.Data) != 0 || cm.Metadata.Annotations[fixtureEscrowPin] != "" {
		t.Fatal("unseal state was published before the OpenBao escrow was ready")
	}
}

func (f *shamirFixture) handleUnsealState(w http.ResponseWriter, r *http.Request) {
	f.unsealStateEvents = append(f.unsealStateEvents, r.Method)
	cm := &f.unsealState
	if r.Method == http.MethodGet && r.URL.RawQuery == "" {
		if f.unsealStateReadStatus != 0 {
			w.WriteHeader(f.unsealStateReadStatus)
			return
		}
		writeBaoFixtureJSON(w, cm)
		return
	}

	var patch struct {
		Metadata struct {
			UID             string            `json:"uid"`
			ResourceVersion string            `json:"resourceVersion"`
			Annotations     map[string]string `json:"annotations"`
		} `json:"metadata"`
		Immutable bool              `json:"immutable"`
		Data      map[string]string `json:"data"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if r.Method != http.MethodPatch || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/merge-patch+json" ||
		decoder.Decode(&patch) != nil || patch.Metadata.UID != cm.Metadata.UID || patch.Metadata.ResourceVersion != cm.Metadata.ResourceVersion ||
		cm.Immutable || len(cm.Data) != 0 || !patch.Immutable ||
		!maps.Equal(patch.Data, map[string]string{"cluster-id": f.storageCluster}) ||
		!maps.Equal(patch.Metadata.Annotations, map[string]string{fixtureEscrowPin: f.secret.Metadata.UID}) ||
		f.secret.Metadata.Annotations[shamirPhase] != "ready" || !f.revoked || len(f.events) == 0 || f.events[len(f.events)-1] != "read ready" {
		f.t.Error("invalid or premature unseal state ConfigMap patch")
		w.WriteHeader(http.StatusConflict)
		return
	}
	if f.unsealStatePatchConflict {
		w.WriteHeader(http.StatusConflict)
		return
	}
	cm.Immutable, cm.Data, cm.Metadata.ResourceVersion = true, patch.Data, "2"
	maps.Copy(cm.Metadata.Annotations, patch.Metadata.Annotations)
	if f.mutateUnsealState != nil {
		f.mutateUnsealState(cm)
	}
	if f.loseAcknowledgments || f.loseUnsealStateResponse {
		f.dropResponse(w)
		return
	}
	writeBaoFixtureJSON(w, cm)
}

func (f *shamirFixture) handleKubernetes(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kubernetesRequests++
	if r.Header.Get("Authorization") != "Bearer "+f.serviceToken || r.Header.Get("X-Vault-Token") != "" {
		f.t.Error("unexpected Kubernetes credential")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if r.URL.Path == fixtureUnsealPath {
		f.handleUnsealState(w, r)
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
		f.baoStatusReads++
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
		f.sealed = f.staySealed || f.unsealedWith < 3
		w.WriteHeader(http.StatusNoContent)
	case "auth/token/revoke-self":
		if r.Method != http.MethodPost || token != f.rootToken || f.revoked || f.sealed {
			f.t.Error("unexpected root token revocation")
		}
		f.events = append(f.events, "revoke")
		if f.failRevoke {
			f.rejectWithSensitiveBody(w, http.StatusInternalServerError)
			return
		}
		f.revoked = true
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
