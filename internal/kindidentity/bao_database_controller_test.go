// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kindidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/store"
)

func TestBaoDatabaseControllerUsesOnlyResolvedWork(t *testing.T) {
	work := newBaoDatabaseControllerTestWork()
	key := work.PublicationKeys[0]
	var confirmed, resolved, executed int
	var confirmErr error
	run := func(candidate *BaoDatabaseControllerWork, desired DatabaseEnrollmentDesired, resolveErr error) error {
		return reconcileBaoDatabaseControllerWork(t.Context(), work.Scope.InstallationID,
			func(context.Context) (*BaoDatabaseControllerWork, error) { return candidate, nil },
			func(_ context.Context, scope dborderowner.Scope, generation string) (DatabaseEnrollmentConfirmation, error) {
				confirmed++
				now := time.Now()
				return DatabaseEnrollmentConfirmation{Scope: scope, EnrollmentGeneration: generation, AssignmentID: "target",
					AssignmentGeneration: 1, AssignmentRevision: 1, WALGeneration: 1, ObservedAt: now, ValidUntil: now.Add(time.Second)}, confirmErr
			},
			func(_ context.Context, fact DatabaseEnrollmentConfirmation) (DatabaseEnrollmentDesired, error) {
				resolved++
				if fact.Scope != candidate.Scope || fact.EnrollmentGeneration != candidate.EnrollmentGeneration || fact.WALGeneration != 1 {
					t.Fatal("resolver received a different scope or generation")
				}
				return desired, resolveErr
			},
			func(_ context.Context, fact DatabaseEnrollmentConfirmation, got DatabaseEnrollmentDesired, keys []dborderowner.Key) error {
				executed++
				if got != desired || fact.Scope != desired.Scope || !slices.Equal(keys, candidate.PublicationKeys) {
					t.Fatal("executor received different work")
				}
				return nil
			})
	}
	desired := DatabaseEnrollmentDesired{Scope: work.Scope, Generation: work.EnrollmentGeneration}
	if err := run(nil, desired, nil); err != nil || confirmed != 0 || resolved != 0 || executed != 0 {
		t.Fatalf("idle directory enabled work: %v", err)
	}
	foreign := key
	foreign.Scope.Address.ProjectID = "foreign"
	for _, keys := range [][]dborderowner.Key{{foreign}, {key, key}} {
		bad := work
		bad.PublicationKeys = keys
		if err := run(&bad, desired, nil); !errors.Is(err, dborderowner.ErrDenied) || confirmed != 0 || resolved != 0 || executed != 0 {
			t.Fatalf("invalid keys reached the plan or executor: %v", err)
		}
	}
	confirmErr = dborderowner.ErrDenied
	if err := run(&work, desired, nil); err == nil || confirmed != 1 || resolved != 0 || executed != 0 {
		t.Fatalf("unconfirmed candidate reached the resolver or executor: %v", err)
	}
	confirmErr = nil
	wrongGeneration := desired
	wrongGeneration.Generation = kindPKITestID(20)
	if err := run(&work, wrongGeneration, nil); err == nil || resolved != 1 || executed != 0 {
		t.Fatalf("different enrollment generation reached the executor: %v", err)
	}
	if err := run(&work, desired, dborderowner.ErrDenied); err == nil || resolved != 2 || executed != 0 {
		t.Fatalf("missing plan reached the executor: %v", err)
	}
	if err := run(&work, desired, nil); err != nil || resolved != 3 || executed != 1 {
		t.Fatalf("approved work was not executed: %v", err)
	}
	work.Scope.Address.ProjectID = "another"
	work.PublicationKeys = nil
	desired.Scope = work.Scope
	if err := run(&work, desired, nil); err != nil || executed != 2 {
		t.Fatalf("second scope without an order could not enroll: %v", err)
	}
}

func TestBaoDatabaseControllerDirectoryWire(t *testing.T) {
	work := newBaoDatabaseControllerTestWork()
	request := BaoDatabaseControllerWorkRequest{Version: DatabaseEnrollmentDirectoryVersion, Nonce: kindPKITestID(10),
		Audience: DatabaseEnrollmentDirectoryAudience, InstallationID: work.Scope.InstallationID}
	response := BaoDatabaseControllerWorkResponse{Request: request, Work: &work}
	raw, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	var decoded BaoDatabaseControllerWorkResponse
	if !DecodeBaoDatabaseControllerPacket(raw, &decoded) || !decoded.Valid(request) {
		t.Fatal("exact directory reply did not round trip")
	}
	bad := bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":2,"version":2`), 1)
	if DecodeBaoDatabaseControllerPacket(bad, &decoded) {
		t.Fatal("accepted duplicate request property")
	}
	other := request
	other.Nonce = kindPKITestID(11)
	if response.Valid(other) {
		t.Fatal("accepted replay of a different request")
	}
	started := time.Now()
	confirmRequest := BaoDatabaseEnrollmentConfirmationRequest{Version: request.Version, Nonce: request.Nonce,
		Audience: request.Audience, Scope: work.Scope, Generation: work.EnrollmentGeneration}
	confirmation := DatabaseEnrollmentConfirmation{Scope: work.Scope, EnrollmentGeneration: work.EnrollmentGeneration,
		AssignmentID: "target", AssignmentGeneration: 1, AssignmentRevision: 2, WALGeneration: 3,
		ObservedAt: started.Add(time.Millisecond), ValidUntil: started.Add(time.Second)}
	confirmed := BaoDatabaseEnrollmentConfirmationResponse{Request: confirmRequest, Confirmation: confirmation}
	now := started.Add(2 * time.Millisecond)
	if !confirmed.Valid(confirmRequest, started, now) {
		t.Fatal("current assignment was rejected before publication")
	}
	for name, change := range map[string]func(*DatabaseEnrollmentConfirmation){
		"WAL":        func(f *DatabaseEnrollmentConfirmation) { f.WALGeneration = 0 },
		"revision":   func(f *DatabaseEnrollmentConfirmation) { f.AssignmentRevision = 0 },
		"scope":      func(f *DatabaseEnrollmentConfirmation) { f.Scope.Address.AccountID = "other" },
		"generation": func(f *DatabaseEnrollmentConfirmation) { f.EnrollmentGeneration = kindPKITestID(11) },
		"stale":      func(f *DatabaseEnrollmentConfirmation) { f.ObservedAt = started.Add(-time.Millisecond) },
		"expired":    func(f *DatabaseEnrollmentConfirmation) { f.ValidUntil = now },
		"long lease": func(f *DatabaseEnrollmentConfirmation) { f.ValidUntil = started.Add(time.Minute) },
		"writer":     func(f *DatabaseEnrollmentConfirmation) { f.WriterSessionID = kindPKITestID(12) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := confirmed
			change(&bad.Confirmation)
			if bad.Valid(confirmRequest, started, now) {
				t.Fatal("accepted invalid enrollment confirmation")
			}
		})
	}
}

func TestBaoDatabaseControllerProfileRequiresExplicitPinnedScope(t *testing.T) {
	work := newBaoDatabaseControllerTestWork()
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.json")
	profile := baoDatabaseControllerProfile{InstallationID: work.Scope.InstallationID,
		VaultPathPrefix: "iori-d5-kv/data/orders", OpenBaoServerSPKIPin: strings.Repeat("a", 64),
		CertManagerUID: kindPKITestID(21), DataReaderUID: kindPKITestID(22),
		Directory: baoDatabaseControllerDirectoryTLS{Origin: "https://iori.internal:8443", PeerURI: "spiffe://test/iori-directory",
			PeerSPKISHA256: strings.Repeat("b", 64), CAFile: filepath.Join(dir, "ca"), ClientCertificateFile: filepath.Join(dir, "client"),
			ClientKeyFile: filepath.Join(dir, "key")},
		Scopes: []baoDatabaseControllerScopeProfile{{Address: fenceproof.Address(work.Scope.Address), EnrollmentGeneration: work.EnrollmentGeneration,
			EnrollmentCertificates: baoDatabaseControllerEnrollmentLeafFiles{Provisioner: filepath.Join(dir, "provisioner"),
				AuthMountRead: filepath.Join(dir, "auth-read"), RoleRead: filepath.Join(dir, "role-read"),
				PolicyRead: filepath.Join(dir, "policy-read"), AccessorLookup: filepath.Join(dir, "accessor-read"),
				BindingMountRead: filepath.Join(dir, "binding-read")}}}}
	write := func(p baoDatabaseControllerProfile) {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(profile)
	loaded, err := readBaoDatabaseControllerProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loaded.resolveEnrollment(t.Context(), DatabaseEnrollmentConfirmation{Scope: work.Scope,
		EnrollmentGeneration: kindPKITestID(23)}); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("unplanned generation reached a projected certificate: %v", err)
	}
	if _, err := loaded.resolveEnrollment(t.Context(), DatabaseEnrollmentConfirmation{Scope: work.Scope,
		EnrollmentGeneration: work.EnrollmentGeneration}); !errors.Is(err, errBaoDatabaseControllerProfile) {
		t.Fatalf("expected missing certificate for the planned scope: %v", err)
	}
	profile.Scopes = append(profile.Scopes, profile.Scopes[0])
	write(profile)
	if _, err := readBaoDatabaseControllerProfile(path); !errors.Is(err, errBaoDatabaseControllerProfile) {
		t.Fatalf("accepted an ambiguous plan for the same scope: %v", err)
	}
	profile.EnrollmentVersion = DatabaseEnrollmentKubernetesVersion
	write(profile)
	if _, err := readBaoDatabaseControllerProfile(path); !errors.Is(err, errBaoDatabaseControllerProfile) {
		t.Fatalf("accepted preconfigured scopes for V2: %v", err)
	}
	profile.Scopes = nil
	profile.CertManagerUID, profile.DataReaderUID = "", ""
	write(profile)
	loaded, err = readBaoDatabaseControllerProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	fact := DatabaseEnrollmentConfirmation{Scope: work.Scope, EnrollmentGeneration: work.EnrollmentGeneration}
	if desired, err := loaded.resolveEnrollment(t.Context(), fact); err != nil ||
		desired != (DatabaseEnrollmentDesired{Scope: work.Scope, Generation: work.EnrollmentGeneration}) {
		t.Fatalf("V2 did not use the confirmed coordinates directly: %v", err)
	}
	fact.Scope.InstallationID = "foreign"
	if _, err := loaded.resolveEnrollment(t.Context(), fact); !errors.Is(err, dborderowner.ErrDenied) {
		t.Fatalf("V2 resolved a foreign installation: %v", err)
	}
	profile.Kubernetes = &DatabaseV2RuntimeKubernetes{Origin: "https://kubernetes.default.svc",
		CAFile: filepath.Join(dir, "kube-ca"), TokenFile: filepath.Join(dir, "kube-token")}
	profile.Directory.PeerSPKISHA256 = ""
	profile.Directory.Origin = DatabaseEnrollmentDirectoryOrigin
	profile.Directory.PeerURI = DatabaseEnrollmentDirectoryServerURI
	write(profile)
	if _, err := readBaoDatabaseControllerProfile(path); err != nil {
		t.Fatalf("active profile rejected the central API origin: %v", err)
	}
	profile.Directory.Origin = "https://iori-controller-native-create.prt-iori.svc.cluster.local:20443"
	write(profile)
	if _, err := readBaoDatabaseControllerProfile(path); !errors.Is(err, errBaoDatabaseControllerProfile) {
		t.Fatal("active profile allowed a legacy enrollment origin")
	}
	t.Setenv(baoDatabaseControllerProfileEnv, "")
	if err := os.Unsetenv(baoDatabaseControllerProfileEnv); err != nil {
		t.Fatal(err)
	}
	if disabled, err := LoadBaoDatabasePlatformController(); disabled != nil || err != nil {
		t.Fatalf("controller enabled without environment setting: %v", err)
	}
	t.Setenv(baoDatabaseControllerProfileEnv, path)
	t.Setenv(ioriCertificateProfileEnv, ioriBaseCertificateProfile)
	if active, err := LoadBaoDatabasePlatformController(); active != nil || err == nil {
		t.Fatal("database controller enabled under the base certificate profile")
	}
}

func TestBaoDatabaseControllerResolvesDataReaderIndependentlyOfBindingValues(t *testing.T) {
	dir := t.TempDir()
	certManagerUID, dataReaderUID, proxyUID := kindPKITestID(21), kindPKITestID(22), kindPKITestID(23)
	serverPin, peerPin := strings.Repeat("a", 64), strings.Repeat("b", 64)
	_, _, pinPath := publicTrustTarget(cnpgCaptureClientsMap)
	serviceAccount := func(namespace, name, uid string) map[string]any {
		return map[string]any{"apiVersion": "v1", "kind": "ServiceAccount",
			"metadata": map[string]string{"name": name, "namespace": namespace, "uid": uid, "resourceVersion": "1"}}
	}
	objects := map[string]any{
		pinPath: publishedConfigMap{APIVersion: "v1", Kind: "ConfigMap", Immutable: true,
			Metadata: configMetadata{Name: cnpgCaptureClientsMap, Namespace: "prt-cnpg", UID: kindPKITestID(24), ResourceVersion: "1",
				Labels:      map[string]string{"app.kubernetes.io/managed-by": "Helm"},
				Annotations: map[string]string{"meta.helm.sh/release-name": "cnpg", "meta.helm.sh/release-namespace": "prt-cnpg"}},
			Data: map[string]string{DatabaseEnrollmentAPIServerPin: peerPin}},
		"/api/v1/namespaces/prt-cert-manager/serviceaccounts/cert-manager": serviceAccount("prt-cert-manager", "cert-manager", certManagerUID),
		"/api/v1/namespaces/prt-iori/serviceaccounts/iori-api":             serviceAccount("prt-iori", "iori-api", dataReaderUID),
		"/api/v1/namespaces/prt-iori/serviceaccounts/iori-proxy":           serviceAccount("prt-iori", "iori-proxy", proxyUID),
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		object, ok := objects[r.URL.Path]
		if !ok || r.Method != http.MethodGet || r.URL.RawQuery != "" || r.Header.Get("Authorization") != "Bearer fixture" {
			t.Errorf("unexpected Kubernetes %s %s", r.Method, r.URL.RequestURI())
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(object); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	kube := DatabaseV2RuntimeKubernetes{Origin: server.URL, CAFile: filepath.Join(dir, "ca"), TokenFile: filepath.Join(dir, "token")}
	writeDatabaseTokenFixture(t, kube.CAFile, kindPKIPublicPEM(server.Certificate()))
	writeDatabaseTokenFixture(t, kube.TokenFile, "fixture")
	profile := baoDatabaseControllerProfile{Kubernetes: &kube, serverPin: baoDatabaseControllerPin(serverPin)}
	if err := profile.resolveInstalledIdentity(t.Context()); err != nil {
		t.Fatal(err)
	}
	if profile.DataReaderUID != dataReaderUID || profile.CertManagerUID != certManagerUID || profile.Directory.PeerSPKISHA256 != peerPin {
		t.Fatal("certificate publication did not resolve the exact data reader, requester and directory pin")
	}
	if uid, err := kube.RoleUID(t.Context(), DatabaseCurrentBindingValues); err != nil || uid != proxyUID {
		t.Fatalf("current binding values lost the proxy identity: %v", err)
	}
}

func newBaoDatabaseControllerTestWork() BaoDatabaseControllerWork {
	scope := dborderowner.Scope{InstallationID: "test-installation", Address: store.Address{
		AccountID: "test-account", ProjectID: "test-project", ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}}
	return BaoDatabaseControllerWork{Scope: scope, EnrollmentGeneration: kindPKITestID(15),
		PublicationKeys: []dborderowner.Key{{Scope: scope, RequestID: "postgres-one"}}}
}
