// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultprojection

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

const (
	retiredPolicyTestSubject = "service_account:sva00000000000000001"
	retiredPolicyTestCurrent = "soc00000000000000003"
	retiredPolicyTestOld     = "soc00000000000000001"
	retiredPolicyTestAbsent  = "soc00000000000000002"
)

func TestReconcileRetiresOldWorkloadPolicyBeforeCurrent(t *testing.T) {
	key, writer, journal, native, source := retiredWorkloadPolicyFixture(t)
	old, current := workloadPolicyName(retiredPolicyTestOld), workloadPolicyName(retiredPolicyTestCurrent)
	absent := workloadPolicyName(retiredPolicyTestAbsent)
	want, ok := compileProjection(source.desired, writer.reader.config.Endpoint.KVMount)
	if !ok {
		t.Fatal("malformed desired policy fixture")
	}
	first, err := writer.Reconcile(t.Context(), key)
	if err != nil || first.Number != 1 || first.Digest != want.digest || journal.pending ||
		!slices.Equal(native.writes, []retiredPolicyWrite{{old, 7, emptyWorkloadPolicy}, {current, -1, want.policy}}) ||
		native.policies[absent].policy != "" || native.policies[old].policy != emptyWorkloadPolicy {
		t.Fatalf("retirement and current grant = %+v, %v, writes %+v", first, err, native.writes)
	}
	if after, err := writer.Reconcile(t.Context(), key); err != nil || after != first || len(native.writes) != 2 {
		t.Fatalf("confirmed absent and empty policies missed the fast path: %+v, %v", after, err)
	}
	// Even with a verified current ACL the old policy must be observed empty.
	native.policies[old].policy = want.policy
	second, err := writer.Reconcile(t.Context(), key)
	if err != nil || second.Number != 2 || second.Digest != first.Digest || len(native.writes) != 3 ||
		native.writes[2] != (retiredPolicyWrite{old, 8, emptyWorkloadPolicy}) {
		t.Fatalf("current fast path skipped the retired policy: %+v, %v, writes %+v", second, err, native.writes)
	}
	// The authority can withdraw the whole application while preserving the
	// last selected physical key as the explicit empty desired policy.
	source.desired.Rules = nil
	catalog, err := NewCatalogSource(writer.reader.config, Catalog{Version: 1, Subjects: []CatalogSubject{}}, map[string]string{},
		catalogCandidateReader(func(context.Context, vaultgrant.ProjectionCandidateRequest) (*vaultgrant.ProjectionCandidate, error) {
			t.Fatal("workload withdrawal used the human catalog")
			return nil, ErrProjectionUnavailable
		}), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.ReconcileCatalog(t.Context(), catalog); err != nil || journal.revision.Number != 3 ||
		len(native.writes) != 4 || native.writes[3] != (retiredPolicyWrite{current, 1, emptyWorkloadPolicy}) {
		t.Fatalf("explicit no-slot withdrawal failed: %v, journal %+v, writes %+v", err, journal, native.writes)
	}
}

func TestReconcileStoppedWhenWorkloadHistoryChangesBeforeCurrentWrite(t *testing.T) {
	key, writer, journal, native, source := retiredWorkloadPolicyFixture(t)
	old := workloadPolicyName(retiredPolicyTestOld)
	native.policies[old].afterWrite = func() {
		source.desired.RetiredWorkloadClientIDs = append(source.desired.RetiredWorkloadClientIDs, "soc00000000000000004")
	}
	if _, err := writer.Reconcile(t.Context(), key); !errors.Is(err, ErrProjectionSettledWithoutProof) || journal.pending || !journal.disabled ||
		!slices.Equal(native.writes, []retiredPolicyWrite{{old, 7, emptyWorkloadPolicy}}) {
		t.Fatalf("stale history reached the current policy: %v, journal %+v, writes %+v", err, journal, native.writes)
	}
}

func TestReconcileReportsFencedProjectionChangeAfterRetirement(t *testing.T) {
	key, writer, journal, native, source := retiredWorkloadPolicyFixture(t)
	old, current := workloadPolicyName(retiredPolicyTestOld), workloadPolicyName(retiredPolicyTestCurrent)
	native.policies[old].afterWrite = func() { source.desired.Rules = nil }
	got, err := writer.Reconcile(t.Context(), key)
	want := "stage=recheck_fenced_desired reason=compiled_projection_changed: " + ErrProjectionSettledWithoutProof.Error()
	if got != (Revision{}) || !errors.Is(err, ErrProjectionSettledWithoutProof) ||
		errors.Unwrap(err) != ErrProjectionSettledWithoutProof || err.Error() != want ||
		journal.pending || !journal.disabled || journal.revision.Number != 1 ||
		!slices.Equal(native.writes, []retiredPolicyWrite{{old, 7, emptyWorkloadPolicy}}) ||
		native.policies[old].policy != emptyWorkloadPolicy || native.policies[current].policy != "" {
		t.Fatalf("fenced refusal = %+v, %v, want %q, journal=%+v, writes=%+v", got, err, want, journal, native.writes)
	}
}

func TestReconcileRetainsFenceAfterUncertainWorkloadCAS(t *testing.T) {
	for _, tc := range []struct {
		name, client string
		writes       int
	}{
		{"retired policy CAS", retiredPolicyTestOld, 1},
		{"current policy CAS", retiredPolicyTestCurrent, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, writer, journal, native, _ := retiredWorkloadPolicyFixture(t)
			native.policies[workloadPolicyName(tc.client)].failWrite = true
			if _, err := writer.Reconcile(t.Context(), key); !errors.Is(err, ErrProjectionUnavailable) || !journal.pending || journal.disabled ||
				len(native.writes) != tc.writes {
				t.Fatalf("uncertain CAS settled the fence: %v, journal %+v, writes %+v", err, journal, native.writes)
			}
			if _, err := writer.Reconcile(t.Context(), key); !errors.Is(err, ErrProjectionPending) || len(native.writes) != tc.writes {
				t.Fatalf("retry crossed an unresolved CAS fence: %v, writes %+v", err, native.writes)
			}
		})
	}
}

type retiredPolicyWrite struct {
	name     string
	cas      int
	document string
}

type retiredWorkloadPolicyNative struct {
	t        *testing.T
	journal  *reconcileTestJournal
	policies map[string]*reconcileTestVault
	writes   []retiredPolicyWrite
}

func (*retiredWorkloadPolicyNative) VerifyProfile(context.Context) error { return nil }
func (*retiredWorkloadPolicyNative) VerifyWorkloadProfile(context.Context) error {
	return nil
}
func (*retiredWorkloadPolicyNative) ReadSubject(context.Context, string) (VaultSubject, bool, error) {
	return VaultSubject{}, false, errors.New("workload policy used a provisioned entity")
}
func (n *retiredWorkloadPolicyNative) ReadPolicy(ctx context.Context, name string) (NativePolicy, error) {
	if n.policies[name] == nil {
		return NativePolicy{}, errVaultMetadataScope
	}
	return n.policies[name].ReadPolicy(ctx, name)
}
func (n *retiredWorkloadPolicyNative) WritePolicy(ctx context.Context, before NativePolicy, document string) (NativePolicy, error) {
	if !n.journal.pending {
		n.t.Fatal("native CAS crossed an unreserved service account journal")
	}
	n.writes = append(n.writes, retiredPolicyWrite{before.Name, before.Version, document})
	return n.policies[before.Name].WritePolicy(ctx, before, document)
}

type retiredWorkloadPolicySource struct{ desired Desired }

func (s *retiredWorkloadPolicySource) ReadDesired(context.Context, ProjectionKey) (Desired, error) {
	return s.desired, nil
}

func retiredWorkloadPolicyFixture(t *testing.T) (ProjectionKey, *Reconciler, *reconcileTestJournal,
	*retiredWorkloadPolicyNative, *retiredWorkloadPolicySource,
) {
	t.Helper()
	config := catalogFixtureConfig()
	config.WorkloadClients = map[string]string{retiredPolicyTestSubject: retiredPolicyTestCurrent}
	config.RetiredWorkloadClients = map[string][]string{retiredPolicyTestSubject: {retiredPolicyTestOld, retiredPolicyTestAbsent}}
	key := ProjectionKey{InstallationID: config.InstallationID, ProfileDigest: config.ProfileDigest, SubjectID: retiredPolicyTestSubject}
	source := &retiredWorkloadPolicySource{desired: Desired{Key: key, WorkloadClientID: retiredPolicyTestCurrent,
		RetiredWorkloadClientIDs: slices.Clone(config.RetiredWorkloadClients[key.SubjectID]), Rules: []vaultgrant.ACLProfile{{Path: secondRulePath, Capability: "read"}}}}
	previous, ok := compileProjection(Desired{Key: key, WorkloadClientID: retiredPolicyTestOld,
		Rules: []vaultgrant.ACLProfile{{Path: firstRulePath, Capability: "read"}}}, config.Endpoint.KVMount)
	if !ok {
		t.Fatal("invalid fixture retirement ACL")
	}
	journal := &reconcileTestJournal{}
	native := &retiredWorkloadPolicyNative{t: t, journal: journal, policies: map[string]*reconcileTestVault{
		workloadPolicyName(retiredPolicyTestCurrent): {versioned: true},
		workloadPolicyName(retiredPolicyTestOld):     {versioned: true, version: 7, casRequired: true, policy: previous.policy},
		workloadPolicyName(retiredPolicyTestAbsent):  {versioned: true},
	}}
	writer, err := NewReconciler(config, journal, native, source)
	if err != nil {
		t.Fatal(err)
	}
	return key, writer, journal, native, source
}

func TestVaultMetadataRetiredWorkloadPolicyAllowsOnlyExistingCASEmpty(t *testing.T) {
	old := workloadPolicyName(retiredPolicyTestOld)
	var reads, writes atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != vaultACLPolicyPath+old {
			t.Errorf("unexpected old-policy request path %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodGet:
			reads.Add(1)
			writeMetadataFixture(w, map[string]any{"name": old, "policy": emptyWorkloadPolicy, "version": 7, "cas_required": false})
		case http.MethodPost:
			writes.Add(1)
			var payload struct {
				Policy      string `json:"policy"`
				CAS         int    `json:"cas"`
				CASRequired bool   `json:"cas_required"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || payload.Policy != emptyWorkloadPolicy || payload.CAS != 7 || !payload.CASRequired {
				t.Errorf("retirement did not issue an exact empty CAS: %+v, %v", payload, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected retired-policy method %s", r.Method)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	endpoint := vaultkv.Endpoint{Origin: server.URL, KVMount: "vault-kv", AuthMode: vaultkv.AuthProtectedOAuth}
	profile := OpenBaoJWTProfile{AuthMount: "iori-kind", MountAccessor: "auth_jwt_user", NamespaceID: "root", Role: "kaname",
		Issuer: "https://iam.example", JWKSURL: "https://iam.example/jwks", RevisionDigest: journalTestDigest("a"),
		JWKSCAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})),
		Audiences: []string{"urn:vault:human"}, SupportedAlgorithms: []string{"RS256"}, TokenTTLSeconds: 5}
	workload := profile
	workload.AuthMount, workload.MountAccessor, workload.Audiences = OpenBaoWorkloadMount, "auth_jwt_workload", []string{"urn:vault:workload"}
	config := VaultMetadataConfig{Endpoint: endpoint, RootCAs: roots, Token: "hvs.metadata-fixture", ProfileReadToken: "hvs.profile-read-fixture",
		Timeout: time.Second, InstallationID: "fixture", ProfileDigest: vaultkv.OpenBaoProfileDigest(endpoint, profile.AuthMount, profile.Role, profile.RevisionDigest),
		OpenBao: &profile, OpenBaoWorkload: &workload, WorkloadClients: map[string]string{retiredPolicyTestSubject: retiredPolicyTestCurrent},
		RetiredWorkloadClients: map[string][]string{retiredPolicyTestSubject: {retiredPolicyTestOld}}}
	client, err := NewVaultMetadataClient(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	previous, err := client.ReadPolicy(t.Context(), old)
	if err != nil || !previous.Found || previous.Version != 7 {
		t.Fatalf("retired policy is not readable: %+v, %v", previous, err)
	}
	for _, invalid := range []struct {
		before NativePolicy
		policy string
	}{
		{previous, metadataFixturePolicy},
		{NativePolicy{Name: old, Version: -1}, emptyWorkloadPolicy},
		{NativePolicy{Name: old, Found: true}, emptyWorkloadPolicy},
		{NativePolicy{Name: workloadPolicyName(retiredPolicyTestAbsent), Found: true, Version: 7}, emptyWorkloadPolicy},
	} {
		if _, err := client.WritePolicy(t.Context(), invalid.before, invalid.policy); !errors.Is(err, errVaultMetadataScope) {
			t.Fatalf("invalid retired policy write escaped its scope: %v", err)
		}
	}
	if err := client.DeletePolicy(t.Context(), old); !errors.Is(err, errVaultMetadataScope) {
		t.Fatalf("retired policy deletion was not denied: %v", err)
	}
	if next, err := client.WritePolicy(t.Context(), previous, emptyWorkloadPolicy); err != nil || next.Version != 8 || !next.CASRequired ||
		reads.Load() != 1 || writes.Load() != 1 {
		t.Fatalf("expected a single exact CAS retirement: %+v, %v", next, err)
	}
}
