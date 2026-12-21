//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/apiruntime"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

type proofSelection struct {
	row      store.WorkloadEnrollment
	reads    atomic.Int32
	rotateAt atomic.Int32
}

func (e *proofSelection) ReadWorkloadEnrollment(_ context.Context, address store.Address, cluster string) (*store.WorkloadEnrollment, error) {
	row := e.row
	if row.Address != address || row.ClusterID != cluster {
		return nil, nil
	}
	if n := e.reads.Add(1); n == e.rotateAt.Load() {
		row.ClientID = "soc1123456789abcdefg"
	}
	return &row, nil
}

type proofNative struct {
	vaultprojection.NativeReader
	subject, clientID string
	policy            vaultprojection.NativePolicy
	reads             atomic.Int32
}

func (n *proofNative) VerifyHumanProjectionIdentity(_ context.Context, subject string) error {
	if n.clientID != "" || subject != n.subject {
		return vaultprojection.ErrProjectionUnavailable
	}
	return nil
}

func (n *proofNative) VerifyWorkloadProfile(context.Context) error {
	if n.clientID == "" {
		return vaultprojection.ErrProjectionUnavailable
	}
	return nil
}

func (n *proofNative) ReadPolicy(_ context.Context, name string) (vaultprojection.NativePolicy, error) {
	if name != n.policy.Name {
		return vaultprojection.NativePolicy{}, vaultprojection.ErrProjectionUnavailable
	}
	n.reads.Add(1)
	return n.policy, nil
}

func proofFixture(workload bool) (vaultprojection.ProofCheck, *vaultgrant.NativeWorkloadApplication, *proofSelection, *proofNative) {
	key := vaultprojection.ProjectionKey{InstallationID: "iori-mvp", ProfileDigest: "sha256:" + strings.Repeat("e", 64), SubjectID: "user:usr0123456789abcdefg"}
	rule := vaultgrant.ACLProfile{Path: "iori-kv/data/acc0123456789abcdefg/prj0123456789abcdefg/ien-00000000000000000/secret/ise-00000000000000000/1", Capability: "read"}
	q := vaultprojection.ProofCheck{Key: key, Required: []vaultgrant.ACLProfile{rule}, Before: vaultprojection.Revision{Number: 1<<54 + 1}}
	var app *vaultgrant.NativeWorkloadApplication
	now := time.Now().UTC().Truncate(time.Microsecond)
	selection := &proofSelection{row: store.WorkloadEnrollment{
		Address:   store.Address{AccountID: "acc0123456789abcdefg", ProjectID: "prj0123456789abcdefg", ApplicationID: "iap-0123456789abcdefg"},
		ClusterID: "iori-kind", ServiceAccountID: "sva0123456789abcdefg", ClientID: "soc0123456789abcdefg",
		Audience: installedDatabaseMigrationAudience, NativeSourceVersion: now, ExpiresAt: now.Add(time.Hour),
	}}
	domain := "iori-vault-applied-human-projection-v1"
	name := vaultprojection.OpenBaoHumanPolicyName(key.InstallationID, key.SubjectID)
	if workload {
		addr := selection.row.Address
		app = &vaultgrant.NativeWorkloadApplication{AccountID: addr.AccountID, ProjectID: addr.ProjectID, ApplicationID: addr.ApplicationID}
		q.Key.SubjectID = "service_account:" + selection.row.ServiceAccountID
		q.ClientID = selection.row.ClientID
		domain, name = "iori-vault-applied-workload-projection-v1", "iori-workload-v1-"+q.ClientID
	}
	doc := fmt.Sprintf(`{"path":{%q:{"capabilities":["read"]}}}`, rule.Path)
	preimage := strings.Join([]string{domain, key.InstallationID, key.ProfileDigest, q.Key.SubjectID, name, doc}, "\x00")
	q.Before.Digest = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(preimage)))
	native := &proofNative{subject: q.Key.SubjectID, clientID: q.ClientID, policy: vaultprojection.NativePolicy{Name: name, Document: doc, Found: true, Version: 1, CASRequired: true}}
	return q, app, selection, native
}

func TestVaultProofThroughInfrastructureController(t *testing.T) {
	for _, workload := range []bool{false, true} {
		t.Run(map[bool]string{true: "workload", false: "human"}[workload], func(t *testing.T) {
			q, app, selection, native := proofFixture(workload)
			s := workloadFactFixture().Scope
			var available atomic.Bool
			controller := infrastructureReconciler{proof: &vaultProofController{installation: s.Installation, load: func(check vaultprojection.ProofCheck) (vaultprojection.Config, vaultprojection.NativeReader, func(), error) {
				cfg := vaultprojection.Config{InstallationID: s.Installation, ProfileDigest: q.Key.ProfileDigest, HumanPolicies: true,
					Endpoint: vaultkv.Endpoint{Origin: databaseOpenBaoOrigin, KVMount: "iori-kv", AuthMode: vaultkv.AuthProtectedOAuth}}
				if !available.Load() {
					return cfg, nil, nil, vaultprojection.ErrProjectionUnavailable
				}
				if workload {
					cfg.WorkloadClients = map[string]string{q.Key.SubjectID: q.ClientID}
				}
				return cfg, native, func() {}, nil
			}}}
			api := &workloadObservationAPI{scope: s, lifetime: t.Context(), slots: make(chan struct{}, 8), tasks: startInfrastructureAPI(t, controller.reconcile)}
			if err := api.bindVaultProof(selection, s.Cluster, selection.row.Audience, q.Key.ProfileDigest); err != nil {
				t.Fatal(err)
			}
			client := infrastructureObservationTestClient(t, api, apiruntime.WorkloadObservationCaller, apiruntime.VaultProofPath)
			post := client.Post
			request := func(check vaultprojection.ProofCheck) (vaultprojection.ProofVerdict, error) {
				return requestVaultProof(t.Context(), 2*time.Second, app, check, [sha256.Size]byte{}, post)
			}
			if v, err := request(q); err == nil || v != "" || native.reads.Load() != 0 {
				t.Fatal("missing public profile produced a usable verdict")
			}
			available.Store(true)
			for range cap(api.proof.slots) {
				api.proof.slots <- struct{}{}
			}
			if v, err := request(q); err == nil || v != "" || native.reads.Load() != 0 || len(api.slots) != 0 {
				t.Fatal("saturated proof admission consumed an observation slot")
			}
			for range cap(api.proof.slots) {
				<-api.proof.slots
			}
			for range cap(api.slots) {
				api.slots <- struct{}{}
			}
			var saved []byte
			post = func(ctx context.Context, raw []byte) ([]byte, error) {
				reply, err := client.Post(ctx, raw)
				saved = bytes.Clone(reply)
				return reply, err
			}
			if v, err := request(q); err != nil || v != vaultprojection.ProofMatched || native.reads.Load() != 1 {
				t.Fatalf("native proof=%q error=%v reads=%d enrollment=%d", v, err, native.reads.Load(), selection.reads.Load())
			}
			if bytes.Contains(saved, []byte(native.policy.Name)) || bytes.Contains(saved, []byte("capabilities")) ||
				bytes.Contains(saved, []byte(q.Key.SubjectID)) || len(saved) > vaultProofResultLimit {
				t.Fatal("controller disclosed native ACL or identity")
			}
			post = func(context.Context, []byte) ([]byte, error) { return saved, nil }
			if v, err := request(q); err == nil || v != "" {
				t.Fatal("reused result from another request")
			}
			other := infrastructureObservationTestClient(t, api, "spiffe://iori-kind.local/ns/prt-iori/sa/iori-api", apiruntime.VaultProofPath)
			post = other.Post
			if v, err := request(q); err == nil || v != "" || native.reads.Load() != 1 {
				t.Fatal("another mTLS peer reached a native policy")
			}
			post = client.Post
			wrong := q
			wrong.Key.ProfileDigest = "sha256:" + strings.Repeat("2", 64)
			if v, err := request(wrong); err == nil || v != "" || native.reads.Load() != 1 {
				t.Fatal("substituted profile reached native reader")
			}
			wrong = q
			wrong.Before.Digest = "sha256:" + strings.Repeat("a", 64)
			if v, err := request(wrong); err != nil || v != vaultprojection.ProofNotReady {
				t.Fatalf("wrong head produced %q, %v", v, err)
			}
			wrong = q
			wrong.Required = []vaultgrant.ACLProfile{{Capability: "read", Path: strings.TrimSuffix(q.Required[0].Path, "/1") + "/2"}}
			if v, err := request(wrong); err != nil || v != vaultprojection.ProofMissingCapability {
				t.Fatalf("missing capability produced %q, %v", v, err)
			}
			if !workload {
				if selection.reads.Load() != 0 {
					t.Error("human proof accessed workload enrollment")
				}
				return
			}
			reads := native.reads.Load()
			wrong = q
			wrong.ClientID = "soc1123456789abcdefg"
			if v, err := request(wrong); err == nil || v != "" || native.reads.Load() != reads {
				t.Fatal("unselected client reached native reader")
			}
			selection.rotateAt.Store(selection.reads.Load() + 2)
			if v, err := request(q); err == nil || v != "" || native.reads.Load() != reads+1 {
				t.Fatal("retired client received a usable verdict")
			}
			if v, err := request(q); err != nil || v != vaultprojection.ProofMatched {
				t.Fatal("recovery required restarting the controller")
			}
		})
	}
}

func TestVaultProofResponseBoundToExactRequest(t *testing.T) {
	q, app, _, _ := proofFixture(true)
	for _, name := range []string{"revision", "nonce", "scope", "slot", "expiry", "capability", "unknown", "cancelled", "error"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			v, err := requestVaultProof(ctx, time.Second, app, q, [sha256.Size]byte{}, func(_ context.Context, wire []byte) ([]byte, error) {
				var req vaultProofRequest
				if !decodeDatabaseOwnerPacket(wire, &req) || req.Check.Before != q.Before {
					t.Fatal("changed exact journal revision")
				}
				status := vaultprojection.ProofMatched
				switch name {
				case "revision":
					req.Check.Before.Number++
				case "nonce":
					req.Nonce = "c4a97184-4806-4751-a227-cc2f1ad6cacf"
				case "scope":
					req.Application.ApplicationID = "iap-1123456789abcdefg"
				case "slot":
					req.SlotSHA256[0]++
				case "expiry":
					req.ExpiresAt = req.ExpiresAt.Add(time.Millisecond)
				case "capability":
					req.Check.Required = nil
				case "unknown":
					status = "ok"
				case "cancelled":
					cancel()
				case "error":
					return nil, errors.New("unavailable")
				}
				return json.Marshal(vaultProofResult{RequestSHA256: req.digest(), Verdict: status})
			})
			if v != "" || !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
				t.Fatalf("returned %q after %s", v, name)
			}
		})
	}
}

func TestVaultProofCanRunWithoutKubernetesObservations(t *testing.T) {
	s := workloadFactFixture().Scope
	p := &VaultProjectionAuthorityConfig{ControllerProof: true, CallerURIs: []string{apiruntime.WorkloadObservationCaller},
		HumanProjection: &vaultgrant.HumanProjectionEnrollment{ProofCallerURI: apiruntime.WorkloadObservationCaller},
		NativeWorkloads: &nativeVaultWorkloads{ProofCallerURI: apiruntime.WorkloadObservationCaller}}
	cfg := Config{Version: 1, InstallationID: s.Installation, VaultProjectionAuthority: p}
	cfg.Runtime.WorkloadEnrollment = &workloadEnrollmentConfig{ClusterID: s.Cluster, VaultAudience: installedDatabaseMigrationAudience}
	if !cfg.needsInfrastructureController() {
		t.Fatal("proof has no controller")
	}
	queue := startInfrastructureAPI(t, (&infrastructureReconciler{}).reconcile)
	runtime := &apiruntime.VaultProjectionAuthorityConfig{Listener: &http.Server{Addr: cnpgKindWriterFenceAddress}}
	if err := cfg.attachWorkloadObservations(t.Context(), runtime, queue); err != nil {
		t.Fatal(err)
	}
	q, _, selection, _ := proofFixture(false)
	if err := runtime.BindProofEnrollment(selection, s.Cluster, selection.row.Audience, q.Key.ProfileDigest); err != nil {
		t.Fatal(err)
	}
	api := runtime.WorkloadObservations.(*workloadObservationAPI)
	if api.proof == nil || api.slots != nil || api.databaseComponent != "" || api.scope.Node != "" {
		t.Fatal("proof-only controller unexpectedly activated Kubernetes or database observations")
	}
	if err := runtime.BindProofEnrollment(selection, s.Cluster, selection.row.Audience, q.Key.ProfileDigest); err == nil {
		t.Fatal("rebound live authority")
	}
	p.ControllerProof = false
	if cfg.needsInfrastructureController() {
		t.Fatal("unused controller required")
	}
}

func TestVaultProofProxyConfigurationHasNoOpenBaoCredentials(t *testing.T) {
	q, _, _, _ := proofFixture(false)
	dir := protectedFixtureDir(t)
	v := map[string]any{"origin": databaseOpenBaoOrigin, "kvMount": "iori-kv", "profileDigest": q.Key.ProfileDigest,
		"openBao": map[string]string{"issuer": "https://kaname.example"}}
	proof := map[string]any{"controllerObservation": true, "callers": []string{installationProxyInternalURI}}
	owner := map[string]any{"origin": cnpgKindWriterFenceOrigin, "peerUri": cnpgKindWriterFenceServer}
	profile := map[string]any{"version": 1, "installationId": "iori-mvp", "timeout": "3s", "candidateAuthority": owner, "vault": v, "proof": proof}
	load := func(name string) (vaultProjectionOwnerConfig, error) {
		raw, err := json.Marshal(profile)
		if err != nil {
			t.Fatal(err)
		}
		return loadVaultProjectionConfig(writeFile(t, dir, name, raw, 0440), true)
	}
	for _, workload := range []bool{false, true} {
		key := "human"
		if workload {
			key = "workload"
			proof["planPolicyCallerUri"] = installationControllerProxyURI
			profile["nativeWorkloads"] = map[string]string{"subjectTokenAudience": "urn:iori:workload"}
			profile["runtimeBindingAuthority"] = owner
		}
		c, err := load(key)
		if err != nil || !c.projectionConfig().HumanPolicies || (c.Vault.workloadOpenBao != nil) != workload {
			t.Fatalf("invalid %s profile %v", key, err)
		}
		if client, err := c.openNative(); client != nil || !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
			t.Fatal("proxy tried to open the native reader")
		}
		c.Proof.ControllerObservation = false
		if reader, err := c.openProofReader(&splitTestJournal{}, nil); reader != nil || !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
			t.Fatalf("legacy profile attempted to open a proof reader: %v", err)
		}
		if client, err := c.openNative(); client != nil || !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
			t.Fatalf("legacy profile attempted to open the native reader: %v", err)
		}
	}
	for field, value := range map[string]any{
		"metadataTokenFile": "/unexpected/metadata", "profileReadTokenFile": "/unexpected/token", "openBaoReadbackFile": "/unexpected/profile.json",
		"caFile": "/unexpected/ca.crt", "openBaoCertificateAuth": map[string]any{},
	} {
		v[field] = value
		if _, err := load(field); err == nil {
			t.Errorf("accepted %s", field)
		}
		delete(v, field)
	}
	for field, value := range map[string]any{
		"scopedObservation": map[string]any{}, "projectionMetadata": map[string]any{}, "workloadCallers": []string{installationProxyInternalURI},
	} {
		proof[field] = value
		reason := "controller Vault projection proof requires one exclusive static Deployment profile"
		if field == "workloadCallers" {
			reason = "static Vault proof requires a dedicated controller Deployment profile"
		}
		if _, err := load(field); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("unexpected result for legacy standalone profile with %s: %v", field, err)
		}
		delete(proof, field)
	}
	delete(proof, "controllerObservation")
	if _, err := load("legacy"); err == nil || !strings.Contains(err.Error(), "requires Vault proof observation") {
		t.Fatalf("proxy attempted legacy native lookup: %v", err)
	}
	legacy := filepath.Join(dir, "legacy")
	if _, err := loadVaultProjectionWriter(legacy); err == nil || !strings.Contains(err.Error(), "requires a candidate catalog and no proof listener") {
		t.Fatalf("writer loaded standalone proof configuration: %v", err)
	}
}

func checkRenderedVaultProof(t *testing.T, profiles string, api Config) {
	t.Helper()
	if !api.usesControllerProof() || !api.needsInfrastructureController() {
		t.Fatal("rendered API has no infrastructure controller for Vault proof")
	}
	queue := startInfrastructureAPI(t, (&infrastructureReconciler{}).reconcile)
	runtime := &apiruntime.VaultProjectionAuthorityConfig{Listener: &http.Server{Addr: cnpgKindWriterFenceAddress}}
	if err := api.attachWorkloadObservations(t.Context(), runtime, queue); err != nil || runtime.BindProofEnrollment == nil {
		t.Fatalf("attach Vault proof to the rendered API: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(profiles, "controller-proof.json"))
	if err != nil {
		t.Fatal(err)
	}
	key := vaultprojection.ProjectionKey{InstallationID: api.InstallationID, ProfileDigest: api.Platform.Vault.ProfileDigest}
	controller, err := decodeVaultProofProfile(raw, key)
	if err != nil {
		t.Fatalf("rendered controller Vault proof profile: %v", err)
	}
	proxyBytes, err := os.ReadFile(filepath.Join(profiles, "proxy-proof.json"))
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := loadVaultProjectionConfig(writeFile(t, protectedFixtureDir(t), "proof.json", proxyBytes, 0440), true)
	if err != nil {
		t.Fatalf("load rendered proxy Vault proof: %v", err)
	}
	if proxy.Proof == nil || !proxy.Proof.ControllerObservation || proxy.Vault.ProfileDigest != key.ProfileDigest ||
		proxy.InstallationID != key.InstallationID || proxy.Vault.OpenBao == nil ||
		proxy.Vault.OpenBao.Issuer != controller.Vault.OpenBao.Issuer || proxy.NativeWorkloads == nil {
		t.Fatal("rendered proxy Vault proof does not match the selected controller and issuer")
	}
	_, err = proxy.openProofReader(&splitTestJournal{}, nil)
	if err != nil {
		t.Fatalf("open rendered proxy Vault proof reader: %v", err)
	}
}
