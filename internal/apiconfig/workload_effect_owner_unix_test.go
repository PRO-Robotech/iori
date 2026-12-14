//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/rolloutbridge"
	"github.com/PRO-Robotech/iori/internal/scopedeffect"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

func TestOpenWorkloadEffectOwnerWithScopedObservationRequiresInstalledDependencies(t *testing.T) {
	reader, control, release, err := OpenWorkloadEffectOwnerWithScopedObservation(t.Context(),
		"/missing-effect-profile", WorkloadEffectScopedObservation{})
	if reader != nil || control != nil || release != nil || !errors.Is(err, scopedeffect.ErrConfig) {
		t.Fatalf("missing scoped dependencies reached native owner startup: %v", err)
	}
}

func TestWorkloadEffectScopedObservationMountSelectsExactPath(t *testing.T) {
	existing := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	scoped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	})
	handler := mountScopedEffectReader(existing, scoped)
	for _, tc := range []struct {
		path string
		want int
	}{
		{scopedeffect.Path, http.StatusAccepted},
		{scopedeffect.Path + "?other=1", http.StatusNotFound},
		{scopedeffect.Path + "/", http.StatusNoContent},
		{scopedeffect.ProjectionMetadataPath, http.StatusNoContent},
		{"/v1/%73coped-effect-observation", http.StatusNoContent},
		{"/v1/readback", http.StatusNoContent},
		{rolloutbridge.SettlementPath, http.StatusNoContent},
	} {
		t.Run(tc.path, func(t *testing.T) {
			result := httptest.NewRecorder()
			handler.ServeHTTP(result, httptest.NewRequest(http.MethodPost, tc.path, nil))
			if result.Code != tc.want {
				t.Fatalf("route response status %d, want %d", result.Code, tc.want)
			}
		})
	}
}

func TestWorkloadEffectProjectionMetadataMountKeepsGuardRoute(t *testing.T) {
	withStatus := func(status int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
	}
	guard := mountScopedEffectReader(withStatus(http.StatusNoContent), withStatus(http.StatusAccepted))
	reader := mountEffectReaderPath(guard, scopedeffect.ProjectionMetadataPath, withStatus(http.StatusOK))
	for path, want := range map[string]int{
		scopedeffect.Path:                         http.StatusAccepted,
		scopedeffect.ProjectionMetadataPath:       http.StatusOK,
		scopedeffect.ProjectionMetadataPath + "/": http.StatusNoContent,
		rolloutbridge.SettlementPath:              http.StatusNoContent,
	} {
		result := httptest.NewRecorder()
		reader.ServeHTTP(result, httptest.NewRequest(http.MethodPost, path, nil))
		if result.Code != want {
			t.Errorf("route %s status %d, want %d", path, result.Code, want)
		}
	}
}

func TestWorkloadEffectSignerRequiresPinnedOwnerScope(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	location := writeFile(t, protectedFixtureDir(t), "fence-seed", private.Seed(), 0400)
	trusted := ProofKey[FenceScope]{Issuer: "owner", KeyID: "k1", PublicKey: base64.RawURLEncoding.EncodeToString(public),
		Scopes: []FenceScope{{Kind: "workloads", TargetID: "slot", Mechanism: "fenced_at_owner"}}}
	cfg := workloadEffectConfiguration{TargetID: "slot", Proofs: AssignmentProof{Audience: "assembly", Keys: []ProofKey[FenceScope]{trusted}},
		Signer: effectSigner{Issuer: "owner", KeyID: "k1", SeedFile: location}}
	if trust, err := cfg.signerTrust(); err != nil || trust.Signer == nil || trust.Verifier == nil {
		t.Fatalf("configured owner key: %+v %v", trust, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*workloadEffectConfiguration)
	}{
		{"other target", func(c *workloadEffectConfiguration) { c.TargetID = "foreign" }},
		{"other issuer", func(c *workloadEffectConfiguration) { c.Signer.Issuer = "foreign" }},
		{"other key ID", func(c *workloadEffectConfiguration) { c.Signer.KeyID = "k2" }},
		{"other seed", func(c *workloadEffectConfiguration) {
			c.Signer.SeedFile = writeFile(t, protectedFixtureDir(t), "wrong-seed", make([]byte, ed25519.SeedSize), 0400)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := cfg
			tc.edit(&changed)
			if _, err := changed.signerTrust(); err == nil {
				t.Fatal("unpinned workload signing profile was accepted")
			}
		})
	}
}

func TestWorkloadEffectTransitionSignerUsesDedicatedKey(t *testing.T) {
	directory := protectedFixtureDir(t)
	public, ordinary, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, transition, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scope := FenceScope{Kind: "workloads", TargetID: "slot", Mechanism: "fenced_at_owner"}
	legacy := ProofKey[FenceScope]{Issuer: "owner", KeyID: "legacy", PublicKey: base64.RawURLEncoding.EncodeToString(public),
		Scopes: []FenceScope{scope}}
	cfg := workloadEffectConfiguration{InstallationID: "installation", TargetID: scope.TargetID,
		Proofs: AssignmentProof{Audience: "assembly", Keys: []ProofKey[FenceScope]{legacy}},
		Signer: effectSigner{Issuer: legacy.Issuer, KeyID: legacy.KeyID, SeedFile: writeFile(t, directory, "ordinary", ordinary.Seed(), 0400)},
	}
	if trust, err := cfg.signerTrust(); err != nil || trust.TransitionSigner != nil {
		t.Fatalf("unchanged ordinary configuration: %+v, %v", trust, err)
	}
	cfg.TransitionSigner = &effectSigner{Issuer: legacy.Issuer, KeyID: "transition",
		SeedFile: writeFile(t, directory, "transition", transition.Seed(), 0400)}
	if trust, err := cfg.signerTrust(); err != nil || trust.TransitionSigner == nil {
		t.Fatalf("dedicated transition configuration: %+v, %v", trust, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*workloadEffectConfiguration)
	}{
		{"ordinary key path", func(c *workloadEffectConfiguration) { c.TransitionSigner.SeedFile = c.Signer.SeedFile }},
		{"ordinary key alias", func(c *workloadEffectConfiguration) {
			c.TransitionSigner.SeedFile = writeFile(t, directory, "copied-ordinary", ordinary.Seed(), 0400)
		}},
		{"ordinary key identity", func(c *workloadEffectConfiguration) { c.TransitionSigner.KeyID = c.Signer.KeyID }},
		{"controller credential", func(c *workloadEffectConfiguration) { c.Controller.BearerFile = c.TransitionSigner.SeedFile }},
		{"invalid seed length", func(c *workloadEffectConfiguration) {
			c.TransitionSigner.SeedFile = writeFile(t, directory, "short-transition", []byte("seed"), 0400)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile, signing := cfg, *cfg.TransitionSigner
			profile.TransitionSigner = &signing
			tc.edit(&profile)
			if trust, err := profile.signerTrust(); err == nil || trust.TransitionSigner != nil {
				t.Fatal("accepted non-dedicated transition signing configuration")
			}
		})
	}
}

func TestWorkloadEffectRolloutPinsScopeAndDistinctIdentities(t *testing.T) {
	directory := protectedFixtureDir(t)
	caFile, caKey := writeTLSFiles(t, directory)
	const issuer = "spiffe://installed.test/"
	readOwner := func(name string, serial int64) ReadOwner {
		return ReadOwner{Origin: "https://127.0.0.1:1", PeerURI: issuer + "server/" + name,
			TLS: effectTestCertificate(t, directory, caFile, caKey, name, issuer+"client/"+name, x509.ExtKeyUsageClientAuth, serial)}
	}
	cfg := workloadEffectConfiguration{
		InstallationID: "installed", OwnerID: "effect-owner", TargetID: "slot-a",
		Slot: effectSlot{AccountID: effectTestAccount, ProjectID: "project-a", ApplicationID: effectTestApplication,
			EnvironmentID: effectTestEnvironment, ComponentID: "web"},
		Controller: effectController{ID: "controller-a", ControlPeerURI: effectTestControlURI, PrivateAudience: "iori-private", Connection: readOwner("target", 2)},
		Readers:    []effectreadback.WorkloadPlanPeer{{PeerURI: effectTestReaderURI}},
		PlanOwner:  readOwner("plan", 3), WAL: WALConfig{Owner: readOwner("wal", 4), Timeout: Duration(time.Second)},
		Rollout: &effectRollout{TargetID: "route-target", RouteID: "route-a", RouteVersion: "1",
			PermitOwner: readOwner("permit", 5), SettlementPeerURI: issuer + "client/settlement"},
	}
	key := cfg.workloadKey()
	scope, err := cfg.rolloutScope(key)
	if err != nil || scope == nil || scope.Address != key.Address || scope.InstallationID != key.InstallationID ||
		scope.TargetID != "route-target" || scope.RouteID != "route-a" || scope.RouteVersion != "1" {
		t.Fatalf("configured route scope: %+v %v", scope, err)
	}
	clients, err := cfg.effectClients(time.Second)
	if err != nil || clients.targets == nil || clients.plans == nil || clients.permits == nil || clients.wal == nil {
		t.Fatalf("configured rollout clients: %+v %v", clients, err)
	}
	t.Cleanup(func() { _ = clients.targets.Close() })
	for _, tc := range []struct {
		name string
		edit func(*workloadEffectConfiguration)
	}{
		{"settlement as controller", func(c *workloadEffectConfiguration) { c.Rollout.SettlementPeerURI = effectTestControlURI }},
		{"settlement as ordinary reader", func(c *workloadEffectConfiguration) { c.Rollout.SettlementPeerURI = effectTestReaderURI }},
		{"settlement as upstream permit peer", func(c *workloadEffectConfiguration) { c.Rollout.SettlementPeerURI = c.Rollout.PermitOwner.PeerURI }},
		{"settlement as outbound plan credential", func(c *workloadEffectConfiguration) { c.Rollout.SettlementPeerURI = issuer + "client/plan" }},
		{"permit as upstream WAL peer", func(c *workloadEffectConfiguration) { c.Rollout.PermitOwner.PeerURI = c.WAL.Owner.PeerURI }},
		{"permit as outbound WAL credential", func(c *workloadEffectConfiguration) { c.Rollout.PermitOwner.TLS = c.WAL.Owner.TLS }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed, rollout := cfg, *cfg.Rollout
			changed.Rollout = &rollout
			tc.edit(&changed)
			clients, err := changed.effectClients(time.Second)
			if err == nil {
				_ = clients.targets.Close()
				t.Fatal("overlapping rollout identity was accepted")
			}
			if !strings.Contains(err.Error(), "separate") {
				t.Fatalf("unexpected rejection %v", err)
			}
		})
	}
	cfg.Rollout.RouteVersion = ""
	if scope, err := cfg.rolloutScope(key); err == nil || scope != nil {
		t.Fatalf("incomplete route scope accepted: %+v %v", scope, err)
	}
}

func TestWorkloadEffectRolloutMountsSettlementOnReader(t *testing.T) {
	cfg := workloadEffectConfiguration{InstallationID: "installed", TargetID: "slot-a",
		Slot:    effectSlot{AccountID: effectTestAccount, ProjectID: "project-a", ApplicationID: effectTestApplication, EnvironmentID: effectTestEnvironment},
		Rollout: &effectRollout{TargetID: "route-target", RouteID: "route-a", RouteVersion: "1", SettlementPeerURI: "spiffe://installed.test/client/settlement"}}
	scope, err := cfg.rolloutScope(cfg.workloadKey())
	if err != nil {
		t.Fatal(err)
	}
	reader, err := cfg.rolloutReader(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), *scope, &workloadfence.Owner{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		want int
	}{
		{rolloutbridge.SettlementPath, http.StatusForbidden},
		{rolloutbridge.PermitPath, http.StatusNoContent},
	} {
		response := httptest.NewRecorder()
		reader.ServeHTTP(response, httptest.NewRequest(http.MethodPost, tc.path, nil))
		if response.Code != tc.want {
			t.Errorf("path %s returned %d, want %d", tc.path, response.Code, tc.want)
		}
	}
}
