//go:build unix

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

const (
	nativeGuardStockPlanConfigEnv = "IORI_TEST_NATIVE_GUARD_STOCK_PLAN_CONFIG"
	nativeGuardStockPlanReadyEnv  = "IORI_TEST_NATIVE_GUARD_STOCK_PLAN_READY_FILE"
	nativeGuardStockPlanSeedEnv   = "IORI_TEST_NATIVE_GUARD_STOCK_PLAN_SEED_FILE"
)

// TestNativeGuardStockPlanOwner serves the two installed Plan handlers until
// its process receives SIGINT or SIGTERM. The private input has the stock owner
// profile shape. The fixture can fill directMaterials from the exact installed
// ConfigMap pins. Database and WAL inputs remain the stock TLS profiles.
func TestNativeGuardStockPlanOwner(t *testing.T) {
	profile := os.Getenv(nativeGuardStockPlanConfigEnv)
	if profile == "" {
		t.Skip("requires the private stock Plan owner profile")
	}
	ready := os.Getenv(nativeGuardStockPlanReadyEnv)
	if !validMaterialPath(ready) {
		t.Fatal("the native Plan owner requires an absolute readiness file path")
	}
	if _, err := os.Lstat(ready); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the native Plan owner readiness path must be unused")
	}
	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	selection, plan := readNativeGuardStockPlanRelease(t)
	installation, material := readNativeGuardPlanMaterialAuthority(t, os.Getenv("IORI_TEST_NATIVE_GUARD_PLAN_MATERIAL_DIR"), plan)
	if installation != selection.InstallationID {
		t.Fatal("the installed Plan material belongs to a different release installation")
	}
	path, cfg := prepareNativeGuardStockPlanProfile(t, profile, selection, plan, material)
	reader, publisher, closeStore, err := OpenWorkloadPlanOwner(ctx, path)
	if err != nil {
		t.Fatal("stock Plan owner could not open the protected profile")
	}
	defer closeStore()
	checkNativeGuardStockPlanTLS(t, cfg, reader, publisher)
	bootstrapNativeGuardStockPlan(t, ctx, cfg, selection, plan)
	if err := serveNativeGuardStockPlan(ctx, reader, publisher, ready); err != nil {
		t.Fatal(err)
	}
}

func readNativeGuardStockPlanRelease(t *testing.T) (effectreadback.WorkloadProfileQuery, *effectreadback.WorkloadPlan) {
	t.Helper()
	path := os.Getenv("IORI_TEST_NATIVE_GUARD_JOIN_INPUT_FILE")
	if !validMaterialPath(path) {
		t.Fatal("stock Plan owner requires the absolute path of the exact private rendered release")
	}
	raw, err := trustedfile.Read(path, 1<<20, true)
	var release struct {
		Version  int    `json:"version"`
		Source   string `json:"source"`
		Renderer struct {
			Key workloadfence.Key `json:"key"`
		} `json:"renderer"`
		Plan *effectreadback.WorkloadPlan `json:"plan"`
	}
	if err != nil || json.Unmarshal(raw, &release) != nil || release.Version != 1 || release.Plan == nil {
		t.Fatal("stock Plan owner requires the exact private rendered release")
	}
	key, plan := release.Renderer.Key, release.Plan
	selection := effectreadback.WorkloadProfileQuery{
		InstallationID: key.InstallationID, Scope: plan.Scope, Target: plan.Target, ComponentID: plan.ComponentID, ProfileID: plan.ProfileID,
	}
	source := sha256.Sum256([]byte(plan.LaunchPlanDigest + "\x00" + plan.ACLDigest))
	if plan.DirectDelivery == nil || !workloaddelivery.ValidMaterialDigest(plan.ACLDigest) ||
		!workloaddelivery.ValidMaterialDigest(plan.LaunchPlanDigest) || release.Source != hex.EncodeToString(source[:]) ||
		key.Address != plan.Scope.Address || plan.Target != (store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}) ||
		effectreadback.ValidateWorkloadPlanSelection(selection) != nil {
		t.Fatal("rendered Plan source or selected workload differs from the installed release")
	}
	return selection, plan
}

func prepareNativeGuardStockPlanProfile(t *testing.T, path string, selection effectreadback.WorkloadProfileQuery,
	plan *effectreadback.WorkloadPlan, material workloadPlanMaterialAuthority,
) (string, workloadPlanOwnerConfiguration) {
	t.Helper()
	var cfg workloadPlanOwnerConfiguration
	raw, err := readMaterial(path, maxConfigSize, true)
	if err != nil || decodeStrictJSON(raw, &cfg, "native Plan owner profile") != nil {
		t.Fatal("cannot read the private stock Plan owner profile")
	}
	if cfg.ProtectedJob != nil || cfg.InstallationID != selection.InstallationID ||
		!nativeGuardLoopbackListener(cfg.Reader.Address) || !nativeGuardLoopbackListener(cfg.Publisher.Address) {
		t.Fatal("native Plan owner requires the rendered installation and two loopback Deployment listeners")
	}
	target, address := selection.Target.TargetID, selection.Scope.Address
	if fence, ok := cfg.FenceOwners[target]; !ok || len(cfg.FenceOwners) != 1 || fence.Origin == "" || fence.PeerURI == "" {
		t.Fatal("native Plan owner requires the live Effect fence reader for the rendered workload target")
	}
	for _, peers := range [][]effectreadback.WorkloadPlanPeer{cfg.Readers, cfg.Provisioners} {
		if len(peers) == 0 {
			t.Fatal("native Plan owner requires separate reader and provisioner peers")
		}
		for _, peer := range peers {
			if len(peer.Scopes) != 1 || peer.Scopes[0].AccountID != address.AccountID ||
				peer.Scopes[0].ProjectID != address.ProjectID || !slices.Equal(peer.Scopes[0].TargetIDs, []string{target}) {
				t.Fatal("native Plan owner peer must be scoped to the rendered account, project and workload target")
			}
		}
	}
	if scoped := cfg.ScopedObservation; scoped != nil {
		pin := scoped.Target.pin()
		if pin.Address != address || pin.ClusterID != plan.ClusterID || pin.WorkloadTargetID != target ||
			pin.ComponentID != plan.ComponentID || scoped.Proof.ProfileID != plan.ProfileID || scoped.Proof.ProfileDigest != plan.ProfileDigest ||
			scoped.VaultOrigin != material.VaultOrigin || scoped.VaultNamespace != material.VaultNamespace ||
			scoped.KVMount != material.IoriKVMount || scoped.VaultAudience != plan.VaultAudience {
			t.Fatal("native scoped Plan profile differs from the rendered workload or installed Vault pins")
		}
	}
	materials := map[string]workloadPlanMaterialAuthority{target: material}
	if len(cfg.DirectMaterials) != 0 {
		if !reflect.DeepEqual(cfg.DirectMaterials, materials) {
			t.Fatal("native Plan owner directMaterials differs from the installed ConfigMap authority")
		}
		return path, cfg
	}

	// Keep the stock profile's exact duration strings and credential paths.
	var profile map[string]json.RawMessage
	directMaterials, err := json.Marshal(materials)
	if err != nil || json.Unmarshal(raw, &profile) != nil {
		t.Fatal("cannot construct exact native Plan material profile")
	}
	profile["directMaterials"] = directMaterials
	combined, err := json.Marshal(profile)
	path = filepath.Join(t.TempDir(), "plan-owner.json")
	if err != nil || trustedfile.WritePrivate(path, combined) != nil {
		t.Fatal("cannot write private stock Plan owner profile")
	}
	cfg.DirectMaterials = materials
	return path, cfg
}

func nativeGuardLoopbackListener(address string) bool {
	host, _, err := net.SplitHostPort(address)
	return err == nil && net.ParseIP(host).IsLoopback()
}

func checkNativeGuardStockPlanTLS(t *testing.T, cfg workloadPlanOwnerConfiguration, reader, publisher *http.Server) {
	t.Helper()
	var peers []string
	for _, group := range [][]effectreadback.WorkloadPlanPeer{cfg.Readers, cfg.Provisioners} {
		for _, peer := range group {
			peers = append(peers, peer.PeerURI)
		}
	}
	identities := []vaultRouteIdentity{
		{&reader.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
		{&publisher.TLSConfig.Certificates[0], x509.ExtKeyUsageServerAuth},
	}
	outbound := []MTLS{cfg.WAL.Owner.TLS}
	for _, fence := range cfg.FenceOwners {
		outbound = append(outbound, fence.TLS)
	}
	if scoped := cfg.ScopedObservation; scoped != nil {
		outbound = append(outbound, scoped.Effect.TLS, scoped.Coordinator.TLS)
	}
	for _, role := range outbound {
		trust, err := role.Load()
		if err != nil {
			t.Fatal("cannot load a stock Plan owner outbound mTLS identity")
		}
		identities = append(identities, vaultRouteIdentity{&trust.Certificates[0], x509.ExtKeyUsageClientAuth})
	}
	if separateVaultRouteIdentities(peers, identities) != nil {
		t.Fatal("stock Plan owner reader, provisioner, Effect and WAL roles require separate mTLS identities")
	}
}

func bootstrapNativeGuardStockPlan(t *testing.T, ctx context.Context, cfg workloadPlanOwnerConfiguration,
	selection effectreadback.WorkloadProfileQuery, rendered *effectreadback.WorkloadPlan,
) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	database, err := cfg.Database.Load()
	if err != nil {
		t.Fatal("cannot load the native Plan role's PostgreSQL TLS profile")
	}
	wal, err := cfg.WAL.load(cfg.InstallationID)
	if err != nil {
		t.Fatal("cannot load the native Plan role's authenticated WAL profile")
	}
	plans, err := workloadplans.OpenPostgresStore(ctx, database, wal)
	if err != nil {
		t.Fatal("native Plan PostgreSQL did not admit the restricted owner login")
	}
	defer plans.Close()

	if path := os.Getenv(nativeGuardStockPlanSeedEnv); path != "" {
		record := readNativeGuardStockPlanSeed(t, path, selection, rendered)
		saved, err := plans.PutApprovedWorkloadPlan(ctx, record)
		if err != nil || saved.Selection != selection || !bytes.Equal(saved.Data, record.Data) {
			t.Fatal("restricted native PostgreSQL role did not persist the exact approved Plan seed")
		}
	}
	found, err := plans.FindApprovedWorkloadPlan(ctx, selection)
	if err != nil || found == nil || !matchesNativeGuardStockPlan(selection, *found, rendered) {
		t.Fatal("restricted native PostgreSQL role did not read back the exact rendered Plan")
	}
}

func readNativeGuardStockPlanSeed(t *testing.T, path string, selection effectreadback.WorkloadProfileQuery,
	rendered *effectreadback.WorkloadPlan,
) effectreadback.ApprovedWorkloadPlan {
	t.Helper()
	raw, err := readMaterial(path, 1<<20, true)
	var record effectreadback.ApprovedWorkloadPlan
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err != nil || decoder.Decode(&record) != nil || decoder.Decode(new(any)) != io.EOF ||
		record.Selection != selection || !record.ApprovedAt.IsZero() || !record.ReadAt.IsZero() {
		t.Fatal("invalid private native PostgreSQL Plan seed")
	}
	// Decode the candidate without assigning its persisted approval timestamp.
	check := record
	check.ApprovedAt = time.Now().UTC()
	check.ReadAt = check.ApprovedAt
	if !matchesNativeGuardStockPlan(selection, check, rendered) {
		t.Fatal("native PostgreSQL Plan seed differs from the exact rendered Plan")
	}
	return record
}

func matchesNativeGuardStockPlan(selection effectreadback.WorkloadProfileQuery, record effectreadback.ApprovedWorkloadPlan,
	rendered *effectreadback.WorkloadPlan,
) bool {
	plan, err := effectreadback.DecodeApprovedWorkloadPlanSnapshot(selection, record)
	if err != nil || plan == nil {
		return false
	}
	expected := *rendered
	expected.SnapshotID, expected.MeasuredAt, expected.ReadAt = plan.SnapshotID, plan.MeasuredAt, plan.ReadAt
	expected.Bindings, expected.Render = slices.Clone(expected.Bindings), slices.Clone(expected.Render)
	slices.SortFunc(expected.Bindings, func(a, b statusevidence.Binding) int { return strings.Compare(a.Slot, b.Slot) })
	slices.SortFunc(expected.Render, func(a, b effectreadback.WorkloadRenderBinding) int { return strings.Compare(a.Slot, b.Slot) })
	return reflect.DeepEqual(expected, *plan)
}

func serveNativeGuardStockPlan(ctx context.Context, reader, publisher *http.Server, path string) error {
	if ctx.Err() != nil {
		return nil
	}
	readListener, err := net.Listen("tcp", reader.Addr)
	if err != nil {
		return errors.New("cannot bind stock Plan reader listener")
	}
	defer readListener.Close()
	publishListener, err := net.Listen("tcp", publisher.Addr)
	if err != nil {
		return errors.New("cannot bind stock Plan provisioner listener")
	}
	defer publishListener.Close()

	group, serving := errgroup.WithContext(ctx)
	serve := func(server *http.Server, listener net.Listener) {
		group.Go(func() error {
			if err := server.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return errors.New("stock Plan mTLS listener stopped unexpectedly")
			}
			return nil
		})
	}
	serve(reader, readListener)
	serve(publisher, publishListener)
	signal, err := json.Marshal(struct {
		ReaderOrigin    string `json:"readerOrigin"`
		PublisherOrigin string `json:"publisherOrigin"`
	}{
		ReaderOrigin: "https://" + readListener.Addr().String(), PublisherOrigin: "https://" + publishListener.Addr().String(),
	})
	if err != nil || trustedfile.WritePrivate(path, signal) != nil {
		_ = reader.Close()
		_ = publisher.Close()
		_ = group.Wait()
		return errors.New("could not publish private native Plan readiness")
	}
	<-serving.Done()
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	for _, server := range []*http.Server{reader, publisher} {
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	}
	return group.Wait()
}
