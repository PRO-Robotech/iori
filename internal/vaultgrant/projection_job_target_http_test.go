// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativeJobTargetAllowsOnlyExactInstalledRuntimePeer(t *testing.T) {
	fixture, input, profile := nativeWorkloadRouteFixture(t)
	request, target := databaseTargetFixture(t, input)
	address := request.Address.storeAddress()
	const jobTarget = "native-jobs"
	request.TargetID = jobTarget
	var reads atomic.Int32
	var withdrawn, expired atomic.Bool
	cfg := nativeWorkloadRouteConfig(input)
	cfg.NativeWorkloads.RuntimeCallerURI = databaseTargetTestPeer
	cfg.NativeWorkloads.JobTargetID = jobTarget
	cfg.NativeWorkloads.ReadJobTarget = func(_ context.Context, got store.Address) (*ioriv1.ControllerTarget, error) {
		reads.Add(1)
		if got != address || withdrawn.Load() {
			return nil, nil
		}
		current := proto.CloneOf(target)
		if expired.Load() {
			current.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(time.Now().Add(-time.Second))
		}
		return current, nil
	}
	component := target.Current.Spec.Components[0]
	component.Kind, component.RunKey, component.Replicas = "job", proto.String("Run.first"), nil
	component.Bindings = nil
	target.Current.NormalizationVersion = spec.Version3
	target.Current.Spec.SchemaVersion = "1"
	target.Current.Spec.DatabaseRequests = nil
	normalizeDatabaseTargetFixture(t, target)
	_, digest, _ := store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: jobTarget}})
	target.ProtectedTargets = []*ioriv1.FenceTarget{{Kind: "jobs", TargetId: jobTarget}}
	target.ProtectedTargetsDigest = digest
	handler, err := NewProjectionAuthorityHandler(fixture.authority(t, profile), cfg)
	if err != nil {
		t.Fatal(err)
	}
	transport := roleOwnerTestTLSClient(t, databaseTargetTestPeer, handler.ServeHTTP)
	client, err := NewJobTargetClient(transport, request.InstallationID, request.VaultProfileDigest, jobTarget)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.ReadJobTarget(t.Context(), address)
	if err != nil || !proto.Equal(got, target) || reads.Load() != 1 {
		t.Fatalf("protected current Job target could not be read: %v", err)
	}
	foreignPeer := roleOwnerTestTLSClient(t, cfg.NativeWorkloads.CallerURI, handler.ServeHTTP)
	foreign, err := NewJobTargetClient(foreignPeer, request.InstallationID, request.VaultProfileDigest, jobTarget)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := foreign.ReadJobTarget(t.Context(), address); got != nil || err == nil || reads.Load() != 1 {
		t.Fatal("a different projector reached the protected Job target")
	}
	wrongPin := request
	wrongPin.TargetID = cfg.NativeWorkloads.TargetID
	body, err := projectionAuthorityJSON(wrongPin)
	if err != nil {
		t.Fatal(err)
	}
	if _, status, err := client.client.PostStatus(t.Context(), body); err != nil || status != http.StatusForbidden || reads.Load() != 1 {
		t.Fatal("a Deployment target pin reached the Job authority")
	}
	foreignAddress := address
	foreignAddress.EnvironmentID = "ien-11111111111111111"
	if got, err := client.ReadJobTarget(t.Context(), foreignAddress); got != nil || !errors.Is(err, ErrWorkloadTargetWithdrawn) {
		t.Fatal("Job target escaped the exact Environment")
	}
	withdrawn.Store(true)
	if got, err := client.ReadJobTarget(t.Context(), address); got != nil || !errors.Is(err, ErrWorkloadTargetWithdrawn) {
		t.Fatal("withdrawn Job was still returned")
	}
	withdrawn.Store(false)
	expired.Store(true)
	if got, err := client.ReadJobTarget(t.Context(), address); got != nil || !errors.Is(err, vaultkv.ErrUnavailable) {
		t.Fatal("an expired federation witness was accepted")
	}

	const kindProxy = "spiffe://iori-kind.local/ns/prt-iori/sa/iori-proxy-to-api"
	expired.Store(false)
	cfg.NativeWorkloads.ProofCallerURI = kindProxy
	cfg.CallerURIs = append(cfg.CallerURIs, kindProxy)
	for _, withDatabase := range []bool{false, true} {
		// Outside the database profile, Kind uses the proxy's existing proof
		// client. The database profile selects its own runtime reader.
		cfg.NativeWorkloads.RuntimeCallerURI = ""
		if withDatabase {
			cfg.NativeWorkloads.RuntimeCallerURI = databaseTargetTestPeer
		}
		handler, err := NewProjectionAuthorityHandler(fixture.authority(t, profile), cfg)
		if err != nil {
			t.Fatal(err)
		}
		proxy := roleOwnerTestTLSClient(t, kindProxy, handler.ServeHTTP)
		reader, err := NewJobTargetClient(proxy, request.InstallationID, request.VaultProfileDigest, jobTarget)
		if err != nil {
			t.Fatal(err)
		}
		got, err := reader.ReadJobTarget(t.Context(), address)
		if withDatabase && (got != nil || err == nil) || !withDatabase && (err != nil || !proto.Equal(got, target)) {
			t.Fatalf("standard Kind proxy selected the wrong Job reader with database=%t: %v", withDatabase, err)
		}
		database, err := newProjectionAuthorityTransport(proxy, DatabaseTargetPath, maxWorkloadTargetResponse)
		if err != nil {
			t.Fatal(err)
		}
		if _, status, err := database.PostStatus(t.Context(), []byte("{}")); err != nil || status != http.StatusForbidden {
			t.Fatal("Job target selection expanded the proxy's database target permission")
		}
	}
}

func TestNativeJobBindingAuthorityRechecksTheAcceptedDeclaration(t *testing.T) {
	fixture, input, profile := nativeWorkloadRouteFixture(t)
	_, target := databaseTargetFixture(t, input)
	job := target.Current.Spec.Components[0]
	job.Kind, job.RunKey, job.Replicas, job.Bindings = "job", proto.String("Run.first"), nil, nil
	for i, binding := range input.Bindings {
		job.Bindings = append(job.Bindings, &ioriv1.EnvBinding{EnvName: "BINDING_" + strconv.Itoa(i), Kind: binding.Kind,
			Ref: &ioriv1.ExternalRef{Id: binding.ResourceID, Version: binding.Version}, Key: binding.Key})
	}
	target.Current.NormalizationVersion, target.Current.Spec.SchemaVersion, target.Current.Spec.DatabaseRequests = spec.Version3, "1", nil
	normalizeDatabaseTargetFixture(t, target)
	_, target.ProtectedTargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
	target.ProtectedTargets = []*ioriv1.FenceTarget{{Kind: "jobs", TargetId: "native-jobs"}}
	input.Scope.AssignmentGeneration = strconv.FormatInt(target.Target.Generation, 10)
	input.Scope.Revision = strconv.FormatInt(target.Target.GetRevision(), 10)
	cfg := nativeWorkloadRouteConfig(input)
	cfg.NativeWorkloads.RuntimeCallerURI = databaseTargetTestPeer
	cfg.NativeWorkloads.JobTargetID = "native-jobs"
	cfg.NativeWorkloads.ReadJobTarget = func(context.Context, store.Address) (*ioriv1.ControllerTarget, error) { return target, nil }
	var reads, withdrawAfter atomic.Int32
	cfg.NativeWorkloads.ReadJobBindingTarget = func(_ context.Context, identity RuntimeBindingIdentity) (*ioriv1.ControllerTarget, error) {
		read := reads.Add(1)
		if identity != input.identity() || (withdrawAfter.Load() != 0 && read > withdrawAfter.Load()) {
			return nil, nil
		}
		return target, nil
	}
	handler, err := NewProjectionAuthorityHandler(fixture.authority(t, profile), cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewRuntimeBindingClient(roleOwnerTestTLSClient(t, cfg.NativeWorkloads.CallerURI, handler.ServeHTTP))
	if err != nil {
		t.Fatal(err)
	}
	if allowed, err := client.AuthorizeRuntimeBindings(t.Context(), input); !allowed || err != nil || reads.Load() != 2 {
		t.Fatalf("exact Job bindings = %t, %v after %d reads", allowed, err, reads.Load())
	}
	substituted := input
	substituted.Bindings = append([]RuntimeBinding(nil), input.Bindings...)
	substituted.Bindings[0].Key = "substituted-key"
	if allowed, err := client.AuthorizeRuntimeBindings(t.Context(), substituted); allowed || err != nil || reads.Load() != 3 {
		t.Fatalf("different Job binding key = %t, %v", allowed, err)
	}
	withdrawAfter.Store(4)
	if allowed, err := client.AuthorizeRuntimeBindings(t.Context(), input); allowed || err != nil || reads.Load() != 5 {
		t.Fatalf("withdrawn Job declaration = %t, %v", allowed, err)
	}
}
