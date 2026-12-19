//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/nativeadmission"
)

const databaseInstallationFixtureNamespaceUID = "afeea304-a7d9-4156-9186-fc31121e0c95"

func TestDatabaseInstallationAdmissionMountsWithLiveNamespaceAndWriter(t *testing.T) {
	f := newManagedHTTPSRuntimeFixture(t)
	if f.workload.config.DatabaseOrderRegistry != nil {
		t.Fatal("unexpected default profile")
	}
	server, err := f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := managedHTTPSFixtureReview(t, server, dbordereffect.AdmissionPath, []byte("{}")).Code; got != http.StatusNotFound {
		t.Fatalf("CNPG handler exposed on an unenrolled controller: %d", got)
	}
	f = newManagedHTTPSRuntimeFixture(t)
	f.workload.config.DatabaseOrderRegistry = &assignmentDatabaseOrderRegistry{InfraNamespaceUID: databaseInstallationFixtureNamespaceUID, RequiredPlatforms: []string{"linux/amd64"}}
	server, err = f.workload.openNativeWorkloadAdmission(f.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	if server.TLSConfig.ClientAuth != tls.NoClientCert || server.TLSConfig.ClientCAs != nil || f.workload.databaseAdmission == nil {
		t.Fatal("CNPG lacks a server-only admission listener")
	}
	for _, path := range []string{dbordereffect.AdmissionPath, nativeadmission.NativeCreatePath, nativeadmission.ManagedHTTPSCreatePath} {
		if got := managedHTTPSFixtureReview(t, server, path, []byte("{}")).Code; got != http.StatusBadRequest {
			t.Fatalf("malformed %s review returned %d", path, got)
		}
	}
}

func TestDatabaseInstallationAdmissionRejectsReplacedActorsAndNamespace(t *testing.T) {
	for _, change := range []string{"missing uid", "changed namespace", "replaced writer", "other pod", "other Pod uid", "other SA"} {
		t.Run(change, func(t *testing.T) {
			f := newManagedHTTPSRuntimeFixture(t)
			w := f.workload
			w.config.DatabaseOrderRegistry = &assignmentDatabaseOrderRegistry{InfraNamespaceUID: databaseInstallationFixtureNamespaceUID, RequiredPlatforms: []string{"linux/amd64"}}
			switch change {
			case "missing uid":
				w.config.DatabaseOrderRegistry.InfraNamespaceUID = ""
			case "changed namespace":
				w.config.DatabaseOrderRegistry.InfraNamespaceUID = managedHTTPSFixtureNS
			case "replaced writer":
				jwt := installationAPITokenFixture(t, func(claims map[string]any) {
					claims["kubernetes.io"].(map[string]any)["serviceaccount"].(map[string]string)["uid"] = managedHTTPSFixtureNS
				})
				w.effectCredential = func(context.Context) (string, error) { return jwt, nil }
			case "other pod":
				w.tokenScope.podName = "different"
			case "other Pod uid":
				w.tokenScope.podUID = managedHTTPSFixtureNS
			case "other SA":
				w.tokenScope.serviceAccount = "iori-proxy"
			}
			if server, err := w.openNativeWorkloadAdmission(f.config, nil); err == nil || server != nil || w.databaseAdmission != nil {
				t.Fatal("opened a webhook with changed lifetime")
			}
		})
	}
}

func TestDatabaseOfferProjectionUsesBoundControllerAndIndependentToken(t *testing.T) {
	scope := installationKubernetesTokenScope{namespace: "prt-iori", serviceAccount: "iori-controller", podName: "iori-controller-1", podUID: installationFixturePodUID, issuer: installationFixtureIssuer, audience: installationFixtureIssuer}
	kube := controllerTokenRequest{ServiceAccount: scope.serviceAccount, Issuer: scope.issuer, TokenFile: databaseControllerMount + "token"}
	got, err := databaseOfferProjection(scope, kube, databaseOpenBaoOrigin)
	if err != nil || got.OpenBaoOrigin != databaseOpenBaoOrigin || got.PodName != scope.podName || got.PodUID != scope.podUID ||
		got.OpenBaoCAFile != databaseControllerMount+"openbao-root.crt" || got.KubernetesTokenFile != kube.TokenFile || got.OfferTokenFile != databaseControllerMount+"database-offer-token" {
		t.Fatalf("invalid projection: %v", err)
	}
	for _, change := range []string{"namespace", "role", "token", "origin", "audience"} {
		s, k, origin := scope, kube, databaseOpenBaoOrigin
		switch change {
		case "namespace":
			s.namespace = "prt-openbao"
		case "role":
			s.serviceAccount = "iori-proxy"
			k.ServiceAccount = s.serviceAccount
		case "token":
			k.TokenFile = got.OfferTokenFile
		case "origin":
			origin = "https://example.test"
		case "audience":
			s.audience = "other"
		}
		if _, err := databaseOfferProjection(s, k, origin); err == nil {
			t.Fatalf("accepted %s drift", change)
		}
	}
}

func TestDatabaseInstallationGateDoesNotCacheFailedProbesOrBlockDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	var calls atomic.Int32
	first := make(chan struct{})
	probes := databaseInstallationChecks{
		registry: func(ctx context.Context) error {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("registry without a deadline")
			}
			return nil
		},
		bao: func(ctx context.Context) (time.Time, error) {
			switch calls.Add(1) {
			case 1:
				select {
				case <-first:
				case <-ctx.Done():
					return time.Time{}, ctx.Err()
				}
				return time.Time{}, errors.New("private upstream detail")
			case 2:
				return time.Now().Add(-time.Second), nil
			default:
				return time.Now().Add(time.Second), nil
			}
		},
	}
	seen := make(chan error, 10)
	discoveryFailed := errors.New("discovery failure")
	run := func(ctx context.Context, _ func(assignmentcontroller.Event), observe func(error)) error {
		observe(nil)
		if err := <-seen; !errors.Is(err, errDatabaseInstallationPending) {
			t.Fatalf("premature readiness: %v", err)
		}
		observe(discoveryFailed)
		if err := <-seen; !errors.Is(err, discoveryFailed) {
			t.Fatalf("lost discovery failure: %v", err)
		}
		close(first)
		for calls.Load() < 3 && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		select {
		case <-seen:
			t.Fatal("successful check erased a later discovery failure")
		default:
		}
		for ctx.Err() == nil {
			observe(nil)
			if err := <-seen; err == nil {
				break
			} else if !errors.Is(err, errDatabaseInstallationPending) {
				t.Fatal(err)
			}
		}
		if calls.Load() != 3 || ctx.Err() != nil {
			t.Fatalf("startup retry count %d: %v", calls.Load(), ctx.Err())
		}
		observe(discoveryFailed)
		// A completed probe can notify us between the poll and its read.
		// The final notification must still be the newer discovery failure.
		var last error
		for len(seen) > 0 {
			last = <-seen
		}
		if !errors.Is(last, discoveryFailed) {
			t.Fatalf("discovery incorrectly latched: %v", last)
		}
		return nil
	}
	if err := probes.gate(run, 5*time.Millisecond)(ctx, nil, func(err error) { seen <- err }); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Fatalf("unexpected background checks after success: %d", calls.Load())
	}
}

func TestDatabaseInstallationReadyWhenChecksFinishAfterDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	start := make(chan struct{})
	seen := make(chan error, 3)
	checks := databaseInstallationChecks{
		registry: func(ctx context.Context) error {
			select {
			case <-start:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		bao: func(context.Context) (time.Time, error) { return time.Now().Add(2 * time.Second), nil },
	}
	run := func(ctx context.Context, _ func(assignmentcontroller.Event), observe func(error)) error {
		observe(nil)
		if err := <-seen; err != errDatabaseInstallationPending {
			t.Fatalf("got %v before SQL could complete", err)
		}
		close(start)
		select {
		case err := <-seen:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := checks.gate(run, time.Second)(ctx, nil, func(err error) { seen <- err }); err != nil {
		t.Fatal(err)
	}
}

func TestDatabaseInstallationStopsOutstandingChecksOnShutdown(t *testing.T) {
	start, stop := make(chan struct{}), make(chan struct{})
	checks := databaseInstallationChecks{
		registry: func(ctx context.Context) error { close(start); <-ctx.Done(); close(stop); return ctx.Err() },
		bao:      func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil },
	}
	stopRun := errors.New("scheduler stopped")
	run := func(ctx context.Context, _ func(assignmentcontroller.Event), observe func(error)) error {
		select {
		case <-start:
			return stopRun
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := checks.gate(run, time.Second)(t.Context(), nil, func(error) { t.Error("unexpected readiness") }); !errors.Is(err, stopRun) {
		t.Fatal(err)
	}
	select {
	case <-stop:
	default:
		t.Fatal("run returned before the registry client stopped")
	}
}

func TestDatabaseInstallationFailuresDoNotExposeUpstreamErrors(t *testing.T) {
	private := errors.New("sensitive upstream response")
	checks := databaseInstallationChecks{registry: func(context.Context) error { return private }, bao: func(context.Context) (time.Time, error) { return time.Now().Add(time.Second), nil }}
	if err := checks.confirm(t.Context()); err != errDatabaseInstallationRegistry {
		t.Fatalf("exposed registrar error: %v", err)
	}
	checks.registry = func(context.Context) error { return nil }
	checks.bao = func(context.Context) (time.Time, error) { return time.Time{}, private }
	if err := checks.confirm(t.Context()); err != errDatabaseInstallationBao {
		t.Fatalf("exposed OpenBao error: %v", err)
	}
}
