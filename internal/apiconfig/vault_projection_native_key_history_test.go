// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func TestProjectionWriterUsesDiscoveredClientsForFirstApplication(t *testing.T) {
	const subject = "service_account:sva00000000000000001"
	const client = "soc00000000000000001"
	var cfg vaultProjectionOwnerConfig
	catalog := new(vaultprojection.CatalogSource)
	cfg.Vault.workloadClients = map[string]string{}
	empty, source, err := cfg.writerInventory(catalog, nil)
	if err != nil || len(empty.WorkloadClients) != 0 || source != catalog {
		t.Fatal("the empty installation must verify only the installed profile")
	}

	record := vaultgrant.NativeWorkloadKey{
		AccountID: "account", ProjectID: "project", ApplicationID: "app", SubjectID: subject,
		ClientID: client, SelectedClientID: client, Generation: 1,
	}
	reader := nativeKeyReadFunc(func(context.Context, string) (vaultgrant.NativeWorkloadKeyPage, error) {
		return vaultgrant.NativeWorkloadKeyPage{Entries: []vaultgrant.NativeWorkloadKey{record}}, nil
	})
	cfg.nativeKeyHistory, cfg.Vault.workloadClients, cfg.Vault.retiredWorkloadClients, err =
		loadNativeWorkloadKeyHistory(t.Context(), reader, map[string]string{subject: client}, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, desired, err := cfg.writerInventory(catalog, nil)
	if err != nil || len(empty.WorkloadClients) != 0 || current.WorkloadClients[subject] != client ||
		desired != cfg.nativeKeyHistory || cfg.nativeKeyHistory.base != catalog {
		t.Fatal("writer omitted the newly enrolled application or its selection fence")
	}
	// Discovery can precede installation of the matching slot. Never grant
	// access based on the client record alone.
	if _, err := desired.ReadDesired(t.Context(), vaultprojection.ProjectionKey{SubjectID: subject}); err == nil {
		t.Fatal("accepted an application with no deployment slot")
	}
}

func TestNativeWorkloadKeyHistoryRechecksSelectionBeforeApplying(t *testing.T) {
	const subject = "service_account:sva00000000000000001"
	latest := vaultgrant.NativeWorkloadKey{AccountID: "account", ProjectID: "project", ApplicationID: "app",
		SubjectID: subject, ClientID: "key-two", SelectedClientID: "key-two", Generation: 2}
	old := latest
	old.ClientID, old.Generation, old.Retired = "key-one", 1, true
	currentSelection := "key-two"
	reader := nativeKeyReadFunc(func(_ context.Context, cursor string) (vaultgrant.NativeWorkloadKeyPage, error) {
		if cursor != "" {
			t.Fatalf("unexpected cursor %q", cursor)
		}
		past, chosen := old, latest
		past.SelectedClientID, chosen.SelectedClientID = currentSelection, currentSelection
		chosen.Retired = currentSelection != chosen.ClientID
		return vaultgrant.NativeWorkloadKeyPage{Entries: []vaultgrant.NativeWorkloadKey{past, chosen}}, nil
	})
	key := vaultprojection.ProjectionKey{SubjectID: subject}
	history, clients, retired, err := loadNativeWorkloadKeyHistory(t.Context(), reader, map[string]string{subject: latest.ClientID}, nil)
	if err != nil || clients[subject] != latest.ClientID || !slices.Equal(retired[subject], []string{old.ClientID}) {
		t.Fatalf("wrong catalog plan: %v %v %v", clients, retired, err)
	}
	history.base = nativeDesiredReadFunc(func(_ context.Context, target vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
		return vaultprojection.Desired{Key: target, WorkloadClientID: latest.ClientID,
			Rules: []vaultgrant.ACLProfile{{Path: "example", Capability: "read"}}}, nil
	})
	desired, err := history.ReadDesired(t.Context(), key)
	if err != nil || len(desired.Rules) != 1 || !slices.Equal(desired.RetiredWorkloadClientIDs, retired[subject]) {
		t.Fatalf("unexpected policy to apply: %+v %v", desired, err)
	}
	currentSelection = "key-three"
	if _, err := history.ReadDesired(t.Context(), key); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
		t.Fatalf("new selection did not fence the previous pass: %v", err)
	}
	history, clients, _, err = loadNativeWorkloadKeyHistory(t.Context(), reader, nil, nil)
	if err != nil || len(clients) != 0 {
		t.Fatalf("a current SOC without a candidate was treated as withdrawn: %v %v", clients, err)
	}
	currentSelection = ""
	history, clients, _, err = loadNativeWorkloadKeyHistory(t.Context(), reader, nil, nil)
	if err != nil || clients[subject] != latest.ClientID {
		t.Fatalf("confirmed withdrawal did not retain the physical anchor: %v %v", clients, err)
	}
	desired, err = history.ReadDesired(t.Context(), key)
	if err != nil || desired.WorkloadClientID != latest.ClientID || len(desired.Rules) != 0 {
		t.Fatalf("wrong explicit empty policy: %+v %v", desired, err)
	}
	currentSelection = "key-three"
	if _, err := history.ReadDesired(t.Context(), key); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
		t.Fatalf("renewed selection did not fence the pending withdrawal: %v", err)
	}
}

type nativeKeyReadFunc func(context.Context, string) (vaultgrant.NativeWorkloadKeyPage, error)

func (f nativeKeyReadFunc) ReadNativeWorkloadKeys(ctx context.Context, cursor string) (vaultgrant.NativeWorkloadKeyPage, error) {
	return f(ctx, cursor)
}

type nativeDesiredReadFunc func(context.Context, vaultprojection.ProjectionKey) (vaultprojection.Desired, error)

func (f nativeDesiredReadFunc) ReadDesired(ctx context.Context, key vaultprojection.ProjectionKey) (vaultprojection.Desired, error) {
	return f(ctx, key)
}
