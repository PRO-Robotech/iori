// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/vaultprojection"
)

func TestHumanPassReconcilesEveryRetainedEnrollmentWithoutWorkloadKeys(t *testing.T) {
	const (
		primary = "primary-client"
		user1   = "user:usr00000000000000001"
		user2   = "user:usr00000000000000002"
		account = "service_account:sva00000000000000001"
	)
	config := splitProjectionTestConfig()
	roster := splitTestRoster{
		enrollments: []vaultgrant.ProjectionIntentEnrollment{
			{AccountID: "account", ProjectID: "project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg", SubjectID: user1, PrimaryClientID: primary},
			{AccountID: "account", ProjectID: "project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-0123456789abcdefg", SubjectID: user2, PrimaryClientID: primary},
			{AccountID: "account", ProjectID: "project", ApplicationID: "iap-0123456789abcdefg", EnvironmentID: "ien-123456789abcdefgh", SubjectID: user1, PrimaryClientID: primary},
		},
		pending:   make(map[vaultgrant.ProjectionIntentEnrollment]int),
		published: make(map[vaultgrant.ProjectionIntentEnrollment]int),
	}
	var previous vaultprojection.HumanCatalogOrder
	for range 2 {
		source, err := vaultprojection.NewHumanCatalogSource(t.Context(), config, primary, "vault-client", &roster, &roster, &roster, &roster)
		if err != nil {
			t.Fatal(err)
		}
		if err := projectionHumanPass.verifyInventory(config, source); err != nil {
			t.Fatal(err)
		}
		if err := projectionWorkloadPass.verifyInventory(config, source); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
			t.Fatalf("workload pass accepted the user roster: %v", err)
		}
		mixed := config
		mixed.WorkloadClients = map[string]string{account: "soc00000000000000001"}
		if err := projectionHumanPass.verifyInventory(mixed, source); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
			t.Fatalf("human pass accepted a workload policy: %v", err)
		}
		journal := &splitTestJournal{}
		writer, err := vaultprojection.NewReconciler(config, journal, splitTestNative{}, source)
		if err != nil {
			t.Fatal(err)
		}
		source.PrioritizeNewHumanScopes(&previous)
		if err := writer.ReconcileCatalog(t.Context(), source); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
			t.Fatalf("unexpected journal result: %v", err)
		}
		if !slices.Equal(journal.subjects, []string{user1, user2}) {
			t.Fatalf("a subject was omitted or duplicated: %v", journal.subjects)
		}
	}
	if roster.reads != 2 {
		t.Fatalf("retained roster read %d times, want twice", roster.reads)
	}
	for _, scope := range roster.enrollments {
		if roster.pending[scope] != 4 || roster.published[scope] != 4 {
			t.Fatalf("scope did not receive a fresh inventory and recheck on both passes: %+v", scope)
		}
	}
	roster.enrollments[0].SubjectID = account
	if _, err := vaultprojection.NewHumanCatalogSource(t.Context(), config, primary, "vault-client", &roster, &roster, &roster, &roster); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
		t.Fatalf("human roster admitted a service account: %v", err)
	}
}

func TestWorkloadPassResolvesWithdrawnKeysOutsideTheActorCatalog(t *testing.T) {
	const (
		subject = "service_account:sva00000000000000001"
		client  = "soc00000000000000002"
		retired = "soc00000000000000001"
	)
	config := splitProjectionTestConfig()
	keys := []vaultgrant.NativeWorkloadKey{
		{AccountID: "account", ProjectID: "project", ApplicationID: "app", SubjectID: subject, ClientID: retired, Generation: 1, Retired: true},
		{AccountID: "account", ProjectID: "project", ApplicationID: "app", SubjectID: subject, ClientID: client, Generation: 2, Retired: true},
	}
	reads := 0
	keyReader := nativeKeyReadFunc(func(context.Context, string) (vaultgrant.NativeWorkloadKeyPage, error) {
		reads++
		return vaultgrant.NativeWorkloadKeyPage{Entries: slices.Clone(keys)}, nil
	})
	history, clients, retiredClients, err := loadNativeWorkloadKeyHistory(t.Context(), keyReader, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	config.WorkloadClients, config.RetiredWorkloadClients = clients, retiredClients
	catalog, err := vaultprojection.NewCatalogSource(config, vaultprojection.Catalog{Version: 1, Subjects: []vaultprojection.CatalogSubject{}},
		map[string]string{}, &splitTestRoster{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	history.base = catalog
	if err := projectionWorkloadPass.verifyInventory(config, catalog); err != nil {
		t.Fatal(err)
	}
	journal := &splitTestJournal{}
	writer, err := vaultprojection.NewReconciler(config, journal, splitTestNative{}, history)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.ReconcileCatalog(t.Context(), catalog); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
		t.Fatalf("unexpected journal result: %v", err)
	}
	if !slices.Equal(journal.subjects, []string{subject}) || reads != 2 || !slices.Equal(retiredClients[subject], []string{retired}) {
		t.Fatalf("withdrawn workload was not reconciled with its retired policy: %v, %d reads, %v", journal.subjects, reads, retiredClients)
	}
	config.WorkloadClients = map[string]string{"user:usr00000000000000001": client}
	config.RetiredWorkloadClients = nil
	if _, err := vaultprojection.NewReconciler(config, journal, splitTestNative{}, history); !errors.Is(err, vaultprojection.ErrProjectionUnavailable) {
		t.Fatalf("workload writer admitted a user key: %v", err)
	}
}

func splitProjectionTestConfig() vaultprojection.Config {
	return vaultprojection.Config{InstallationID: "fixture", ProfileDigest: "sha256:" + strings.Repeat("5", 64), HumanPolicies: true,
		Endpoint: vaultkv.Endpoint{Origin: "https://vault.example", KVMount: "secret/iori", AuthMode: vaultkv.AuthProtectedOAuth}}
}

type splitTestRoster struct {
	vaultgrant.ProjectionCandidateSource
	enrollments []vaultgrant.ProjectionIntentEnrollment
	pending     map[vaultgrant.ProjectionIntentEnrollment]int
	published   map[vaultgrant.ProjectionIntentEnrollment]int
	reads       int
}

func (s *splitTestRoster) ReadHumanProjectionPage(context.Context, vaultgrant.HumanProjectionRequest) (*vaultgrant.HumanProjectionPage, error) {
	s.reads++
	return &vaultgrant.HumanProjectionPage{Enrollments: s.enrollments}, nil
}

func (s *splitTestRoster) ReadPendingCandidates(_ context.Context, request vaultgrant.PendingProjectionRequest) ([]vaultgrant.ProjectionCandidateSelector, error) {
	s.pending[request.Scope]++
	return []vaultgrant.ProjectionCandidateSelector{}, nil
}

func (s *splitTestRoster) ReadPublishedVersions(_ context.Context, request vaultgrant.PublishedProjectionRequest) (*vaultgrant.PublishedProjectionPage, error) {
	s.published[request.Scope]++
	return nil, nil
}

type splitTestJournal struct {
	vaultprojection.ApplyJournal
	subjects []string
}

func (j *splitTestJournal) ReadApplied(_ context.Context, key vaultprojection.ProjectionKey) (vaultprojection.Revision, error) {
	j.subjects = append(j.subjects, key.SubjectID)
	return vaultprojection.Revision{}, vaultprojection.ErrProjectionUnavailable
}

type splitTestNative struct{ vaultprojection.NativeWriter }

func (splitTestNative) VerifyHumanProjectionIdentity(context.Context, string) error { return nil }

func (splitTestNative) VerifyWorkloadProfile(context.Context) error { return nil }
