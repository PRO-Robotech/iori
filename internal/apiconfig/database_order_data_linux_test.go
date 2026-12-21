//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/referencemeta"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDatabaseDataBrokerChecksFederatedIdentityAndFullDeclaration(t *testing.T) {
	for _, scenario := range []string{"approved", "different service account", "different OAuth client", "different installation", "different cluster", "stale revision",
		"slot removed", "revoked", "stale sibling", "changed enrollment", "wrong digest", "expired", "unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			f := newDatabaseMetadataProviderFixture(t)
			s := metadataDispatchWorkload(f.selection.Scope).Query.Scope
			s.ClusterID = f.selection.ClusterID
			source := databaseidentity.SourceID(s.InstallationID, s.AccountID, s.ProjectID, s.ApplicationID, s.EnvironmentID, "primary")
			version := databaseidentity.RegisteredVersion(time.Unix(1735000000, 1000))
			selectors := []referencemeta.DatabaseWorkloadSelector{
				{Slot: "DB_CA", SourceID: source, Version: version, Key: "ca"},
				{Slot: "DB_DSN", SourceID: source, Version: version, Key: "dsn"},
			}
			var facts []referencemeta.DatabaseWorkloadBinding
			component := f.target.Current.Spec.Components[0]
			for _, selector := range selectors {
				component.Bindings = append(component.Bindings, &ioriv1.EnvBinding{Kind: "database", EnvName: selector.Slot, Key: selector.Key,
					Ref: &ioriv1.ExternalRef{Id: selector.SourceID, Version: selector.Version}})
				facts = append(facts, referencemeta.DatabaseWorkloadBinding{Selector: selector, Vault: f.selection.Vault,
					Reference:  workloaddelivery.Reference{Path: f.session.VaultPathPrefix + "/" + source, Version: "1"},
					Enrollment: f.session.Enrollment, SourceRevision: "1", SourceDigest: foreignDatabaseProfileDigest})
			}
			digest, err := facts[1].BindingDigest()
			if err != nil {
				t.Fatal(err)
			}
			request := dborderowner.OpenBaoDatabaseDataAccess{Scope: s, ServiceAccountID: f.selection.ServiceAccountID, ClientID: f.selection.ClientID,
				Selector: selectors[1], BindingDigest: digest, Vault: f.selection.Vault, Path: facts[1].Reference.Path, Version: "1",
				Enrollment: f.session.Enrollment, EvidenceExpiresAt: time.Now().Add(time.Second)}
			switch scenario {
			case "different service account":
				request.ServiceAccountID = "sva00000000000000007"
			case "different OAuth client":
				request.ClientID = "soc00000000000000007"
			case "different installation":
				request.Scope.InstallationID = "foreign"
			case "different cluster":
				request.Scope.ClusterID = "another-cluster"
			case "stale revision":
				request.Scope.Revision = "2"
			case "slot removed":
				component.Bindings = component.Bindings[:1]
			case "changed enrollment":
				request.Enrollment.NamespaceID = "other"
			case "wrong digest":
				request.BindingDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			}
			calls := 0
			b := databaseDataBroker{installation: s.InstallationID, directory: f.directory, observe: func(ctx context.Context, q referencemeta.DatabaseWorkloadQuery) ([]referencemeta.DatabaseWorkloadBinding, time.Time, error) {
				calls++
				d, ok := ctx.Deadline()
				if !ok || d.After(request.EvidenceExpiresAt) || q.Scope != s || q.ClientID != f.selection.ClientID || q.ServiceAccountID != f.selection.ServiceAccountID || !slices.Equal(q.Selectors, selectors) {
					t.Fatal("broker changed the registered principal, declaration or deadline")
				}
				until := time.Now().Add(time.Minute)
				switch scenario {
				case "revoked":
					return nil, until, nil
				case "stale sibling":
					facts[0].Selector.Version = "other"
				case "expired":
					until = time.Now().Add(-time.Second)
				case "unavailable":
					return nil, time.Time{}, dborderowner.ErrUnavailable
				}
				return facts, until, nil
			}}
			before := time.Now()
			got, err := b.authorize(t.Context(), request)
			if scenario == "approved" {
				if err != nil || got.Access != request || got.MeasuredAt.Before(before) || !got.ExpiresAt.Equal(request.EvidenceExpiresAt) || calls != 1 {
					t.Fatalf("incorrect delegation %v, calls=%d", err, calls)
				}
			} else if !errors.Is(err, dborderowner.ErrUnavailable) || got != (dborderowner.OpenBaoDatabaseDataAuthorization{}) {
				t.Fatal("unexpected data authority")
			}
			switch scenario {
			case "different service account", "different OAuth client", "different installation", "stale revision", "slot removed":
				if calls != 0 {
					t.Fatal("wrong identity or declaration reached the metadata owner")
				}
			}
		})
	}
}
