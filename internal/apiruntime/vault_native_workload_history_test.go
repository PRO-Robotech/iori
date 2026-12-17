// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiruntime

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/service"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultgrant"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
)

func TestNativeWorkloadHistoryDistinguishesKnownRetiredKeysFromTheCurrentKey(t *testing.T) {
	const audience = "urn:iori:workload"
	const cluster = "kind-iori"
	address := store.Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001", ApplicationID: "iap-00000000000000001"}
	pin := service.VaultWorkloadInstallation{ControllerHomeAccountID: "acc00000000000000002",
		ControllerSubjectID: "sva00000000000000002", TargetID: "workloads"}
	now := time.Now().UTC().Truncate(time.Second)
	previous := store.WorkloadEnrollmentHistoryEntry{Address: address, ServiceAccountID: "sva00000000000000001",
		ClientID: "soc00000000000000001", Generation: 1, ExpiresAt: now.Add(time.Hour)}
	current := previous
	current.Generation, current.ClientID = 2, "soc00000000000000002"
	chosen := store.WorkloadEnrollment{Address: address, ClusterID: cluster, Audience: audience, ServiceAccountID: current.ServiceAccountID,
		ClientID: current.ClientID, NativeSourceVersion: now, ExpiresAt: current.ExpiresAt}
	for _, tc := range []struct {
		name            string
		modify          func(*store.WorkloadEnrollment, *store.WorkloadEnrollmentHistoryEntry)
		gone, readError bool
		currentRetired  bool
		wantError       bool
	}{
		{name: "rotation or transfer preserves the current key"},
		{name: "registration withdrawn", gone: true, currentRetired: true},
		{name: "current key expired", currentRetired: true, modify: func(s *store.WorkloadEnrollment, row *store.WorkloadEnrollmentHistoryEntry) {
			row.ExpiresAt = now.Add(-time.Second)
			s.ExpiresAt = row.ExpiresAt
		}},
		{name: "current selection unavailable", readError: true, wantError: true},
		{name: "contradictory exact key", wantError: true, modify: func(s *store.WorkloadEnrollment, _ *store.WorkloadEnrollmentHistoryEntry) {
			s.Audience = "urn:another:profile"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected, row := chosen, current
			if tc.modify != nil {
				tc.modify(&selected, &row)
			}
			resolver := nativeWorkloadProjection{config: NativeWorkloadProjectionConfig{Installation: pin}, cluster: cluster, audience: audience,
				historyStore: nativeHistoryReader(func(_ context.Context, p store.WorkloadEnrollmentInstallation, offset string, limit int,
				) ([]store.WorkloadEnrollmentHistoryEntry, error) {
					if p.ControllerHomeAccountID != pin.ControllerHomeAccountID || p.ControllerSubjectID != pin.ControllerSubjectID ||
						p.TargetID != pin.TargetID || p.ClusterID != cluster || p.Audience != audience || offset != "" || limit < 2 ||
						limit > store.MaxWorkloadEnrollmentHistoryPage {
						t.Errorf("wrong installation history scope: %+v %q %d", p, offset, limit)
					}
					return []store.WorkloadEnrollmentHistoryEntry{previous, row}, nil
				}),
				enrollments: nativeEnrollmentReader(func(_ context.Context, got store.Address, scope string) (*store.WorkloadEnrollment, error) {
					if got != address || scope != cluster {
						t.Errorf("wrong current enrollment scope: %+v %q", got, scope)
					}
					if tc.readError {
						return nil, store.ErrWALUnavailable
					}
					if tc.gone {
						return nil, nil
					}
					return &selected, nil
				}),
			}
			page, err := resolver.history(t.Context(), "")
			if tc.wantError {
				if !errors.Is(err, vaultkv.ErrUnavailable) || page.Entries != nil || page.NextClientID != "" {
					t.Fatalf("uncertain history became an authorized page: %+v %v", page, err)
				}
				return
			}
			if err != nil || len(page.Entries) != 2 || !page.Entries[0].Retired || page.Entries[1].Retired != tc.currentRetired ||
				page.Entries[0].ClientID != previous.ClientID || page.Entries[1].ClientID != current.ClientID {
				t.Fatalf("wrong retirement proof: %+v %v", page, err)
			}
		})
	}
}

func TestNativeApplicationWorkloadHistoryUsesExactScopeAndPreservesCurrentKey(t *testing.T) {
	scope := vaultgrant.NativeWorkloadApplication{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001"}
	application, _ := nativeWorkloadApplicationAddress(scope)
	pin := service.VaultWorkloadInstallation{ControllerHomeAccountID: "acc00000000000000002",
		ControllerSubjectID: "sva00000000000000002", TargetID: "workloads"}
	installation := store.WorkloadEnrollmentInstallation{ControllerHomeAccountID: pin.ControllerHomeAccountID,
		ControllerSubjectID: pin.ControllerSubjectID, TargetID: pin.TargetID, ClusterID: "kind-iori", Audience: "urn:iori:workload"}
	now := time.Now().UTC().Truncate(time.Second)
	cursor := "soc00000000000000001"
	for _, name := range []string{"same application after controller transfer", "foreign application", "foreign account", "stale cursor", "enrollment authority unavailable"} {
		t.Run(name, func(t *testing.T) {
			row := store.WorkloadEnrollmentHistoryEntry{Address: application, ServiceAccountID: "sva00000000000000001",
				ClientID: "soc00000000000000002", Generation: 2, ExpiresAt: now.Add(time.Hour)}
			invalid := true
			switch name {
			case "foreign application":
				row.Address.ApplicationID = "iap-00000000000000002"
			case "foreign account":
				row.Address.AccountID = "acc00000000000000003"
			case "stale cursor":
				row.ClientID = cursor
			default:
				invalid = false
			}
			resolver := nativeWorkloadProjection{config: NativeWorkloadProjectionConfig{Installation: pin}, cluster: installation.ClusterID,
				audience: installation.Audience, historyStore: scopedNativeHistoryReader{read: func(_ context.Context, gotPin store.WorkloadEnrollmentInstallation,
					address store.Address, after string, limit int) ([]store.WorkloadEnrollmentHistoryEntry, error) {
					if gotPin != installation || address != application || after != cursor || limit != nativeWorkloadHistoryPageSize {
						t.Fatalf("wrong scoped history query: %+v %+v %q %d", gotPin, address, after, limit)
					}
					return []store.WorkloadEnrollmentHistoryEntry{row}, nil
				}},
				enrollments: nativeEnrollmentReader(func(_ context.Context, got store.Address, cluster string) (*store.WorkloadEnrollment, error) {
					if invalid || got != application || cluster != installation.ClusterID {
						t.Errorf("invalid scoped history reached enrollment authority: %+v %q", got, cluster)
					}
					if name == "enrollment authority unavailable" {
						return nil, store.ErrWALUnavailable
					}
					return &store.WorkloadEnrollment{Address: application, ClusterID: cluster, Audience: installation.Audience,
						ServiceAccountID: row.ServiceAccountID, ClientID: row.ClientID, NativeSourceVersion: now, ExpiresAt: row.ExpiresAt}, nil
				}),
			}
			page, err := resolver.applicationHistory(t.Context(), scope, cursor)
			if invalid || name == "enrollment authority unavailable" {
				if !errors.Is(err, vaultkv.ErrUnavailable) || len(page.Entries) != 0 || page.NextClientID != "" {
					t.Fatalf("uncertain application history produced a page: %+v %v", page, err)
				}
				return
			}
			if err != nil || len(page.Entries) != 1 || page.Entries[0].Retired || page.Entries[0].SelectedClientID != row.ClientID {
				t.Fatalf("current enrollment lost after controller transfer: %+v %v", page, err)
			}
		})
	}
}

type scopedNativeHistoryReader struct {
	nativeWorkloadHistoryStore
	read func(context.Context, store.WorkloadEnrollmentInstallation, store.Address, string, int) ([]store.WorkloadEnrollmentHistoryEntry, error)
}

func (f scopedNativeHistoryReader) ListApplicationWorkloadEnrollmentHistory(ctx context.Context, p store.WorkloadEnrollmentInstallation, address store.Address,
	after string, limit int,
) ([]store.WorkloadEnrollmentHistoryEntry, error) {
	return f.read(ctx, p, address, after, limit)
}

type nativeHistoryReader func(context.Context, store.WorkloadEnrollmentInstallation, string, int) ([]store.WorkloadEnrollmentHistoryEntry, error)

func (f nativeHistoryReader) ListInstallationWorkloadEnrollmentHistory(ctx context.Context, p store.WorkloadEnrollmentInstallation, after string, limit int,
) ([]store.WorkloadEnrollmentHistoryEntry, error) {
	return f(ctx, p, after, limit)
}
