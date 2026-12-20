// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dborderbridge

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestNativePublicationAuthorityJoinsFreshEvidence(t *testing.T) {
	r, f, pair := registryFixture(t)
	pin, err := r.Workload.pin()
	if err != nil {
		t.Fatal(err)
	}
	key := dborderowner.Key{Scope: pair.Scope, RequestID: "primary"}
	subject := "service_account:" + r.ControllerID
	sources, err := projectTarget(f.target, key.Scope, subject, pin)
	if err != nil || len(sources) != 1 {
		t.Fatalf("invalid fixture target: %v", err)
	}
	admission, proof, err := f.Admit(t.Context(), sources[0])
	if err != nil {
		t.Fatal(err)
	}
	publication := dborderowner.Publication{Key: key, AttemptID: admission.AttemptID, Resources: f.resources, Vault: f.vault,
		Enrollment: databaseidentity.OpenBaoEnrollment{Generation: bridgeAttempt, NamespaceID: "provider", MountAccessor: "kv_provider"}}
	accepted, err := f.Accept(t.Context(), admission, proof)
	if err != nil {
		t.Fatal(err)
	}
	order := dborderowner.Order{Accepted: accepted, Resources: &f.resources, Publication: &publication}
	approval := store.WALApproval{Generation: 17, Standby: "current-standby"}
	serverSPKI := sha256.Sum256([]byte("OpenBao"))
	const liveServiceAccountID, liveClientID = "sva00000000000000002", "soc00000000000000003"
	f.target.LiveWorkloadIdentity.ServiceAccountId = liveServiceAccountID
	f.target.LiveWorkloadIdentity.ClientId = liveClientID

	for _, tc := range []struct {
		name string
		edit func(*NativePublicationAuthority, *dborderowner.Key)
		want error
	}{
		{name: "current"},
		{name: "foreign scope", want: dborderowner.ErrDenied, edit: func(_ *NativePublicationAuthority, key *dborderowner.Key) {
			key.Scope.Address.EnvironmentID = "ien-00000000000000002"
		}},
		{name: "same database after a later image revision", edit: func(_ *NativePublicationAuthority, _ *dborderowner.Key) {
			f.target.Current.Revision++
			f.target.Target.Revision = proto.Int64(f.target.Current.Revision)
			updateInstallationSpec(t, f.target, func(declared *ioriv1.ApplicationSpec) {
				declared.Components[0].Image = "registry.example/upgrade@" + bridgeDigest
			})
			if f.target.Current.SpecDigest == admission.SpecDigest {
				t.Fatal("fixture did not change the image")
			}
		}},
		{name: "conflicting digest at admitted revision", want: dborderowner.ErrDenied, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			a.readOrder = func(context.Context, dborderowner.Key) (dborderowner.Order, store.WALApproval, error) {
				other := order
				other.Accepted.SpecDigest = bridgeDigest
				return other, approval, nil
			}
		}},
		{name: "accepted future spec", want: dborderowner.ErrDenied, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			a.readOrder = func(context.Context, dborderowner.Key) (dborderowner.Order, store.WALApproval, error) {
				stale := order
				stale.Accepted.SpecRevision++
				return stale, approval, nil
			}
		}},
		{name: "revision changed during provider read", want: dborderowner.ErrDenied, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			read := a.profile.ReadProvider
			a.profile.ReadProvider = func(ctx context.Context) (NativeDatabaseProviderObservation, error) {
				f.target.Current.Revision++
				f.target.Target.Revision = proto.Int64(f.target.Current.Revision)
				return read(ctx)
			}
		}},
		{name: "workload service account changed at the same assignment and revision", want: dborderowner.ErrDenied, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			read := a.profile.ReadProvider
			a.profile.ReadProvider = func(ctx context.Context) (NativeDatabaseProviderObservation, error) {
				f.target.LiveWorkloadIdentity.ServiceAccountId = "sva00000000000000004"
				return read(ctx)
			}
		}},
		{name: "workload client changed at the same assignment and revision", want: dborderowner.ErrDenied, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			read := a.profile.ReadProvider
			a.profile.ReadProvider = func(ctx context.Context) (NativeDatabaseProviderObservation, error) {
				f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000005"
				return read(ctx)
			}
		}},
		{name: "controller authorization changed", want: dborderowner.ErrDenied, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			read := a.profile.ReadProvider
			a.profile.ReadProvider = func(ctx context.Context) (NativeDatabaseProviderObservation, error) {
				f.home = "another-installation-home"
				return read(ctx)
			}
		}},
		{name: "workload client replaced while confirming the last WAL read", want: dborderowner.ErrDenied, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			read := a.readOrder
			calls := 0
			a.readOrder = func(ctx context.Context, key dborderowner.Key) (dborderowner.Order, store.WALApproval, error) {
				calls++
				if calls == 2 {
					f.target.LiveWorkloadIdentity.ClientId = "soc00000000000000005"
				}
				return read(ctx, key)
			}
		}},
		{name: "WAL generation changed", want: dborderowner.ErrUnavailable, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			read := a.readOrder
			reads := 0
			a.readOrder = func(ctx context.Context, key dborderowner.Key) (dborderowner.Order, store.WALApproval, error) {
				order, current, err := read(ctx, key)
				current.Generation += uint64(reads)
				reads++
				return order, current, err
			}
		}},
		{name: "provider enrollment changed", want: dborderowner.ErrDenied, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			read := a.profile.ReadProvider
			a.profile.ReadProvider = func(ctx context.Context) (NativeDatabaseProviderObservation, error) {
				current, err := read(ctx)
				current.Enrollment.MountAccessor = "kv_other"
				return current, err
			}
		}},
		{name: "provider evidence expired", want: dborderowner.ErrUnavailable, edit: func(a *NativePublicationAuthority, _ *dborderowner.Key) {
			read := a.profile.ReadProvider
			a.profile.ReadProvider = func(ctx context.Context) (NativeDatabaseProviderObservation, error) {
				current, err := read(ctx)
				current.ValidUntil = time.Now().Add(-time.Second)
				return current, err
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := proto.CloneOf(f.target)
			home := f.home
			t.Cleanup(func() { f.target, f.home = original, home })
			until := time.Now().Add(2 * time.Second).UTC()
			f.target.LiveWorkloadIdentity.ExpiresAt = timestamppb.New(until)
			asked := key
			var reads, providerReads int
			a := &NativePublicationAuthority{installation: pin, subject: subject, serverSPKI: serverSPKI,
				profile: NativeDatabaseProviderProfileSession{Scope: key.Scope, ClusterID: f.resources.ClusterID,
					ProviderNamespaceUID: f.resources.NamespaceUID, Vault: f.vault, ReadTarget: r.ReadTarget,
					ReadProvider: func(ctx context.Context) (NativeDatabaseProviderObservation, error) {
						providerReads++
						return NativeDatabaseProviderObservation{Enrollment: publication.Enrollment, ValidUntil: until.Add(-time.Second)}, ctx.Err()
					}},
				readOrder: func(ctx context.Context, input dborderowner.Key) (dborderowner.Order, store.WALApproval, error) {
					reads++
					if input != key {
						t.Fatal("queried an order outside the request")
					}
					return order, approval, ctx.Err()
				},
			}
			if tc.edit != nil {
				tc.edit(a, &asked)
			}
			started := time.Now()
			got, err := a.Read(t.Context(), asked)
			if !errors.Is(err, tc.want) {
				t.Fatalf("expected %v, got %v", tc.want, err)
			}
			if tc.want != nil {
				if got != (NativePublicationObservation{}) || (asked != key && (reads != 0 || providerReads != 0)) {
					t.Fatalf("exposed evidence on a rejected read: %+v", got)
				}
				return
			}
			if got.Publication != publication || got.DecisionID != admission.DecisionID || got.AssignmentID != r.Workload.TargetID || got.AssignmentGeneration != admission.AssignmentGeneration ||
				got.AssignmentRevision != f.target.Current.Revision || got.WALGeneration != approval.Generation || got.ServerSPKISHA256 != serverSPKI ||
				got.WorkloadServiceAccountID != liveServiceAccountID || got.WorkloadClientID != liveClientID ||
				got.ObservedAt.Before(started) || got.ObservedAt.After(time.Now()) || !got.ValidUntil.Equal(until.Add(-time.Second)) || reads != 2 || providerReads != 1 {
				t.Fatalf("lost authoritative facts or boundary confirmations: %+v, %d/%d", got, reads, providerReads)
			}
		})
	}
}

func TestNativeInitialBindingRequiresOneUnpublishedResourcePin(t *testing.T) {
	for _, test := range []string{"ready", "unprovisioned", "concurrent publication", "new generation", "changed federation", "new resources", "wrong source", "expired provider", "failed WAL"} {
		t.Run(test, func(t *testing.T) {
			r, f, pair := registryFixture(t)
			pin, err := r.Workload.pin()
			if err != nil {
				t.Fatal(err)
			}
			subject := "service_account:" + r.ControllerID
			sources, err := projectTarget(f.target, pair.Scope, subject, pin)
			if err != nil || len(sources) != 1 {
				t.Fatalf("fixture target: %v", err)
			}
			key := sources[0].Key
			admission, proof, err := f.Admit(t.Context(), sources[0])
			if err != nil {
				t.Fatal(err)
			}
			accepted, err := f.Accept(t.Context(), admission, proof)
			if err != nil {
				t.Fatal(err)
			}
			addr := key.Scope.Address
			source := databaseidentity.SourceID(pair.Scope.InstallationID, addr.AccountID, addr.ProjectID, addr.ApplicationID, addr.EnvironmentID, key.RequestID)
			binding := f.binding
			binding.SourceID = source
			binding.Reference.Path = f.vault.KVMount + "/data/active/" + source
			order := dborderowner.Order{Accepted: accepted, Resources: &f.resources, ResourceEvidenceDigest: bridgeDigest}
			approval := store.WALApproval{Generation: 17, Standby: "current-standby"}
			enrollment := databaseidentity.OpenBaoEnrollment{Generation: bridgeAttempt, NamespaceID: "provider", MountAccessor: "kv_provider"}
			until := time.Now().Add(time.Second)
			var reads, providers, bindings int
			a := &NativePublicationAuthority{installation: pin, subject: subject, serverSPKI: sha256.Sum256([]byte("OpenBao")),
				profile: NativeDatabaseProviderProfileSession{Scope: pair.Scope, ClusterID: f.resources.ClusterID, ProviderNamespaceUID: f.resources.NamespaceUID,
					Vault: f.vault, ReadTarget: r.ReadTarget, ReadProvider: func(ctx context.Context) (NativeDatabaseProviderObservation, error) {
						providers++
						switch test {
						case "concurrent publication":
							order.Publication = &dborderowner.Publication{}
						case "new generation":
							approval.Generation++
						case "changed federation":
							f.target.LiveWorkloadIdentity.ServiceAccountId = "sva00000000000000007"
						case "new resources":
							order.Resources.DatabaseUID = "00000000-0000-4000-8000-000000000098"
						case "expired provider":
							until = time.Now().Add(-time.Second)
						}
						return NativeDatabaseProviderObservation{Enrollment: enrollment, ValidUntil: until}, ctx.Err()
					}},
				readInitialOrder: func(ctx context.Context, asked dborderowner.Key) (dborderowner.Order, store.WALApproval, error) {
					if asked != key {
						t.Fatal("unexpected order")
					}
					reads++
					if test == "unprovisioned" {
						order.Resources = nil
					}
					if test == "failed WAL" && reads == 2 {
						return dborderowner.Order{}, store.WALApproval{}, dborderowner.ErrUnavailable
					}
					return order, approval, ctx.Err()
				},
				expectedBinding: func(asked dborderowner.Key) (dborderowner.Binding, error) {
					if asked != key {
						t.Fatal("unexpected binding")
					}
					bindings++
					if test == "wrong source" {
						binding.SourceID = "wrong"
					}
					return binding, nil
				},
			}
			started := time.Now()
			got, err := a.ReadInitialBinding(t.Context(), key)
			if test != "ready" {
				if err == nil || got != (NativeInitialBindingObservation{}) {
					t.Fatalf("unexpected initial binding: %+v, %v", got, err)
				}
				if test != "wrong source" && bindings != 0 {
					t.Fatal("looked up a binding after losing authority")
				}
				return
			}
			if err != nil || reads != 2 || providers != 1 || bindings != 1 || got.Accepted != accepted || got.Enrollment != enrollment ||
				got.Vault != f.vault || got.Binding != binding || got.WALGeneration != approval.Generation || got.ObservedAt.Before(started) ||
				!got.ValidUntil.Equal(until) || got.WorkloadServiceAccountID != f.target.LiveWorkloadIdentity.ServiceAccountId ||
				got.WorkloadClientID != f.target.LiveWorkloadIdentity.ClientId || got.ServerSPKISHA256 != a.serverSPKI {
				t.Fatalf("lost initial binding evidence: %+v, %v", got, err)
			}
			if _, err := a.Read(t.Context(), key); !errors.Is(err, dborderowner.ErrUnavailable) {
				t.Fatal("initial reader could read a publication")
			}
		})
	}
}
