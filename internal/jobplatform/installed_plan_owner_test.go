// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package jobplatform

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/controllertarget"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/jobledger"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
)

func TestInstalledJobPlanOwnerAuthorizesTheExactCurrentEnvironment(t *testing.T) {
	query, ticket := testQuery(t)
	address := query.Key.Address
	address.AccountID, address.ProjectID = "acc00000000000000001", "prj00000000000000001"
	const controller = "sva00000000000000001"
	const home = "acc00000000000000002"
	query.Gate.Scope = jobledger.Scope{InstallationID: "iori-mvp", OwnerID: "native-jobs", TargetID: "native-jobs", Address: address}
	query.Key.InstallationID, query.Key.Address = "iori-mvp", address
	query.Gate.ControllerID = controller
	query.ProtectedTargets, query.Gate.Pair.TargetsDigest, _ = store.CanonicalFenceTargets([]store.FenceTarget{{Kind: "jobs", TargetID: "native-jobs"}})
	query.Gate.Pair.Generation = 1
	ticket.Key, ticket.Scope, ticket.Pair, ticket.ControllerID = query.Key, query.Gate.Scope, query.Gate.Pair, controller
	ticket.Slot.ClusterID, ticket.Slot.NamespaceUID = "iori-kind", "954ef1be-be92-43bf-b3e8-01d3c198ac26"
	ticket.Slot.Namespace, ticket.Slot.Name = address.AccountID, jobledger.JobName(query.Key)
	ticket, sealed, native := protectedNativeTemplateForTicket(t, ticket)
	identity := kubeobserve.ProfileIdentityQuery{ClusterID: ticket.Slot.ClusterID, AccountID: address.AccountID,
		ApplicationID: address.ApplicationID, NamespaceUID: kubeobserve.UID(ticket.Slot.NamespaceUID), ServiceAccountUID: "7d4f1393-8baf-4609-8f1e-11ce17ff8266"}
	profile := mustJSON(t, map[string]any{
		"profileId": "once", "profileDigest": jobDigest, "launchPlanDigest": jobDigest, "aclDigest": jobDigest,
		"clusterId": identity.ClusterID, "namespaceUid": identity.NamespaceUID, "serviceAccountUid": identity.ServiceAccountUID,
		"directDelivery": effectreadback.DirectDeliveryPlan{ConfigMap: "once-config", MaterialDigest: jobDigest,
			SubjectTokenAudience: "https://delivery.example/once", FederationTokenAudience: "https://iam.example"},
		"vaultAudience": "https://vault.example", "render": []effectreadback.WorkloadRenderBinding{}, "bindings": []statusevidence.Binding{},
	})
	input, _, ok := makePlanInput(query)
	if !ok {
		t.Fatal("invalid Job declaration fixture")
	}
	approved := workloadplans.ApprovedJobPlan{Selection: workloadplans.JobPlanSelection{Gate: query.Gate, Key: query.Key},
		Plan: jobledger.Plan{Slot: ticket.Slot, ImageDigest: jobDigest, PodTemplate: sealed}, ManifestDigest: testManifest,
		DefinitionDigest: query.DefinitionDigest, SnapshotDigest: input.Snapshot.SnapshotDigest, ChangeDigest: sha256Digest(sealed),
		DeliveryProfile: profile}
	var resolves, reads atomic.Int32
	var withdrawn, replacedServiceAccount atomic.Bool
	const readerURI = "spiffe://test.example/jobs/read"
	const publisherURI = "spiffe://test.example/jobs/publish"
	const deliveryURI = "spiffe://test.example/jobs/delivery"
	config := InstalledJobPlanOwnerConfig{
		ControllerID: controller, ControllerHomeAccountID: home, ReaderURI: readerURI, PublisherURI: publisherURI,
		DeliveryReaderURIs: []string{deliveryURI}, KubernetesVersion: ProtectedKindJobTemplateKubernetesVersion,
		Timeout: time.Second, Plans: planOwnerTestStore{record: &approved},
		Resolve: func(_ context.Context, selection InstalledJobPlanSelection) (InstalledJobPlanScope, error) {
			resolves.Add(1)
			if selection.Scope != ticket.Scope || selection.ComponentID != ticket.Key.ComponentID {
				return InstalledJobPlanScope{}, jobledger.ErrDenied
			}
			currentIdentity := identity
			if replacedServiceAccount.Load() {
				currentIdentity.ServiceAccountUID = "babacbf3-2f91-4202-be67-48a5ea00a307"
			}
			return InstalledJobPlanScope{Identity: currentIdentity, Renderer: new(deploymentrender.JobRenderer),
				Material: func(context.Context, *effectreadback.WorkloadPlan) (bool, error) { return false, nil },
				Definitions: installedPlanDefinitions{query: query, exact: func(_ context.Context, gate jobledger.Gate, key jobledger.Key, definition string) (controllertarget.JobPlanQuery, error) {
					reads.Add(1)
					if withdrawn.Load() || gate != query.Gate || key != query.Key || definition != query.DefinitionDigest {
						return controllertarget.JobPlanQuery{}, jobledger.ErrDenied
					}
					return query, nil
				}}}, nil
		},
	}
	wrongVersion := config
	wrongVersion.KubernetesVersion = ProtectedJobTemplateKubernetesVersion
	if _, _, err := NewInstalledJobPlanOwner(wrongVersion); !errors.Is(err, jobledger.ErrInvalid) {
		t.Fatal("installed Job plan owner accepted the legacy Kubernetes profile")
	}
	read, _, err := NewInstalledJobPlanOwner(config)
	if err != nil {
		t.Fatal(err)
	}
	client := authorityHandlerClient(t, ownerPeer, readerURI, ProtectedPlanPath, true, read)
	result, err := client.ReadJobPlan(t.Context(), query)
	if err != nil || result == nil || result.Plan.Slot != ticket.Slot || resolves.Load() != 1 || reads.Load() != 2 {
		t.Fatalf("current installed Job plan was unavailable after %d resolutions and %d definition reads: %v", resolves.Load(), reads.Load(), err)
	}
	unauthorized := authorityHandlerClient(t, ownerPeer, publisherURI, ProtectedPlanPath, true, read)
	if _, err := unauthorized.ReadJobPlan(t.Context(), query); !errors.Is(err, jobledger.ErrUnavailable) || resolves.Load() != 1 {
		t.Fatal("wrong certificate reached installed Job plan resolution")
	}
	foreign := query
	foreign.Key.Address.AccountID, foreign.Gate.Scope.Address.AccountID = home, home
	if _, err := client.ReadJobPlan(t.Context(), foreign); !errors.Is(err, jobledger.ErrDenied) || resolves.Load() != 1 {
		t.Fatal("the controller's home Account reached installed foreign Job resolution")
	}
	foreign.Key.Address.AccountID, foreign.Gate.Scope.Address.AccountID = address.AccountID, address.AccountID
	foreign.Key.Address.EnvironmentID, foreign.Gate.Scope.Address.EnvironmentID = "ien-00000000000000002", "ien-00000000000000002"
	if _, err := client.ReadJobPlan(t.Context(), foreign); !errors.Is(err, jobledger.ErrDenied) || resolves.Load() != 2 || reads.Load() != 2 {
		t.Fatal("a neighboring Environment reached the original Job plan")
	}
	replacedServiceAccount.Store(true)
	if _, err := client.ReadJobPlan(t.Context(), query); !errors.Is(err, jobledger.ErrDenied) || reads.Load() != 3 {
		t.Fatal("a recreated ServiceAccount used the prior Job plan")
	}
	replacedServiceAccount.Store(false)
	withdrawn.Store(true)
	if _, err := client.ReadJobPlan(t.Context(), query); !errors.Is(err, jobledger.ErrDenied) || reads.Load() != 4 {
		t.Fatal("a withdrawn assignment kept its Job plan access")
	}
	withdrawn.Store(false)
	if err := client.VerifyRunTemplate(t.Context(), ticket, native); err != nil {
		t.Fatalf("exact installed Job template unavailable: %v", err)
	}
	if err := client.VerifyRunTemplate(t.Context(), ticket, bytes.ReplaceAll(native, []byte("literal"), []byte("changed"))); !errors.Is(err, jobledger.ErrDenied) {
		t.Fatalf("the installed plan accepted a changed Job command: %v", err)
	}
	for _, peer := range []string{readerURI, deliveryURI, publisherURI} {
		plan, err := NewNativeJobAdmissionPlanClient(ProtectedJobDeliveryClientConfig{Scope: ticket.Scope,
			ControllerID: controller, ComponentID: ticket.Key.ComponentID,
			Owner: authorityHandlerConfig(t, ownerPeer, peer, NativeJobAdmissionPlanPath, read)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(plan.Close)
		got, err := plan.ReadCurrentJobDelivery(t.Context())
		if peer == readerURI {
			if err != nil || got == nil || got.Run.Slot != ticket.Slot || got.Run.ChangeDigest != ticket.ChangeDigest ||
				got.Profile.ServiceAccountUID != string(identity.ServiceAccountUID) || !bytes.Equal(got.PodTemplate, sealed) {
				t.Fatalf("admission did not read the sealed plan: %v", err)
			}
			withdrawn.Store(true)
			if got, err := plan.ReadCurrentJobDelivery(t.Context()); got != nil || !errors.Is(err, jobledger.ErrDenied) {
				t.Fatalf("admission could read a withdrawn plan: %v", err)
			}
			withdrawn.Store(false)
		} else if got != nil || !errors.Is(err, jobledger.ErrUnavailable) {
			t.Fatalf("the %s peer could read the admission plan: %v", peer, err)
		}
	}
	workload, err := NewProtectedJobDeliveryClient(ProtectedJobDeliveryClientConfig{Scope: ticket.Scope,
		ControllerID: controller, ComponentID: ticket.Key.ComponentID,
		Owner: authorityHandlerConfig(t, ownerPeer, readerURI, ProtectedJobDeliveryPath, read)})
	if err != nil {
		t.Fatal(err)
	}
	defer workload.Close()
	if got, err := workload.ReadCurrentJobDelivery(t.Context()); got != nil || !errors.Is(err, jobledger.ErrUnavailable) {
		t.Fatalf("the admission peer gained workload delivery access: %v", err)
	}

	t.Run("retained plan uses exact history without a current declaration", func(t *testing.T) {
		config.ReaderURI = installedJobPlanControllerURI
		approved.ApprovedAt = time.Now().UTC().Add(-time.Hour)
		approved.ReadAt = time.Now().UTC()
		var identityReads, versionReads atomic.Int32
		var changeAt atomic.Int32
		var versionMismatch atomic.Bool
		config.VerifyKubernetesVersion = func(context.Context) error {
			versionReads.Add(1)
			if versionMismatch.Load() {
				return jobledger.ErrDenied
			}
			return nil
		}
		config.ReadRetainedIdentity = func(_ context.Context, account, app string) (kubeobserve.ProfileIdentityQuery, error) {
			if account != address.AccountID || app != address.ApplicationID {
				t.Fatal("history tried to look up another workload identity")
			}
			found := identity
			if identityReads.Add(1) == changeAt.Load() {
				found.ServiceAccountUID = "babacbf3-2f91-4202-be67-48a5ea00a307"
			}
			return found, nil
		}
		config.Resolve = func(context.Context, InstalledJobPlanSelection) (InstalledJobPlanScope, error) {
			t.Error("retained plan looked up a current plan or delegated to the controller")
			return InstalledJobPlanScope{}, jobledger.ErrDenied
		}
		reader, _, err := NewInstalledJobPlanOwner(config)
		if err != nil {
			t.Fatal(err)
		}
		client := authorityHandlerClient(t, ownerPeer, installedJobPlanControllerURI, ProtectedPlanPath, true, reader)
		plan, err := client.ReadRetainedJobPlan(t.Context(), ticket)
		if err != nil || plan == nil || !bytes.Equal(plan.Plan.PodTemplate, sealed) ||
			!bytes.Equal(plan.DeliveryProfile, profile) || plan.Selection != approved.Selection ||
			plan.SnapshotDigest != approved.SnapshotDigest || !plan.ApprovedAt.Equal(approved.ApprovedAt) || identityReads.Load() != 2 || versionReads.Load() != 1 {
			t.Fatalf("retained read returned the wrong plan or lacked the identity bracket: %v", err)
		}

		versionMismatch.Store(true)
		if got, err := client.ReadRetainedJobPlan(t.Context(), ticket); got != nil ||
			!errors.Is(err, jobledger.ErrDenied) || identityReads.Load() != 2 || versionReads.Load() != 2 {
			t.Fatalf("historical read survived a Kubernetes version mismatch: %v", err)
		}
		versionMismatch.Store(false)

		foreignPeer := authorityHandlerClient(t, ownerPeer, deliveryURI, ProtectedPlanPath, true, reader)
		if got, err := foreignPeer.ReadRetainedJobPlan(t.Context(), ticket); got != nil ||
			!errors.Is(err, jobledger.ErrUnavailable) || identityReads.Load() != 2 || versionReads.Load() != 2 {
			t.Fatalf("delivery peer could read historical plans: %v", err)
		}
		for _, edit := range []func(*jobledger.Ticket){
			func(ticket *jobledger.Ticket) { ticket.ControllerID = "sva00000000000000002" },
			func(ticket *jobledger.Ticket) {
				ticket.Scope.Address.AccountID, ticket.Key.Address.AccountID, ticket.Slot.Namespace = home, home, home
				ticket.Slot.Name = jobledger.JobName(ticket.Key)
			},
		} {
			wrong := ticket
			edit(&wrong)
			if got, err := client.ReadRetainedJobPlan(t.Context(), wrong); got != nil ||
				!errors.Is(err, jobledger.ErrDenied) || identityReads.Load() != 2 || versionReads.Load() != 2 {
				t.Fatalf("foreign authority read a retained plan: %v", err)
			}
		}
		for _, edit := range []func(*jobledger.Ticket){
			func(ticket *jobledger.Ticket) { ticket.DefinitionDigest = testManifest },
			func(ticket *jobledger.Ticket) { ticket.ChangeDigest = jobDigest },
			func(ticket *jobledger.Ticket) { ticket.ImageDigest = testManifest },
			func(ticket *jobledger.Ticket) { ticket.Slot.NamespaceUID = "c267ceb0-26af-4882-bc46-c6aa3ccfe7cf" },
			func(ticket *jobledger.Ticket) { ticket.Pair.Revision++ },
			func(ticket *jobledger.Ticket) {
				ticket.Key.RunKey = "different"
				ticket.Slot.Name = jobledger.JobName(ticket.Key)
			},
		} {
			wrong := ticket
			edit(&wrong)
			if got, err := client.ReadRetainedJobPlan(t.Context(), wrong); got != nil ||
				!errors.Is(err, jobledger.ErrDenied) || identityReads.Load() != 2 || versionReads.Load() != 2 {
				t.Fatalf("different coordinates reached controller observations or recovered the original sealed plan: %v", err)
			}
		}
		changeAt.Store(identityReads.Load() + 2)
		if got, err := client.ReadRetainedJobPlan(t.Context(), ticket); got != nil ||
			!errors.Is(err, jobledger.ErrUnavailable) || identityReads.Load() != 4 || versionReads.Load() != 3 {
			t.Fatalf("historical read survived a ServiceAccount replacement: %v", err)
		}
		changeAt.Store(identityReads.Load() + 1)
		if got, err := client.ReadRetainedJobPlan(t.Context(), ticket); got != nil ||
			!errors.Is(err, jobledger.ErrDenied) || identityReads.Load() != 5 || versionReads.Load() != 4 {
			t.Fatalf("historical read accepted an identity unequal to its saved profile: %v", err)
		}
	})
}

type installedPlanDefinitions struct {
	query controllertarget.JobPlanQuery
	exact planDefinitionFunc
}

func (d installedPlanDefinitions) ReadJobDefinition(ctx context.Context, gate jobledger.Gate, key jobledger.Key, digest string) (controllertarget.JobPlanQuery, error) {
	return d.exact(ctx, gate, key, digest)
}

func (d installedPlanDefinitions) ReadCurrentJobDefinition(_ context.Context, component string) (controllertarget.JobPlanQuery, error) {
	if d.query.Key.ComponentID != component {
		return controllertarget.JobPlanQuery{}, jobledger.ErrDenied
	}
	return d.query, nil
}
