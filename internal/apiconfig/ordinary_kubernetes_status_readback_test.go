// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/effectreadback"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type installedDeploymentReaderFunc func(context.Context, effectreadback.WorkloadFenceQuery,
	workloadfence.InstalledDeploymentQuery) (effectreadback.InstalledDeploymentHead, error)

func (f installedDeploymentReaderFunc) ReadInstalledDeployment(ctx context.Context, fence effectreadback.WorkloadFenceQuery,
	slot workloadfence.InstalledDeploymentQuery) (effectreadback.InstalledDeploymentHead, error) {
	return f(ctx, fence, slot)
}

func TestOrdinaryReadbackRequiresExactSlotAndStableCommandHead(t *testing.T) {
	address := store.Address{AccountID: "account-a", ProjectID: "project-a",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	key := workloadfence.Key{InstallationID: "fixture", TargetID: "slot", OwnerID: "owner", Address: address}
	object := workloadfence.Object{ClusterID: "cluster", Namespace: address.AccountID, NamespaceUID: "namespace",
		Name: "deployment", UID: "deployment-uid"}
	scope := deploymentReadbackScope{InstallationID: key.InstallationID, TargetID: key.TargetID, AccountID: address.AccountID,
		ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ComponentID: "unrouted", ClusterID: object.ClusterID}
	evidenceTarget := store.FenceTarget{Kind: "workloads", TargetID: "evidence"}
	physicalTarget := store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
	digest := "sha256:" + strings.Repeat("a", 64)
	runtime := "sha256:" + strings.Repeat("b", 64)
	marker := "cmd-" + strings.Repeat("c", 64)
	observed := time.Now().Add(-time.Minute)
	for _, tc := range []struct {
		name           string
		mutate         func(*statusevidence.CurrentWorkload)
		missingCommand bool
		commandChanges bool
		newPod         bool
		notReady       bool
		missingReady   bool
		wrongMode      bool
		unbound        bool
		want           error
		calls          string
	}{
		{name: "ordinary current cohort", calls: "CKC"},
		{name: "cross scope", mutate: func(q *statusevidence.CurrentWorkload) { q.Scope.Address.ProjectID = "project-b" },
			want: errUnavailableDeploymentObservation},
		{name: "cross UID", mutate: func(q *statusevidence.CurrentWorkload) { q.Point.Instances[0].WorkloadUID = "foreign" },
			want: errUnavailableDeploymentObservation},
		{name: "missing exact entry", unbound: true, want: errUnavailableDeploymentObservation},
		{name: "missing command capability", missingCommand: true, calls: "C", want: errUnavailableDeploymentObservation},
		{name: "head changed during read", commandChanges: true, calls: "CKC", want: errUnavailableDeploymentObservation},
		{name: "Pod changed during read", newPod: true, calls: "CKC", want: statusevidence.ErrCurrentWorkloadMismatch},
		{name: "stable zero Ready vetoes the snapshot", notReady: true, calls: "CKC", want: statusevidence.ErrCurrentWorkloadMismatch},
		{name: "unbracketed zero Ready is unavailable", notReady: true, commandChanges: true, calls: "CKC", want: errUnavailableDeploymentObservation},
		{name: "missing readiness does not prove drift", notReady: true, missingReady: true, calls: "CK", want: errUnavailableDeploymentObservation},
		{name: "missing ordinary mode does not prove drift", notReady: true, wrongMode: true, calls: "CK", want: errUnavailableDeploymentObservation},
		{name: "point expired at original observation", mutate: func(q *statusevidence.CurrentWorkload) {
			q.ObservedAt = q.Point.ValidThrough.Add(time.Second)
		}, want: errUnavailableDeploymentObservation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			query := statusevidence.CurrentWorkload{
				Scope:            statusevidence.Scope{Address: address, AssignmentGeneration: 2, SpecRevision: 3, ProtectedTargetsDigest: digest},
				ProtectedTargets: []store.FenceTarget{evidenceTarget, physicalTarget}, DeclaredImage: "registry.example/app@" + digest,
				ControllerSubjectID: "controller", ComponentID: scope.ComponentID, Replicas: 1, ObservedAt: observed,
				Point: statusevidence.ReadEvidence{Target: evidenceTarget, Kind: statusevidence.KindInstances, Result: statusevidence.Confirmed,
					ValidFrom: observed, ValidThrough: observed, Instances: []statusevidence.Instance{
						{InstanceID: "pod-a", Ready: true, Generation: 2, Revision: 3, LaunchPlanDigest: digest, ProfileDigest: runtime,
							ImageDigest: digest, RuntimeImageDigest: runtime, RuntimeImageVerified: true, WorkloadUID: object.UID,
							Backend: statusevidence.Backend{ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID, PodUID: "pod-a"}},
					}},
			}
			if tc.mutate != nil {
				tc.mutate(&query)
			}
			calls := ""
			reader := ordinaryDeploymentReadback{scope: scope, object: object, workload: key, timeout: time.Second,
				command: installedDeploymentReaderFunc(func(_ context.Context, fence effectreadback.WorkloadFenceQuery,
					slot workloadfence.InstalledDeploymentQuery) (effectreadback.InstalledDeploymentHead, error) {
					calls += "C"
					want := workloadfence.InstalledDeploymentQuery{Pair: workloadfence.Pair{Generation: 2, Revision: 3, TargetsDigest: digest},
						Object: object, OwnerID: key.OwnerID, ControllerIdentity: query.ControllerSubjectID, ComponentID: scope.ComponentID,
						Replicas: 1, LaunchPlanDigest: digest, ProfileDigest: runtime, DeclaredImage: query.DeclaredImage,
						ManifestReference: "registry.example/app@" + runtime}
					if fence != (effectreadback.WorkloadFenceQuery{InstallationID: key.InstallationID, Scope: query.Scope, Target: physicalTarget}) ||
						slot != want {
						t.Fatalf("unexpected command scope: %+v %+v", fence, slot)
					}
					if tc.missingCommand {
						return effectreadback.InstalledDeploymentHead{}, errors.New("installed peer unavailable")
					}
					head := effectreadback.InstalledDeploymentHead{Sequence: 5, Marker: marker}
					if tc.commandChanges && calls == "CKC" {
						head.Sequence++
					}
					return head, nil
				}),
				kubernetes: deploymentReadbackClientFunc(func(_ context.Context, raw []byte) ([]byte, error) {
					calls += "K"
					var input deploymentReadbackRequest
					if err := decodeStrictJSON(raw, &input, "test readback request"); err != nil {
						t.Fatal(err)
					}
					if input.Scope != scope || !input.Ordinary || input.CommandMarker != marker || input.Generation != 2 || input.Revision != 3 ||
						input.Replicas != 1 || input.LaunchPlanDigest != digest || input.ProfileDigest != runtime ||
						input.ManifestReference != "registry.example/app@"+runtime {
						t.Fatalf("unexpected adapter request: %+v", input)
					}
					pod := deploymentReadbackPod{UID: "pod-a", ResourceVersion: "36", Ready: !tc.notReady}
					if tc.newPod {
						pod.UID = "pod-b"
					}
					payload, err := json.Marshal(deploymentReadbackResponse{
						Version: 1, Scope: scope, Ordinary: !tc.wrongMode, Generation: 2, Revision: 3, CommandMarker: marker,
						ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), LaunchPlanDigest: digest, ProfileDigest: runtime,
						ManifestReference: input.ManifestReference, NamespaceUID: kubeobserve.UID(object.NamespaceUID),
						DeploymentUID: kubeobserve.UID(object.UID), DeploymentResourceVersion: "31",
						ReplicaSetUID: "rs", ReplicaSetResourceVersion: "35", Pods: []deploymentReadbackPod{pod},
					})
					if tc.missingReady {
						payload = bytes.Replace(payload, []byte(`,"ready":false`), nil, 1)
					}
					return payload, err
				}),
			}
			authority := kubernetesStatusEvidence{slots: map[kubernetesStatusSlot]deploymentStatusVerifier{}}
			if !tc.unbound {
				authority.slots[kubernetesStatusSlot{target: evidenceTarget, address: address, componentID: scope.ComponentID,
					clusterID: object.ClusterID, namespaceUID: object.NamespaceUID, deploymentUID: object.UID}] = reader
			}
			if err := authority.VerifyCurrentWorkload(t.Context(), query); !errors.Is(err, tc.want) || calls != tc.calls {
				t.Fatalf("verification = %v, calls = %q, want %v and %q", err, calls, tc.want, tc.calls)
			}
		})
	}
}
