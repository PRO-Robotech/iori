// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

type appliedRolloutReaderFunc func(context.Context, routeledger.Scope, routeledger.Fence, string) (routeledger.SlotEdit, error)

func (f appliedRolloutReaderFunc) ReadAppliedSlot(ctx context.Context, scope routeledger.Scope, fence routeledger.Fence,
	targetID string,
) (routeledger.SlotEdit, error) {
	return f(ctx, scope, fence, targetID)
}

type deploymentReadbackClientFunc func(context.Context, []byte) ([]byte, error)

func (f deploymentReadbackClientFunc) Observe(ctx context.Context, request deploymentReadbackRequest) (deploymentReadbackResponse, error) {
	var out deploymentReadbackResponse
	raw, err := json.Marshal(request)
	if err != nil {
		return out, err
	}
	reply, err := f(ctx, raw)
	if err != nil {
		return out, err
	}
	err = decodeStrictJSON(reply, &out, "test readback response")
	return out, err
}

func TestRoutedReadbackJoinsTheSavedPointWithTheCurrentDeployment(t *testing.T) {
	address := store.Address{AccountID: "account-a", ProjectID: "project-a", ApplicationID: "iap-00000000000000001",
		EnvironmentID: "ien-00000000000000001"}
	scope := deploymentReadbackScope{
		InstallationID: "fixture", TargetID: "slot", AccountID: address.AccountID, ProjectID: address.ProjectID,
		ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID, ComponentID: "web", ClusterID: "cluster",
	}
	route := routeledger.Scope{InstallationID: "fixture", TargetID: "routes", RouteID: "route", RouteVersion: "v1", Address: address}
	key := workloadfence.Key{InstallationID: "fixture", OwnerID: "owner", TargetID: "slot", Address: address}
	evidenceTarget := store.FenceTarget{Kind: "workloads", TargetID: "attested-slot"}
	object := workloadfence.Object{ClusterID: "cluster", Namespace: address.AccountID, NamespaceUID: "namespace",
		Name: "workload-a", UID: "deployment"}
	digest := "sha256:" + strings.Repeat("a", 64)
	runtime := "sha256:" + strings.Repeat("b", 64)
	manifest := "registry.example/app@" + runtime
	fence := routeledger.Fence{Generation: 2, Revision: 3, TargetsDigest: digest, ControllerID: "controller"}
	edit := routeledger.SlotEdit{
		Slot:   routeledger.DeploymentSlot{TargetID: key.TargetID, ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID, DeploymentUID: object.UID},
		Fence:  fence,
		Change: routeledger.SlotChange{TargetID: key.TargetID, PreviousEpoch: 6, CommandID: "command-a", ChangeDigest: digest},
		Epoch:  7,
	}
	point := time.Now().Add(-time.Minute).UTC()
	query := statusevidence.CurrentWorkload{
		Scope: statusevidence.Scope{Address: address, AssignmentGeneration: fence.Generation,
			SpecRevision: fence.Revision, ProtectedTargetsDigest: fence.TargetsDigest},
		ProtectedTargets: []store.FenceTarget{
			evidenceTarget, {Kind: "workloads", TargetID: key.TargetID}, {Kind: "routes", TargetID: route.TargetID},
		},
		RouteTarget:         store.FenceTarget{Kind: "routes", TargetID: route.TargetID},
		ControllerSubjectID: fence.ControllerID, ComponentID: "web", RouteID: route.RouteID, RouteVersion: route.RouteVersion,
		DeclaredImage: "registry.example/app@" + digest, Replicas: 1, ObservedAt: point,
		Point: statusevidence.ReadEvidence{
			Target: evidenceTarget, Kind: statusevidence.KindInstances, Result: statusevidence.Confirmed, SlotEpoch: edit.Epoch,
			ValidFrom: point, ValidThrough: point, Instances: []statusevidence.Instance{{
				InstanceID: "pod-a", ImageDigest: digest, RuntimeImageDigest: runtime, RuntimeImageVerified: true,
				LaunchPlanDigest: digest, ProfileDigest: runtime, Generation: fence.Generation, Revision: fence.Revision,
				Ready: true, Backend: statusevidence.Backend{ClusterID: object.ClusterID, NamespaceUID: object.NamespaceUID, PodUID: "pod-a"},
				WorkloadUID: object.UID,
			}},
		},
	}
	for _, tc := range []struct {
		name       string
		component  string
		deployment string
		edit       func(*routeledger.SlotEdit)
		closeEdit  func(*routeledger.SlotEdit)
		point      func(*statusevidence.CurrentWorkload)
		reply      func(*deploymentReadbackResponse) error
		want       error
		calls      [2]int
	}{
		{name: "same pod", calls: [2]int{2, 1}},
		{name: "second component shares the evidence target", component: "admin-web", calls: [2]int{2, 1}},
		{name: "successor deployment shares the evidence target", deployment: "deployment-successor", calls: [2]int{2, 1}},
		{name: "another protected evidence target cannot bypass live readback", point: func(q *statusevidence.CurrentWorkload) {
			q.Point.Target = store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
		}, want: errUnavailableDeploymentObservation},
		{name: "live readiness requires the exact enrolled route version", point: func(q *statusevidence.CurrentWorkload) {
			q.RouteVersion = "v2"
		}, want: errUnavailableDeploymentObservation},
		{name: "live readiness requires the exact enrolled physical slot", point: func(q *statusevidence.CurrentWorkload) {
			q.Point.Instances[0].WorkloadUID = "unbound"
		}, want: errUnavailableDeploymentObservation},
		{name: "ordinary workload requires a separate binding", point: func(q *statusevidence.CurrentWorkload) {
			q.Point.Target = store.FenceTarget{Kind: "workloads", TargetID: key.TargetID}
			q.RouteID, q.RouteVersion = "", ""
			q.RouteTarget = store.FenceTarget{}
		}, want: errUnavailableDeploymentObservation},
		{name: "current read cannot supply a missing historical point", point: func(q *statusevidence.CurrentWorkload) { q.Point.ValidThrough = point.Add(-time.Second) }, want: errUnavailableDeploymentObservation},
		{name: "HTTPS evidence selected a different protected route", point: func(q *statusevidence.CurrentWorkload) {
			q.RouteTarget = store.FenceTarget{Kind: "routes", TargetID: "other-routes"}
			q.ProtectedTargets = append(q.ProtectedTargets, q.RouteTarget)
		}, want: errUnavailableDeploymentObservation},
		{name: "current route edit advanced", edit: func(e *routeledger.SlotEdit) { e.Epoch++ }, want: errUnavailableDeploymentObservation, calls: [2]int{1, 0}},
		{name: "route edit advanced during Kubernetes read", closeEdit: func(e *routeledger.SlotEdit) { e.Epoch++ }, want: errUnavailableDeploymentObservation, calls: [2]int{2, 1}},
		{name: "new ready pod", reply: func(reply *deploymentReadbackResponse) error { reply.Pods[0].UID = "pod-b"; return nil }, want: statusevidence.ErrCurrentWorkloadMismatch, calls: [2]int{2, 1}},
		{name: "observation is unavailable", reply: func(_ *deploymentReadbackResponse) error { return errors.New("readback returned 503") }, want: errUnavailableDeploymentObservation, calls: [2]int{1, 1}},
		{name: "foreign deployment", reply: func(reply *deploymentReadbackResponse) error { reply.DeploymentUID = "foreign"; return nil }, want: errUnavailableDeploymentObservation, calls: [2]int{1, 1}},
		{name: "wrong applied command", reply: func(reply *deploymentReadbackResponse) error { reply.CommandMarker = "wrong"; return nil }, want: errUnavailableDeploymentObservation, calls: [2]int{1, 1}},
		{name: "stale current result", reply: func(reply *deploymentReadbackResponse) error {
			reply.ObservedAt = point.Format(time.RFC3339Nano)
			return nil
		}, want: errUnavailableDeploymentObservation, calls: [2]int{1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope, object, edit := scope, object, edit
			input := query
			input.Point.Instances = slices.Clone(query.Point.Instances)
			if tc.component != "" {
				scope.ComponentID, input.ComponentID = tc.component, tc.component
			}
			if tc.deployment != "" {
				object.UID, edit.Slot.DeploymentUID = tc.deployment, tc.deployment
				input.Point.Instances[0].WorkloadUID = tc.deployment
			}
			if tc.point != nil {
				tc.point(&input)
			}

			calls := [2]int{}
			reader := routedDeploymentReadback{scope: scope, route: route, workload: key, object: object, timeout: time.Second,
				applied: appliedRolloutReaderFunc(func(_ context.Context, selected routeledger.Scope, eligible routeledger.Fence,
					target string,
				) (routeledger.SlotEdit, error) {
					calls[0]++
					if selected != route || eligible != fence || target != key.TargetID {
						t.Fatalf("unexpected applied slot read: %+v %+v %s", selected, eligible, target)
					}
					response := edit
					if tc.edit != nil {
						tc.edit(&response)
					}
					if calls[0] == 2 && tc.closeEdit != nil {
						tc.closeEdit(&response)
					}
					return response, nil
				}),
				kubernetes: deploymentReadbackClientFunc(func(_ context.Context, raw []byte) ([]byte, error) {
					calls[1]++
					var input deploymentReadbackRequest
					if err := decodeStrictJSON(raw, &input, "test readback request"); err != nil {
						t.Fatal(err)
					}
					wantMarker, err := workloadfence.RoutedCommandMarker(key, object, scope.ComponentID,
						workloadfence.RouteReservation{Scope: route, Edit: edit})
					if err != nil || input.Scope != scope || input.ManifestReference != manifest || input.Replicas != 1 ||
						input.CommandMarker != wantMarker || input.Generation != 2 || input.Revision != 3 ||
						input.LaunchPlanDigest != digest || input.ProfileDigest != runtime {
						t.Fatalf("unexpected Kubernetes request: %+v %v", input, err)
					}
					reply := deploymentReadbackResponse{
						Version: 1, Scope: scope, Generation: 2, Revision: 3, ManifestReference: manifest,
						CommandMarker: wantMarker,
						ObservedAt:    time.Now().UTC().Format(time.RFC3339Nano), LaunchPlanDigest: digest, ProfileDigest: runtime,
						NamespaceUID:              kubeobserve.UID(object.NamespaceUID),
						DeploymentUID:             kubeobserve.UID(object.UID),
						DeploymentResourceVersion: "19",
						ReplicaSetUID:             "set", ReplicaSetResourceVersion: "16",
						Pods: []deploymentReadbackPod{{UID: "pod-a", ResourceVersion: "23", Ready: true}},
					}
					if tc.reply != nil {
						if err := tc.reply(&reply); err != nil {
							return nil, err
						}
					}
					return json.Marshal(reply)
				}),
			}
			binding := kubernetesStatusSlot{
				target: evidenceTarget, address: address, componentID: scope.ComponentID,
				routeID: route.RouteID, routeVersion: route.RouteVersion,
				clusterID: object.ClusterID, namespaceUID: object.NamespaceUID, deploymentUID: object.UID,
			}
			otherComponent, otherDeployment := binding, binding
			otherComponent.componentID += "-other"
			otherDeployment.deploymentUID += "-prior"
			authority := kubernetesStatusEvidence{slots: map[kubernetesStatusSlot]deploymentStatusVerifier{
				binding: reader, otherComponent: nil, otherDeployment: nil,
			}}
			err := authority.VerifyCurrentWorkload(t.Context(), input)
			if !errors.Is(err, tc.want) || calls != tc.calls {
				t.Fatalf("verify error = %v, calls = %v, expected %v and %v", err, calls, tc.want, tc.calls)
			}
		})
	}
}
