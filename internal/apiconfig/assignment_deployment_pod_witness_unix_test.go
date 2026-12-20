// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package apiconfig

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/assignmentcontroller"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
	"github.com/PRO-Robotech/iori/internal/workloadplanapproval"
	"github.com/PRO-Robotech/iori/internal/workloadplans"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

func TestDeploymentPodWitnessRequiresTheSameApprovedSelection(t *testing.T) {
	uid := func(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
	digest := "sha256:" + strings.Repeat("a", 64)
	address := store.Address{AccountID: "acc00000000000000001", ProjectID: "prj00000000000000001",
		ApplicationID: "iap-00000000000000001", EnvironmentID: "ien-00000000000000001"}
	pin := store.FenceTarget{Kind: "workloads", TargetID: "worker-slot"}
	_, targetsDigest, _ := store.CanonicalFenceTargets([]store.FenceTarget{pin})
	q := launchadmission.DirectDeploymentApprovalQuery{
		Namespace: address.AccountID, ServiceAccount: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		ReplicaSetName: address.EnvironmentID + "-555d", ReplicaSetUID: uid(1),
		ProfileID: "profile", ProfileDigest: digest, LaunchPlanDigest: digest, AssignmentGeneration: "1", Revision: "7",
	}
	candidate := launchadmission.DeploymentPodCandidate{Query: q, PodName: q.ReplicaSetName + "-9b5d", PodUID: uid(2),
		AdmissionUID: uid(3), ShapeDigest: digest, Creator: "system:serviceaccount:kube-system:replicaset-controller", CreatorUID: uid(4)}
	for _, name := range []string{"exact selection", "assignment revision advanced", "Deployment UID changed", "candidate ReplicaSet UID changed"} {
		t.Run(name, func(t *testing.T) {
			target := &ioriv1.ControllerTarget{
				Target: &ioriv1.ControllerTargetSummary{Mode: "active", Generation: 1, Revision: proto.Int64(7), Address: &ioriv1.EnvironmentAddress{
					AccountId: address.AccountID, ProjectId: address.ProjectID, ApplicationId: address.ApplicationID, EnvironmentId: address.EnvironmentID}},
				PlanState: "usable", ProtectedTargets: []*ioriv1.FenceTarget{{Kind: pin.Kind, TargetId: pin.TargetID}}, ProtectedTargetsDigest: targetsDigest,
				Current: &ioriv1.SpecSnapshot{Revision: 7, SpecDigest: digest, Spec: &ioriv1.ApplicationSpec{}},
				LiveWorkloadIdentity: &ioriv1.LiveWorkloadIdentity{ClusterId: "cluster", Audience: "urn:iori:vault:workload",
					ServiceAccountId: "sva00000000000000001", ClientId: "soc00000000000000001", ExpiresAt: timestamppb.New(time.Now().Add(time.Minute))},
			}
			controller := ownercontrol.Scope{InstallationID: "installation", ControllerID: "controller", Target: pin, Address: fenceproof.Address(address)}
			receipt := assignmentcontroller.InitialSlotReceipt{Version: 1, Scope: controller, ComponentID: "worker",
				Generation: 1, Revision: 7, TargetsDigest: targetsDigest, Native: kubeobserve.WorkloadCreationReceipt{
					Object: workloadfence.Object{ClusterID: "cluster", Namespace: address.AccountID, NamespaceUID: uid(5),
						Name: address.EnvironmentID, UID: uid(6)},
					ServiceAccountUID: uid(7), AuditID: uid(8), Marker: digest,
				}}
			state := protectedFixtureDir(t)
			saveReceipt := func() {
				t.Helper()
				raw, err := json.Marshal(receipt)
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, state, address.EnvironmentID+"-initial-slot-receipt.json", raw, 0600)
			}
			saveReceipt()
			seed := bytes.Repeat([]byte{0x19}, ed25519.SeedSize)
			public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
			signer := effectSigner{Issuer: "owner", KeyID: "key", SeedFile: writeFile(t, state, "effect.seed", seed, 0400)}
			var records []workloadplans.DeploymentPodAdmission
			lookup := assignmentDeploymentApproval{
				key:    workloadfence.Key{InstallationID: "installation", OwnerID: pin.TargetID, TargetID: pin.TargetID},
				target: pin, controller: "controller", home: "acc00000000000000002", cluster: "cluster", component: "worker",
				readInitialSlot: assignmentcontroller.JournalAccessAt(state).ReadInitialSlotReceipt,
				effect: workloadEffectConfiguration{Signer: signer, Proofs: AssignmentProof{Audience: "iori", Keys: []ProofKey[FenceScope]{{
					Issuer: signer.Issuer, KeyID: signer.KeyID, PublicKey: base64.RawURLEncoding.EncodeToString(public),
					Scopes: []FenceScope{{Kind: pin.Kind, TargetID: pin.TargetID, Mechanism: "fenced_at_owner"}},
				}}}},
				plans: &loadedAssignmentLocalPlan{profile: q.ProfileID, preparation: &loadedWorkloadPlanPreparation{
					material: workloadplanapproval.MaterialConfig{ProfileDigest: q.ProfileDigest, VaultAudience: target.LiveWorkloadIdentity.Audience},
				}},
				targets: preparationTargetReader(func(context.Context, string) (*ioriv1.ControllerTarget, error) { return target, nil }),
				record: func(_ context.Context, record workloadplans.DeploymentPodAdmission) error {
					records = append(records, record)
					return nil
				},
			}
			selected, _, err := lookup.selectDeployment(t.Context(), q)
			if err != nil {
				t.Fatal(err)
			}
			var want error
			got := candidate
			switch name {
			case "assignment revision advanced":
				target.Target.Revision, target.Current.Revision = proto.Int64(8), 8
				want = workloadfence.ErrStale
			case "Deployment UID changed":
				receipt.Native.Object.UID = uid(9)
				saveReceipt()
				want = workloadfence.ErrStale
			case "candidate ReplicaSet UID changed":
				got.Query.ReplicaSetUID = uid(9)
				want = workloadfence.ErrDenied
			}
			if err := lookup.registerPod(t.Context(), got); !errors.Is(err, workloadfence.ErrDenied) {
				t.Fatalf("registration without a verified lookup returned %v", err)
			}
			ctx := context.WithValue(t.Context(), deploymentPodApprovalKey{}, &deploymentPodApprovalMemo{query: q, selected: selected})
			if err := lookup.registerPod(ctx, got); !errors.Is(err, want) {
				t.Fatalf("registration returned %v, want %v", err, want)
			}
			if want != nil {
				if len(records) != 0 {
					t.Fatal("registration wrote rejected Pod evidence")
				}
				return
			}
			if len(records) != 1 || records[0].Selection != selected.plan || records[0].ClusterID != "cluster" || records[0].PodUID != candidate.PodUID {
				t.Fatal("registration wrote an incorrectly scoped receipt")
			}
			witness, err := launchadmission.VerifyDeploymentPodWitness(records[0].Data, public)
			if err != nil || witness.Candidate != candidate || witness.DeploymentUID != receipt.Native.Object.UID ||
				witness.NamespaceUID != receipt.Native.Object.NamespaceUID || witness.ServiceAccountUID != receipt.Native.ServiceAccountUID {
				t.Fatalf("signed evidence did not bind the exact native receipt: %v", err)
			}
		})
	}
}
