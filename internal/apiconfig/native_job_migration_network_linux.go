//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
)

const (
	cnpgMigrationNetworkOwnerLabel = "iori.pro-robotech.io/cnpg-migration-ingress"
	cnpgMigrationNetworkPrefix     = "iori-cnpg-migration-"
	cnpgMigrationJobUIDLabel       = "batch.kubernetes.io/controller-uid"
)

// The persisted locators are public. The reconciler re-reads the private plan,
// exact admitted Pod, committed migration lease and database authority.
type cnpgMigrationNetworkIntent struct {
	Lease     dbordereffect.CNPGMigrationLeaseRequest
	Witness   workloadfederation.JobMigrationWitness
	AttemptID string
	Prepare   jobissuance.Receipt
}

func (i cnpgMigrationNetworkIntent) valid() bool {
	job, pod, key := i.Witness.Run, i.Witness.Pod, i.Lease.Key
	account := i.Lease.Job.Address.AccountID
	return i.Lease.Valid() && i.Lease.Job.InstallationID == "iori-mvp" && key.Database.Namespace.Namespace == cnpgNetworkPolicyNamespace &&
		key.Database.Namespace.ClusterID == "iori-kind" && ids.IsValid(account, "acc") &&
		job.Key == i.Lease.Job && job.Gate.Open && job.Gate.Scope.InstallationID == "iori-mvp" &&
		job.Gate.Scope.OwnerID == "native-jobs" && job.Gate.Scope.TargetID == "native-jobs" && job.Gate.Scope.Address == job.Key.Address &&
		job.Slot.ClusterID == "iori-kind" && job.Slot.Namespace == account && jwsv1.ValidJTI(job.Slot.NamespaceUID) &&
		job.JobUID == key.JobUID && pod.PodUID == key.PodUID && workloaddelivery.ValidConfigMapName(pod.PodName) &&
		jwsv1.ValidID(pod.ProfileID) && workloaddelivery.ValidMaterialDigest(pod.LaunchPlanDigest) &&
		workloaddelivery.ValidMaterialDigest(pod.MaterialDigest) &&
		i.Witness.Selection.Valid() && i.Witness.Selection.DecisionID == key.DecisionID && i.Witness.Selection.ApprovalDigest == key.ApprovalDigest &&
		jwsv1.ValidJTI(i.Witness.ServiceAccountUID) && jwsv1.ValidJTI(i.Witness.AuditID) && jwsv1.ValidJTI(i.AttemptID) &&
		workloaddelivery.ValidMaterialDigest(i.Witness.SpecDigest) && workloaddelivery.ValidMaterialDigest(i.Witness.ImageDigest) &&
		workloaddelivery.ValidMaterialDigest(i.Witness.TemplateDigest) &&
		workloaddelivery.ValidMaterialDigest(i.Prepare.Digest) && !i.Prepare.RecordedAt.IsZero()
}

func (i cnpgMigrationNetworkIntent) targetNamespaceUID() string {
	return i.Lease.Key.Database.Namespace.NamespaceUID
}

func (i cnpgMigrationNetworkIntent) name() string {
	digest := strings.TrimPrefix(i.Lease.Key.LeaseDigest, "sha256:")
	return cnpgMigrationNetworkPrefix + digest[:40]
}

func (i cnpgMigrationNetworkIntent) target() (dbordereffect.CNPGMaterialTarget, error) {
	if !i.valid() {
		return dbordereffect.CNPGMaterialTarget{}, dborderowner.ErrDenied
	}
	database := i.Lease.Key.Database
	return dbordereffect.CNPGMaterialTargetForOrder(database.Namespace, database.Order)
}

func (i cnpgMigrationNetworkIntent) policy(open bool) (cnpgNetworkPolicyObject, error) {
	var empty cnpgNetworkPolicyObject
	target, err := i.target()
	if err != nil {
		return empty, err
	}
	data, err := json.Marshal(i)
	if err != nil || len(data) > cnpgNetworkObjectLimit/2 {
		return empty, dborderowner.ErrInvalid
	}
	account, env := i.Lease.Job.Address.AccountID, i.Lease.Job.Address.EnvironmentID
	jobUID := i.Lease.Key.JobUID
	policy := cnpgNetworkPolicyObject{APIVersion: cnpgNetworkPolicyAPI, Kind: "NetworkPolicy",
		Metadata: cnpgMaterialGrantMeta{Name: i.name(), Namespace: cnpgNetworkPolicyNamespace,
			Labels: map[string]string{cnpgMigrationNetworkOwnerLabel: "true"},
			Annotations: map[string]string{cnpgNetworkIntentAnnotation: string(data), cnpgNetworkAccountAnnotation: account,
				cnpgNetworkEnvironmentAnnotation: env, cnpgNetworkLabelAnnotation: jobUID},
			OwnerReferences: []cnpgMaterialGrantOwner{{APIVersion: "postgresql.cnpg.io/v1", Kind: "Cluster",
				Name: target.ClusterName, UID: i.Lease.Key.Database.Resources.DatabaseClusterUID}}},
		Spec: cnpgNetworkPolicySpec{PolicyTypes: []string{"Ingress"}, PodSelector: cnpgNetworkSelector{MatchLabels: map[string]string{
			"cnpg.io/cluster": target.ClusterName, "cnpg.io/podRole": "instance", "cnpg.io/instanceRole": "primary",
		}}}}
	if open {
		policy.Spec.Ingress = []cnpgNetworkIngress{{From: []cnpgNetworkPeer{{
			NamespaceSelector: cnpgNetworkSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": account}},
			PodSelector: cnpgNetworkSelector{MatchLabels: map[string]string{
				assignmentWorkloadEnvironmentLabel: env, cnpgMigrationJobUIDLabel: jobUID,
			}},
		}}, Ports: []cnpgNetworkPort{{Protocol: "TCP", Port: 5432}}}}
	}
	return policy, nil
}

func openNativeJobMigrationNetwork(cnpgFile string) (*nativeJobMigrationNetwork, error) {
	if !validMaterialPath(cnpgFile) {
		return nil, dborderowner.ErrInvalid
	}
	cnpg, err := LoadAssignmentDatabaseCNPG(cnpgFile)
	if err != nil {
		return nil, err
	}
	kube, err := openCNPGNetworkKubernetes(cnpg)
	if err != nil {
		return nil, err
	}
	return newNativeJobMigrationNetwork(kube), nil
}

type confirmCNPGMigrationNetwork func(context.Context, *workloadfederation.JobApprovalObserver,
	dbordereffect.CNPGMigrationLeaseRequest, workloadfederation.JobMigrationHandoff) error

func confirmJobMigrationNetwork(ctx context.Context, observation *nativeWorkloadObservation,
	confirm confirmCNPGMigrationNetwork, intent cnpgMigrationNetworkIntent,
) error {
	witness := intent.Witness
	account := witness.Run.Key.Address
	read, identity, err := observation.readJob(ctx, workloadfederation.PodBinding{Namespace: account.AccountID,
		ServiceAccount: account.ApplicationID, ServiceAccountUID: witness.ServiceAccountUID,
		PodName: witness.Pod.PodName, PodUID: witness.Pod.PodUID}, witness.Pod)
	if err != nil {
		return err
	}
	if read.receipt.Run != witness.Run {
		return workloadfederation.ErrApprovalDenied
	}
	observer, err := read.observer(identity)
	if err != nil {
		return err
	}
	defer observer.CloseIdleConnections()
	deadline, _ := ctx.Deadline()
	return confirm(ctx, observer, intent.Lease, workloadfederation.JobMigrationHandoff{
		Witness: witness, AttemptID: intent.AttemptID, Prepare: intent.Prepare, ValidUntil: deadline,
	})
}

func decodeCNPGMigrationNetworkPolicy(raw []byte, namespaceUID string) (cnpgMigrationNetworkIntent, bool) {
	var intent cnpgMigrationNetworkIntent
	var item cnpgNetworkPolicyObject
	if !decodeListedCNPGNetworkPolicy(raw, &item) || !strings.HasPrefix(item.Metadata.Name, cnpgMigrationNetworkPrefix) ||
		!decodeDatabaseOwnerPacket([]byte(item.Metadata.Annotations[cnpgNetworkIntentAnnotation]), &intent) ||
		intent.targetNamespaceUID() != namespaceUID || !cnpgNetworkPolicyMatches(item, intent) {
		return cnpgMigrationNetworkIntent{}, false
	}
	return intent, true
}
