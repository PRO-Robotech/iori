//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/dbordereffect"
	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jobissuance"
	"github.com/PRO-Robotech/iori/internal/jobledger"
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
		job.JobUID == key.JobUID && pod.PodUID == key.PodUID && pod.PodName != "" &&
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

type nativeJobMigrationNetwork struct {
	kube   *cnpgNetworkKubernetes
	mu     sync.RWMutex
	closed bool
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
	return &nativeJobMigrationNetwork{kube: kube}, nil
}

func (m *nativeJobMigrationNetwork) enable(ctx context.Context, lease dbordereffect.CNPGMigrationLeaseRequest,
	handoff workloadfederation.JobMigrationHandoff,
) error {
	intent := cnpgMigrationNetworkIntent{Lease: lease, Witness: handoff.Witness, AttemptID: handoff.AttemptID, Prepare: handoff.Prepare}
	if !intent.valid() || ctx.Err() != nil || !time.Now().Before(handoff.ValidUntil) || !time.Now().Before(lease.ExpiresAt) {
		return dborderowner.ErrDenied
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return dborderowner.ErrUnavailable
	}
	ctx, cancel := context.WithDeadline(ctx, handoff.ValidUntil)
	defer cancel()
	current, err := m.kube.confirmMigrationIngress(ctx, intent)
	if err != nil {
		return errors.Join(err, m.closeGrant(ctx, current, false))
	}
	if err := m.kube.apply(ctx, current, true, false); err != nil {
		return errors.Join(err, m.closeGrant(ctx, current, false))
	}
	_, err = m.kube.confirmMigrationIngress(ctx, current)
	if err != nil {
		return errors.Join(err, m.closeGrant(ctx, current, false))
	}
	return nil
}

func (m *nativeJobMigrationNetwork) closeGrant(ctx context.Context, intent cnpgMigrationNetworkIntent, remove bool) error {
	bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), m.kube.timeout)
	defer cancel()
	return m.kube.apply(bounded, intent, false, remove)
}

type confirmCNPGMigrationNetwork func(context.Context, *workloadfederation.JobApprovalObserver,
	dbordereffect.CNPGMigrationLeaseRequest, workloadfederation.JobMigrationHandoff) error

type revokeCNPGMigrationNetworkLease func(context.Context, dbordereffect.CNPGMigrationLeaseRequest) error

func (m *nativeJobMigrationNetwork) start(ctx context.Context, observation *nativeWorkloadObservation,
	confirm confirmCNPGMigrationNetwork, revoke revokeCNPGMigrationNetworkLease,
) func() {
	check := func(ctx context.Context, intent cnpgMigrationNetworkIntent) error {
		return confirmJobMigrationNetwork(ctx, observation, confirm, intent)
	}
	worker, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(cnpgNetworkRecheckInterval)
		defer ticker.Stop()
		for {
			m.sweep(worker, check, revoke, false)
			select {
			case <-worker.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return sync.OnceFunc(func() {
		m.mu.Lock()
		m.closed = true
		m.mu.Unlock()
		cancel()
		<-done
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer stop()
		defer m.kube.client.CloseIdleConnections()
		m.sweep(cleanup, check, nil, true)
	})
}

func (m *nativeJobMigrationNetwork) sweep(ctx context.Context,
	check func(context.Context, cnpgMigrationNetworkIntent) error, revoke revokeCNPGMigrationNetworkLease, closing bool,
) {
	bounded, stop := context.WithTimeout(ctx, m.kube.timeout)
	var intents []cnpgMigrationNetworkIntent
	err := m.kube.visitPolicies(bounded, cnpgMigrationNetworkOwnerLabel+"=true", func(raw json.RawMessage) error {
		if intent, ok := decodeCNPGMigrationNetworkPolicy(raw, m.kube.namespaceUID); ok {
			intents = append(intents, intent)
		}
		return nil
	})
	stop()
	if err != nil {
		return
	}
	for _, intent := range intents {
		if ctx.Err() != nil {
			return
		}
		if closing {
			_ = m.closeGrant(ctx, intent, false)
			continue
		}
		m.reconcile(ctx, intent, check, revoke)
	}
}

func (m *nativeJobMigrationNetwork) reconcile(ctx context.Context, intent cnpgMigrationNetworkIntent,
	check func(context.Context, cnpgMigrationNetworkIntent) error, revoke revokeCNPGMigrationNetworkLease,
) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return
	}
	if !time.Now().Before(intent.Lease.ExpiresAt) {
		_ = m.closeGrant(ctx, intent, true)
		return
	}
	bounded, stop := context.WithTimeout(ctx, m.kube.timeout)
	defer stop()
	if err := check(bounded, intent); err != nil {
		withdrawn := bounded.Err() == nil && (errors.Is(err, workloadfederation.ErrApprovalDenied) ||
			errors.Is(err, dborderowner.ErrDenied) || errors.Is(err, dborderowner.ErrNotFound) ||
			errors.Is(err, jobledger.ErrDenied) || errors.Is(err, jobledger.ErrStale))
		m.withdraw(ctx, intent, withdrawn, revoke)
		return
	}
	if _, err := m.kube.confirmMigrationIngress(bounded, intent); err != nil {
		_ = m.closeGrant(ctx, intent, false)
		return
	}
	if err := m.kube.apply(bounded, intent, true, false); err != nil {
		_ = m.closeGrant(ctx, intent, false)
		return
	}
	if _, err := m.kube.confirmMigrationIngress(bounded, intent); err != nil {
		_ = m.closeGrant(ctx, intent, false)
	}
}

func (m *nativeJobMigrationNetwork) withdraw(ctx context.Context, intent cnpgMigrationNetworkIntent,
	confirmed bool, revoke revokeCNPGMigrationNetworkLease,
) {
	if err := m.closeGrant(ctx, intent, false); err != nil || !confirmed {
		return
	}
	if revoke != nil {
		bounded, cancel := context.WithTimeout(ctx, workloaddelivery.MaxPrepareDuration)
		defer cancel()
		if err := revoke(bounded, intent.Lease); err != nil {
			// A closed policy retains the exact request for retrying the SQL fence.
			return
		}
	}
	_ = m.closeGrant(ctx, intent, true)
}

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
