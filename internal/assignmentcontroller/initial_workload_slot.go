// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/ownercontrol"
	"github.com/PRO-Robotech/iori/internal/trustedfile"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const initialSlotRecordVersion = 1

var errInitialSlotEnrollment = errors.New("initial workload slot requires one exact ordinary workload owner and native enrollment")

// InitialWorkloadSlot seals one installed ordinary workload slot. Only an
// exact Environment enrollment may supply the Kubernetes creation capability.
type InitialWorkloadSlot struct {
	TargetID     string
	Creator      *kubeobserve.WorkloadSlotCreator
	Audit        kubeobserve.WorkloadSlotCreateAudit
	Witness      kubeobserve.ReadCreateWitness
	CloseExpired kubeobserve.CloseExpiredCreate
	// PublishBinding lets the in-process workload owner open only after a
	// completed creation record has been durably published.
	PublishBinding bool
}

func (e Enrollment) initialSlotBinding() (string, error) {
	slot := e.InitialWorkloadSlot
	if slot == nil || len(e.Owners) != 1 || e.RoutedBootstrap != nil || e.RoutedStatus != nil {
		return "", errInitialSlotEnrollment
	}
	owner := e.Owners[0]
	if owner.Target.Kind != "workloads" || owner.Target.TargetID != slot.TargetID ||
		!componentPattern.MatchString(owner.OrdinaryWorkloadComponentID) {
		return "", errInitialSlotEnrollment
	}
	_, native, err := slot.Creator.EnrollmentBinding(e.Address.AccountID, e.Address.ApplicationID)
	if err != nil {
		return "", errInitialSlotEnrollment
	}
	material := strings.Join([]string{
		"iori/controller-initial-workload-slot/v1", e.Binding, owner.Target.TargetID, owner.OrdinaryWorkloadComponentID,
		native, slot.Audit.Writer, slot.Audit.WriterUID, slot.Audit.Webhook,
	}, "\x00")
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(material))), nil
}

type initialSlotBasis struct {
	Binding      string             `json:"binding"`
	Scope        ownercontrol.Scope `json:"scope"`
	ComponentID  string             `json:"componentId"`
	Pair         pair               `json:"pair"`
	PolicyDigest string             `json:"policyDigest"`
	SpecDigest   string             `json:"specDigest"`
}

func (b initialSlotBasis) assignmentDigest() (string, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return "", errJournal
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), nil
}

func (b initialSlotBasis) preparedCreateScope() kubeobserve.PreparedWorkloadCreateScope {
	return kubeobserve.PreparedWorkloadCreateScope{
		InstallationID: b.Scope.InstallationID, ControllerID: b.Scope.ControllerID,
		Address: b.Scope.Address, TargetID: b.Scope.Target.TargetID, ComponentID: b.ComponentID,
		Generation: b.Pair.Generation, Revision: b.Pair.Revision, TargetsDigest: b.Pair.Digest,
		SpecDigest: b.SpecDigest, PolicyDigest: b.PolicyDigest,
	}
}

type initialSlotRecord struct {
	Version    int                                  `json:"version"`
	Basis      initialSlotBasis                     `json:"basis"`
	Intent     kubeobserve.WorkloadSlotCreateIntent `json:"intent"`
	Dispatched bool                                 `json:"dispatched"`
	Object     *ownercontrol.WorkloadSlotIdentity   `json:"object,omitempty"`
	Prepared   kubeobserve.PreparedWorkloadCreate   `json:"prepared,omitzero"`
}

func initialSlotPath(directory, environmentID string) string {
	return filepath.Join(directory, environmentID+"-initial-workload-slot.json")
}

func (c *Controller) reconcileInitialWorkloadSlot(ctx context.Context, enrollment Enrollment, current snapshot,
	policyDigest string,
) (bool, error) {
	slot := enrollment.InitialWorkloadSlot
	owner := enrollment.Owners[0]
	pin, _, err := slot.Creator.EnrollmentBinding(enrollment.Address.AccountID, enrollment.Address.ApplicationID)
	if err != nil {
		return false, errInitialSlotEnrollment
	}
	path := initialSlotPath(c.journal.directory, enrollment.Address.EnvironmentID)
	record, err := c.journal.loadInitialSlot(path, enrollment, pin)
	if err != nil {
		return false, err
	}
	if record == nil || record.Object == nil {
		if current.pair.Generation != 1 || current.mode != pendingMode {
			return false, errRecoveryRequired
		}
		if current.pair.Revision == 0 {
			return false, nil
		}
		basis, err := initialSlotAuthorization(enrollment, current, policyDigest)
		if err != nil {
			return false, err
		}
		record, err = c.confirmInitialSlot(ctx, enrollment, current, path, basis, record)
		if err != nil {
			return false, err
		}
	} else if record.Basis.Pair == current.pair &&
		(record.Basis.PolicyDigest != policyDigest || record.Basis.SpecDigest != current.target.GetCurrent().GetSpecDigest()) {
		return false, errTargetChanged
	}
	deployment := workloadfence.Object(*record.Object)
	for _, profile := range enrollment.OrdinaryStatus {
		if profile.ClusterID != deployment.ClusterID || profile.NamespaceUID != deployment.NamespaceUID || profile.DeploymentUID != deployment.UID {
			return false, errOrdinaryStatusEvidence
		}
	}
	if err := slot.Creator.VerifyLifetime(ctx, deployment); err != nil {
		return false, err
	}
	if slot.PublishBinding {
		if err := c.recheck(ctx, enrollment, current); err != nil {
			return false, err
		}
		native, err := slot.Creator.CreationReceipt(record.Intent, deployment)
		if err != nil {
			return false, err
		}
		receipt := InitialSlotReceipt{Version: initialSlotReceiptVersion, Scope: record.Basis.Scope,
			ComponentID: record.Basis.ComponentID, Generation: record.Basis.Pair.Generation,
			Revision: record.Basis.Pair.Revision, TargetsDigest: record.Basis.Pair.Digest, Native: native}
		if err := c.journal.publishInitialSlotReceipt(receipt); err != nil {
			return false, err
		}
	}
	request := action("read-slot", current.pair)
	request.ComponentID = owner.OrdinaryWorkloadComponentID
	identity, err := ownerCall[ownercontrol.WorkloadSlotIdentity](ctx, owner, request, "slot")
	if err != nil {
		return false, err
	}
	if identity != *record.Object {
		return false, errOwnerResponse
	}
	if err := c.recheck(ctx, enrollment, current); err != nil {
		return false, err
	}
	return true, nil
}

func initialSlotAuthorization(enrollment Enrollment, current snapshot, policyDigest string) (initialSlotBasis, error) {
	actual, normalized, err := enrolledRevisionSpec(current.target, enrollment, pendingMode)
	if err != nil || actual != current.pair || normalized == nil || len(normalized.Spec.GetComponents()) != 1 {
		return initialSlotBasis{}, errTargetChanged
	}
	owner := enrollment.Owners[0]
	component := normalized.Spec.GetComponents()[0]
	if component.GetComponentId() != owner.OrdinaryWorkloadComponentID || component.GetRoute() != nil ||
		(component.GetKind() != "web" && component.GetKind() != "worker") {
		return initialSlotBasis{}, errInitialSlotEnrollment
	}
	return initialSlotBasis{Binding: enrollment.Binding, Scope: owner.Scope, ComponentID: owner.OrdinaryWorkloadComponentID,
		Pair: actual, PolicyDigest: policyDigest, SpecDigest: normalized.Digest}, nil
}

func (c *Controller) confirmInitialSlot(ctx context.Context, enrollment Enrollment, current snapshot, path string,
	basis initialSlotBasis, record *initialSlotRecord,
) (*initialSlotRecord, error) {
	slot := enrollment.InitialWorkloadSlot
	if record != nil && record.Basis.Pair == basis.Pair && record.Basis != basis {
		return nil, errTargetChanged
	}
	var admitted kubeobserve.UID
	if record != nil && record.Dispatched && slot.Witness != nil {
		uid, err := slot.Witness(ctx, record.Prepared)
		if err == nil && uid != "" {
			admitted = uid
		} else {
			if err := c.retireInitialSlot(ctx, enrollment, current, basis, record); err != nil {
				return nil, err
			}
			record = nil
		}
	}
	if record == nil || (!record.Dispatched && record.Basis != basis) {
		if record != nil && !basis.Pair.advances(record.Basis.Pair) {
			return nil, errRecoveryRequired
		}
		digest, err := basis.assignmentDigest()
		if err != nil {
			return nil, err
		}
		intent, err := kubeobserve.NewWorkloadSlotCreateIntent(digest)
		if err != nil {
			return nil, err
		}
		record = &initialSlotRecord{Version: initialSlotRecordVersion, Basis: basis, Intent: intent}
		if err := c.journal.saveInitialSlot(path, record); err != nil {
			return nil, err
		}
	}
	var observed workloadfence.ObjectState
	var err error
	if record.Dispatched {
		if slot.Witness == nil {
			observed, err = slot.Creator.RecoverCreated(ctx, record.Intent, slot.Audit)
		} else {
			observed, err = slot.Creator.ReadCreated(ctx, record.Intent, admitted)
		}
	} else {
		authorize := func(ctx context.Context, prepared kubeobserve.PreparedWorkloadCreate) error {
			fresh, err := c.readTarget(ctx, enrollment)
			if err != nil {
				return err
			}
			policy, err := fresh.policyDigest()
			if err != nil {
				return err
			}
			authorized, err := initialSlotAuthorization(enrollment, fresh, policy)
			if err != nil || authorized != basis {
				return errTargetChanged
			}
			record.Dispatched, record.Prepared = true, prepared
			if err := c.journal.saveInitialSlot(path, record); err != nil {
				return err
			}
			if err := c.recheck(ctx, enrollment, current); err != nil {
				// The dispatch callback still owns the unsent request.
				record.Dispatched = false
				record.Prepared = kubeobserve.PreparedWorkloadCreate{}
				return errors.Join(err, c.journal.saveInitialSlot(path, record))
			}
			return nil
		}
		var send func(context.Context) (workloadfence.ObjectState, error)
		var prepareErr error
		if enrollment.installationInitialWorkload {
			send, prepareErr = slot.Creator.PrepareWithAdmission(ctx, record.Intent, basis.preparedCreateScope(), authorize)
		} else {
			send, prepareErr = slot.Creator.Prepare(ctx, record.Intent, func(ctx context.Context) error {
				return authorize(ctx, kubeobserve.PreparedWorkloadCreate{})
			})
		}
		if prepareErr != nil {
			return nil, prepareErr
		}
		observed, err = send(ctx)
		if err == nil && slot.Witness != nil {
			uid, readErr := slot.Witness(ctx, record.Prepared)
			if readErr != nil || string(uid) != observed.Object.UID {
				return nil, errRecoveryRequired
			}
		}
	}
	if err != nil {
		return nil, err
	}
	identity := ownercontrol.WorkloadSlotIdentity(observed.Object)
	record.Object = &identity
	if err := c.journal.saveInitialSlot(path, record); err != nil {
		return nil, err
	}
	if err := c.recheck(ctx, enrollment, current); err != nil {
		return nil, err
	}
	return record, nil
}

// retireInitialSlot runs under the Environment's initial slot lock. Keep the old
// intent on disk until admission is permanently fenced and the exact slot is
// vacant. A crash after closure can safely repeat those checks.
func (c *Controller) retireInitialSlot(ctx context.Context, enrollment Enrollment, current snapshot,
	basis initialSlotBasis, record *initialSlotRecord,
) error {
	slot := enrollment.InitialWorkloadSlot
	prepared := record.Prepared
	previous := record.Basis
	if !enrollment.installationInitialWorkload || slot.CloseExpired == nil || record.Object != nil ||
		previous.Binding != basis.Binding || previous.Scope != basis.Scope || previous.ComponentID != basis.ComponentID ||
		(previous != basis && !basis.Pair.advances(previous.Pair)) ||
		prepared.Scope != previous.preparedCreateScope() || prepared.ExpiresUnix > time.Now().Unix() ||
		!slot.Creator.MatchesPreparation(record.Intent, prepared) {
		return errRecoveryRequired
	}
	if err := c.recheck(ctx, enrollment, current); err != nil {
		return err
	}
	if err := slot.CloseExpired(ctx, prepared); err != nil {
		return errRecoveryRequired
	}
	if err := slot.Creator.ConfirmVacant(ctx); err != nil {
		return err
	}
	return c.recheck(ctx, enrollment, current)
}

func (j *Journal) loadInitialSlot(path string, enrollment Enrollment, pin workloadfence.Object) (*initialSlotRecord, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, errJournal
	}
	raw, err := trustedfile.Read(path, maxJournalBytes, true)
	if err != nil {
		return nil, errJournal
	}
	record, err := decodeInitialSlotRecord(raw)
	if err != nil {
		return nil, err
	}
	basis, owner := record.Basis, enrollment.Owners[0]
	if basis.Binding != enrollment.Binding || basis.Scope != owner.Scope || basis.ComponentID != owner.OrdinaryWorkloadComponentID {
		return nil, errRecoveryRequired
	}
	if record.Prepared != (kubeobserve.PreparedWorkloadCreate{}) &&
		(record.Prepared.Key.ClusterID != pin.ClusterID || record.Prepared.Key.Name != pin.Name ||
			string(record.Prepared.NamespaceUID) != pin.NamespaceUID) {
		return nil, errRecoveryRequired
	}
	if record.Object != nil {
		pin.UID = record.Object.UID
		if pin != workloadfence.Object(*record.Object) {
			return nil, errRecoveryRequired
		}
	}
	if err := j.syncDirectory(); err != nil {
		return nil, err
	}
	return record, nil
}

func decodeInitialSlotRecord(raw []byte) (*initialSlotRecord, error) {
	var record initialSlotRecord
	if json.Unmarshal(raw, &record) != nil {
		return nil, errRecoveryRequired
	}
	basis := record.Basis
	digest, err := basis.assignmentDigest()
	if err != nil || record.Version != initialSlotRecordVersion ||
		!basis.Pair.valid() || basis.Pair.Generation != 1 || basis.Pair.Revision <= 0 ||
		!digestPattern.MatchString(basis.PolicyDigest) || !digestPattern.MatchString(basis.SpecDigest) ||
		record.Intent.AssignmentDigest != digest || !jwsv1.ValidJTI(record.Intent.AuditID) ||
		!digestPattern.MatchString("sha256:"+record.Intent.Secret) {
		return nil, errRecoveryRequired
	}
	if record.Object != nil && (!record.Dispatched || !jwsv1.ValidID(record.Object.UID)) {
		return nil, errRecoveryRequired
	}
	if prepared := record.Prepared; prepared != (kubeobserve.PreparedWorkloadCreate{}) &&
		(!record.Dispatched || prepared.Key.Kind != "Deployment" || prepared.Scope != basis.preparedCreateScope() ||
			prepared.AuditID != record.Intent.AuditID || !prepared.Valid()) {
		return nil, errRecoveryRequired
	}
	encoded, err := json.Marshal(record)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, errRecoveryRequired
	}
	return &record, nil
}

func (j *Journal) saveInitialSlot(path string, record *initialSlotRecord) error {
	raw, err := json.Marshal(record)
	if err != nil || len(raw) > maxJournalBytes || trustedfile.WritePrivate(path, raw) != nil {
		return errJournal
	}
	return nil
}
