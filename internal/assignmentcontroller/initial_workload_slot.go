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
	TargetID string
	Creator  *kubeobserve.WorkloadSlotCreator
	Audit    kubeobserve.WorkloadSlotCreateAudit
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

type initialSlotRecord struct {
	Version    int                                  `json:"version"`
	Basis      initialSlotBasis                     `json:"basis"`
	Intent     kubeobserve.WorkloadSlotCreateIntent `json:"intent"`
	Dispatched bool                                 `json:"dispatched"`
	Object     *ownercontrol.WorkloadSlotIdentity   `json:"object,omitempty"`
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
	path := filepath.Join(c.journal.directory, enrollment.Address.EnvironmentID+"-initial-workload-slot.json")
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
		observed, err = slot.Creator.RecoverCreated(ctx, record.Intent, slot.Audit)
	} else {
		authorize := func(ctx context.Context) error {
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
			record.Dispatched = true
			if err := c.journal.saveInitialSlot(path, record); err != nil {
				return err
			}
			if err := c.recheck(ctx, enrollment, current); err != nil {
				// The dispatch callback still owns the unsent request.
				record.Dispatched = false
				return errors.Join(err, c.journal.saveInitialSlot(path, record))
			}
			return nil
		}
		send, prepareErr := slot.Creator.Prepare(ctx, record.Intent, authorize)
		if prepareErr != nil {
			return nil, prepareErr
		}
		observed, err = send(ctx)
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
	var record initialSlotRecord
	if json.Unmarshal(raw, &record) != nil {
		return nil, errRecoveryRequired
	}
	basis, owner := record.Basis, enrollment.Owners[0]
	digest, err := basis.assignmentDigest()
	if err != nil || record.Version != initialSlotRecordVersion || basis.Binding != enrollment.Binding ||
		basis.Scope != owner.Scope || basis.ComponentID != owner.OrdinaryWorkloadComponentID ||
		!basis.Pair.valid() || basis.Pair.Generation != 1 || basis.Pair.Revision <= 0 ||
		!digestPattern.MatchString(basis.PolicyDigest) || !digestPattern.MatchString(basis.SpecDigest) ||
		record.Intent.AssignmentDigest != digest || !jwsv1.ValidJTI(record.Intent.AuditID) ||
		!digestPattern.MatchString("sha256:"+record.Intent.Secret) {
		return nil, errRecoveryRequired
	}
	if record.Object != nil {
		pin.UID = record.Object.UID
		if !record.Dispatched || !jwsv1.ValidID(pin.UID) || pin != workloadfence.Object(*record.Object) {
			return nil, errRecoveryRequired
		}
	}
	encoded, err := json.Marshal(&record)
	if err != nil || !bytes.Equal(raw, encoded) {
		return nil, errRecoveryRequired
	}
	if err := j.syncDirectory(); err != nil {
		return nil, err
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
