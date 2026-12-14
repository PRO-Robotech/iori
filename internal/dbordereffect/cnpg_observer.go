// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package dbordereffect

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// ErrUnresolvedCNPGCreate means neither applied nor rejected was established.
var ErrUnresolvedCNPGCreate = fmt.Errorf("%w: CNPG CREATE evidence unresolved", dborderowner.ErrUnavailable)

// CNPGCreateAuditQuery is a selector for the authenticated audit source of the
// installed Kubernetes cluster. The writer-attempt ID belongs to CreateOptions
// and AdmissionUID belongs to AdmissionReview.
type CNPGCreateAuditQuery struct {
	Target        CreateTarget
	WebhookName   string
	AdmissionUID  string
	CNPGAttemptID string
}

// CNPGCreateAuditBatch contains all ResponseComplete candidates for the exact
// scoped annotation key or the field manager for CNPGAttemptID on the native
// target route. Include failed and conflicting events for those selectors.
// A truncated or uncertain read must return an error. Namespace identifies
// the reader's actual enrolled source, including cluster.
type CNPGCreateAuditBatch struct {
	Namespace NamespaceTarget
	Events    [][]byte
}

// CNPGCreateItemQuery requires a Most Recent GET in the installed cluster and
// namespace. The UID is the exact server-returned UID from the audit event.
type CNPGCreateItemQuery struct {
	Target CreateTarget
	UID    string
}

// CNPGCreateItemRead holds the native GET response and the reader's enrolled
// target. MeasuredAt is taken locally during this specific Most Recent read.
type CNPGCreateItemRead struct {
	Target     CreateTarget
	Object     []byte
	MeasuredAt time.Time
}

type ReadCNPGCreateDispatch func(context.Context, dborderowner.EffectOrder, dborderowner.EffectOperation) (dborderowner.EffectRecord, error)
type ReadCNPGCreateAudit func(context.Context, CNPGCreateAuditQuery) (CNPGCreateAuditBatch, error)
type ReadCNPGCreateItem func(context.Context, CNPGCreateItemQuery) (CNPGCreateItemRead, error)

// CNPGCreateObserverConfig supplies installed authority ports. ReadDispatch
// returns the exact WAL-confirmed historical effect. ResolvePlan reads the
// independently approved frozen plan, including for a draining order.
// ReadAudit authenticates kube-apiserver audit output from this installation.
// Install RequestResponse audit policy for the covered CREATE, and use the
// same WebhookName as the validating webhook configuration.
type CNPGCreateObserverConfig struct {
	Namespace       NamespaceTarget
	Writer          WriterIdentity
	WebhookName     string
	VerifyNamespace VerifyNamespace
	ResolvePlan     ResolveCreatePlan
	ReadDispatch    ReadCNPGCreateDispatch
	ReadAudit       ReadCNPGCreateAudit
	ReadItem        ReadCNPGCreateItem
}

type CNPGCreateObserver struct{ cfg CNPGCreateObserverConfig }

// CNPGCreateObservation joins one applied native request to its surviving
// resource. AuditID is separate from Outcome.RequestID, the AdmissionReview UID.
type CNPGCreateObservation struct {
	Outcome     dborderowner.EffectOutcome
	AuditID     string
	ObjectUID   string
	CompletedAt time.Time
}

func NewCNPGCreateObserver(cfg CNPGCreateObserverConfig) (*CNPGCreateObserver, error) {
	if !observedNamespaceValid(cfg.Namespace) || !principal.MatchString(cfg.Writer.Username) || !jwsv1.ValidJTI(cfg.Writer.UID) ||
		!objectName(cfg.WebhookName) || !strings.Contains(cfg.WebhookName, ".") ||
		cfg.VerifyNamespace == nil || cfg.ResolvePlan == nil || cfg.ReadDispatch == nil || cfg.ReadAudit == nil || cfg.ReadItem == nil {
		return nil, dborderowner.ErrInvalid
	}
	return &CNPGCreateObserver{cfg}, nil
}

func observedNamespaceValid(target NamespaceTarget) bool {
	a := target.Scope.Address
	return jwsv1.ValidID(target.Scope.InstallationID) && jwsv1.ValidID(a.AccountID) && jwsv1.ValidID(a.ProjectID) &&
		jwsv1.ValidApplicationID(a.ApplicationID) && jwsv1.ValidEnvironmentID(a.EnvironmentID) &&
		jwsv1.ValidID(target.ClusterID) && dnsLabel.MatchString(target.Namespace) && jwsv1.ValidJTI(target.NamespaceUID)
}

// ObserveApplied independently verifies a completed native CREATE and its
// current UID. It never records a disposition itself. Missing, duplicate or
// conflicting evidence leaves the one historical dispatch unresolved.
func (o *CNPGCreateObserver) ObserveApplied(ctx context.Context, target CreateTarget, order dborderowner.EffectOrder,
	operation dborderowner.EffectOperation,
) (CNPGCreateObservation, error) {
	var result CNPGCreateObservation
	if o == nil || ctx.Err() != nil || target.NamespaceTarget != o.cfg.Namespace || order.Key.Scope != o.cfg.Namespace.Scope ||
		!objectName(target.Name) || target.Resource == "" || cnpgResource(target.Kind) != target.Resource || !allowsOperation(target.Kind, operation) ||
		!dnsLabel.MatchString(order.Key.RequestID) || !jwsv1.ValidJTI(order.AttemptID) || !jwsv1.ValidJTI(order.DecisionID) {
		return result, ErrUnresolvedCNPGCreate
	}
	if err := o.cfg.VerifyNamespace(ctx, target.NamespaceTarget); err != nil || ctx.Err() != nil {
		return result, ErrUnresolvedCNPGCreate
	}
	plan, err := o.cfg.ResolvePlan(ctx, target, o.cfg.Writer)
	if err != nil || ctx.Err() != nil || plan.Order != order || plan.Operation != operation ||
		!workloaddelivery.ValidMaterialDigest(plan.PlanDigest) || !matchesPlan(target, o.cfg.Writer, plan.PlanDigest, plan) {
		return result, ErrUnresolvedCNPGCreate
	}
	record, err := o.cfg.ReadDispatch(ctx, order, operation)
	dispatch := record.Dispatch
	intent := plan.intent()
	attemptID := dispatch.Permit.CNPGAttemptID
	if err != nil || ctx.Err() != nil || dispatch.Permit.Intent != intent || !jwsv1.ValidJTI(attemptID) {
		return result, ErrUnresolvedCNPGCreate
	}
	claim := CreateClaim{Target: target, Request: dborderowner.EffectRequest{Intent: intent, RequestID: dispatch.RequestID, CNPGAttemptID: attemptID}}
	annotation, err := ConsumptionAuditValue(claim, dispatch)
	if err != nil {
		return result, ErrUnresolvedCNPGCreate
	}
	query := CNPGCreateAuditQuery{Target: target, WebhookName: o.cfg.WebhookName, AdmissionUID: dispatch.RequestID, CNPGAttemptID: attemptID}
	auditBatch, err := o.cfg.ReadAudit(ctx, query)
	if err != nil || ctx.Err() != nil || auditBatch.Namespace != target.NamespaceTarget || len(auditBatch.Events) != 1 {
		return result, ErrUnresolvedCNPGCreate
	}
	audit, ok := correlateCNPGCreateAudit(auditBatch.Events[0], query, dispatch, annotation, time.Now().UTC())
	if !ok {
		return result, ErrUnresolvedCNPGCreate
	}

	started := time.Now().UTC()
	current, err := o.cfg.ReadItem(ctx, CNPGCreateItemQuery{Target: target, UID: audit.objectUID})
	checkedAt := time.Now().UTC()
	if err != nil || ctx.Err() != nil || current.Target != target || current.MeasuredAt.Before(started) || current.MeasuredAt.After(checkedAt) {
		return result, ErrUnresolvedCNPGCreate
	}
	live := jsonObject(current.Object)
	uid, spec, ok := nativeCNPGObject(live, target)
	if !ok || uid != audit.objectUID || objectSpecDigest(spec) != audit.specDigest {
		return result, ErrUnresolvedCNPGCreate
	}
	if err := o.cfg.VerifyNamespace(ctx, target.NamespaceTarget); err != nil || ctx.Err() != nil {
		return result, ErrUnresolvedCNPGCreate
	}
	native, _ := json.Marshal([]string{annotation, audit.id, audit.objectUID, audit.completedAt.UTC().Format(time.RFC3339Nano), audit.specDigest})
	outcome := dborderowner.EffectOutcome{Intent: intent, PermitID: dispatch.Permit.ID, RequestID: dispatch.RequestID,
		Disposition: dborderowner.EffectApplied, NativeDigest: domainDigest("iori/database/kubernetes/create-applied/v1", native)}
	if record.Resolution != nil && record.Resolution.Outcome != outcome {
		return result, ErrUnresolvedCNPGCreate
	}
	return CNPGCreateObservation{Outcome: outcome, AuditID: audit.id, ObjectUID: audit.objectUID, CompletedAt: audit.completedAt}, nil
}
