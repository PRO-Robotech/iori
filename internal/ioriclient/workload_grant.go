// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
)

const (
	workloadUseRole        = "rol194df6dc521732ed8"
	workloadRevokeMetadata = "type.googleapis.com/kaname.cloud.iam.v1.RevokeAccessBindingMetadata"
)

// WorkloadProjectGrant builds the role binding for a single Secret, Config or PostgreSQL order.
func WorkloadProjectGrant(projectID, serviceAccountID, kind, itemID string) KanameProjectGrant {
	return KanameProjectGrant{
		ProjectID: projectID,
		RoleID:    workloadUseRole,
		Subject:   &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT, Id: serviceAccountID},
		Targets:   []*iamv1.ResourceRef{{Type: "iori." + kind, Id: itemID}},
	}
}

func (g KanameProjectGrant) validWorkloadGrant() bool {
	if g.RoleID != workloadUseRole || !ids.IsValid(g.ProjectID, "prj") ||
		g.Subject.GetType() != iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT || !ids.IsValid(g.Subject.GetId(), "sva") ||
		len(g.Targets) != 1 {
		return false
	}
	kind, typed := strings.CutPrefix(g.Targets[0].GetType(), "iori.")
	id := g.Targets[0].GetId()
	return typed && (vaultinput.ValidItemID(kind, id) || kind == "database" && databaseidentity.ValidSourceID(id))
}

// ReadWorkloadGrant reads the exact binding as the human who granted it.
func (c *ChildRegistrationClient) ReadWorkloadGrant(ctx context.Context, subject string, grant KanameProjectGrant,
	bindingID string,
) (*iamv1.AccessBinding, error) {
	if !grant.validWorkloadGrant() || !ids.IsValid(bindingID, "acb") {
		return nil, inputError("invalid exact Kaname workload binding")
	}
	var binding iamv1.AccessBinding
	if err := c.projectRequest(ctx, http.MethodGet, projectBindingPath+"/"+bindingID, nil, nil, subject, projectOperationLimit, &binding); err != nil {
		return nil, err
	}
	if !matchingWorkloadGrant(&binding, subject, bindingID, grant) {
		return nil, protocolError("Kaname binding does not match this user's exact workload grant")
	}
	return &binding, nil
}

func matchingWorkloadGrant(binding *iamv1.AccessBinding, subject, bindingID string, grant KanameProjectGrant) bool {
	if !matchingProjectGrantTarget(binding, bindingID, grant) || binding.GetSystem() || binding.GetGrantedRelation() != "" ||
		"user:"+binding.GetGrantedByUserId() != subject || binding.GetDeletionProtection() || binding.GetExpiresAt() != nil ||
		(binding.GetSubjectType() != "" && binding.GetSubjectType() != "service_account") ||
		(binding.GetSubjectId() != "" && binding.GetSubjectId() != grant.Subject.GetId()) {
		return false
	}
	switch binding.GetStatus() {
	case iamv1.AccessBinding_ACTIVE, iamv1.AccessBinding_PENDING:
		materialized := binding.GetMaterializedAt()
		return binding.GetRevokedAt() == nil && binding.GetRevokedByUserId() == "" &&
			(materialized == nil || materialized.CheckValid() == nil)
	case iamv1.AccessBinding_REVOKED:
		return binding.GetRevokedAt().CheckValid() == nil
	default:
		return false
	}
}

// RevokeWorkloadGrant only revokes the exact active binding first read under the
// caller's authority. Its ID remains readable after soft revocation.
func (c *ChildRegistrationClient) RevokeWorkloadGrant(ctx context.Context, subject string, grant KanameProjectGrant,
	bindingID string,
) (KanameProjectGrantTicket, error) {
	ticket := KanameProjectGrantTicket{BindingID: bindingID}
	binding, err := c.ReadWorkloadGrant(ctx, subject, grant, bindingID)
	if err != nil {
		return ticket, err
	}
	switch binding.GetStatus() {
	case iamv1.AccessBinding_REVOKED:
		return ticket, nil
	case iamv1.AccessBinding_ACTIVE:
	default:
		return ticket, protocolError("Kaname workload grant is not active")
	}
	var op operation.Operation
	path := projectBindingPath + "/" + bindingID + ":revoke"
	if err := c.projectRequest(ctx, http.MethodPost, path, nil, []byte("{}"), subject, projectOperationLimit, &op); err != nil {
		return ticket, err
	}
	if !validWorkloadRevokeOperation(&op, subject, bindingID) {
		return ticket, ambiguousMutation()
	}
	ticket.OperationID = op.GetId()
	if err := c.waitWorkloadRevoke(ctx, subject, grant, ticket, &op); err != nil {
		return ticket, err
	}
	binding, err = c.ReadWorkloadGrant(ctx, subject, grant, bindingID)
	if err != nil {
		return ticket, err
	}
	if binding.GetStatus() != iamv1.AccessBinding_REVOKED {
		return ticket, protocolError("Kaname did not confirm the exact workload grant was revoked")
	}
	return ticket, nil
}

func (c *ChildRegistrationClient) waitWorkloadRevoke(ctx context.Context, subject string, grant KanameProjectGrant,
	ticket KanameProjectGrantTicket, op *operation.Operation,
) error {
	ticks := time.NewTicker(300 * time.Millisecond)
	defer ticks.Stop()
	for !op.GetDone() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticks.C:
		}
		op.Reset()
		if err := c.projectRequest(ctx, http.MethodGet, nativeKanameOperationsPath+ticket.OperationID, nil, nil,
			subject, projectOperationLimit, op); err != nil {
			return err
		}
		if op.GetId() != ticket.OperationID || !validWorkloadRevokeOperation(op, subject, ticket.BindingID) {
			return protocolError("Kaname returned a different workload revocation operation")
		}
	}
	if failure := op.GetError(); failure != nil {
		return kanameOperationFailure(codes.Code(failure.GetCode()), "access binding operation", nil, nil)
	}
	var result iamv1.AccessBinding
	if op.GetResponse().GetTypeUrl() != projectGrantResponse || op.GetResponse().UnmarshalTo(&result) != nil ||
		!matchingWorkloadGrant(&result, subject, ticket.BindingID, grant) ||
		result.GetStatus() != iamv1.AccessBinding_REVOKED || "user:"+result.GetRevokedByUserId() != subject {
		return protocolError("Kaname workload revocation receipt did not verify")
	}
	return nil
}

func validWorkloadRevokeOperation(op *operation.Operation, subject, bindingID string) bool {
	var metadata iamv1.RevokeAccessBindingMetadata
	return projectGrantOperationActor(op, subject) && op.GetMetadata().GetTypeUrl() == workloadRevokeMetadata &&
		op.GetMetadata().UnmarshalTo(&metadata) == nil && metadata.GetAccountId() == "" && metadata.GetAccessBindingId() == bindingID
}
