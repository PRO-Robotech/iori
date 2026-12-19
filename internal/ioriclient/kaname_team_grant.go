// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"net/url"
	"regexp"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
)

const teamGrantRevokeMetadata = "type.googleapis.com/kaname.cloud.iam.v1.RevokeAccessBindingMetadata"

var teamGrantMembershipID = regexp.MustCompile(`^mbr-[0-9abcdefghjkmnpqrstvwxyz]{17}$`)

// StartTeamProjectGrant grants project navigation to one active member of its account.
func (c *ChildRegistrationClient) StartTeamProjectGrant(ctx context.Context, subject, accountID, projectID, userID string) (KanameProjectGrantTicket, error) {
	if !validTeamProjectGrant(subject, projectID, userID) || !ids.IsValid(accountID, "acc") {
		return KanameProjectGrantTicket{}, inputError("expected a canonical account, project, and another user")
	}
	projects, err := c.ListKanameProjects(ctx, subject, accountID)
	if err != nil {
		return KanameProjectGrantTicket{}, err
	}
	visible := false
	for _, project := range projects {
		if project.ID == projectID && project.AccountID == accountID {
			visible = true
			break
		}
	}
	if !visible {
		return KanameProjectGrantTicket{}, &requestError{message: "Kaname project is not visible in the selected account", code: 5}
	}
	if err := c.verifyTeamGrantMembership(ctx, subject, accountID, userID); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	grant := KanameProjectGrant{
		ProjectID: projectID, RoleID: ProjectGrantViewerRole,
		Subject: &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: userID},
		Targets: []*iamv1.ResourceRef{{Type: projectScope, Id: projectID}},
	}
	return c.StartProjectGrant(ctx, subject, grant)
}

func (c *ChildRegistrationClient) verifyTeamGrantMembership(ctx context.Context, subject, accountID, userID string) error {
	query := url.Values{"filter": {`userId="` + userID + `"`}, "pageSize": {"2"}}
	var list iamv1.ListMembershipsResponse
	if err := c.projectRequest(ctx, http.MethodGet, "/iam/v1/accounts/"+accountID+"/memberships", query, nil,
		subject, projectReadLimit, &list); err != nil {
		return err
	}
	invalid := protocolError("Kaname did not return the requested account membership")
	if list.GetNextPageToken() != "" || len(list.GetMemberships()) > 1 {
		return invalid
	}
	required := &requestError{message: "the selected user must have active Kaname account membership", code: 4}
	if len(list.GetMemberships()) == 0 {
		return required
	}
	membership := list.GetMemberships()[0]
	if !teamGrantMembershipID.MatchString(membership.GetId()) || membership.GetUserId() != userID || membership.GetAccountId() != accountID {
		return invalid
	}
	switch membership.GetState() {
	case iamv1.Membership_ACTIVE:
		return nil
	case iamv1.Membership_PENDING:
		return required
	default:
		return invalid
	}
}

func validTeamProjectGrant(subject, projectID, userID string) bool {
	return validProjectCreateSubject(subject) && ids.IsValid(projectID, "prj") && ids.IsValid(userID, "usr") && subject != "user:"+userID
}

// PollTeamProjectGrant checks the same creation operation using its known ticket.
func (c *ChildRegistrationClient) PollTeamProjectGrant(ctx context.Context, subject, projectID, userID string, ticket KanameProjectGrantTicket) (bool, error) {
	if !validTeamProjectGrant(subject, projectID, userID) {
		return false, inputError("expected a canonical project and another user")
	}
	op, err := c.readTeamProjectGrantOperation(ctx, subject, ticket)
	if err != nil {
		return false, err
	}
	if got, err := projectGrantOperation(op, subject); err != nil || got != ticket {
		return false, protocolError("Kaname returned a different team project grant operation")
	}
	if codes.Code(op.GetError().GetCode()) == codes.AlreadyExists {
		return false, ErrProjectGrantConflict
	}
	binding, err := teamProjectGrantResult(op)
	if err != nil || binding == nil {
		return false, err
	}
	if !activeTeamProjectGrant(binding, projectID, ticket.BindingID) || binding.GetSubjects()[0].GetId() != userID ||
		"user:"+binding.GetGrantedByUserId() != subject {
		return false, protocolError("Kaname team project grant receipt did not verify")
	}
	return true, nil
}

// StartTeamProjectGrantRevoke revokes a verified active team grant by ID.
func (c *ChildRegistrationClient) StartTeamProjectGrantRevoke(ctx context.Context, subject, projectID, bindingID string) (KanameProjectGrantTicket, error) {
	if !validProjectCreateSubject(subject) || !ids.IsValid(projectID, "prj") || !ids.IsValid(bindingID, "acb") {
		return KanameProjectGrantTicket{}, inputError("expected a canonical user, project, and access binding")
	}
	var binding iamv1.AccessBinding
	path := projectBindingPath + "/" + bindingID
	if err := c.projectRequest(ctx, http.MethodGet, path, nil, nil, subject, projectReadLimit, &binding); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	if !activeTeamProjectGrant(&binding, projectID, bindingID) {
		return KanameProjectGrantTicket{}, inputError("expected an active team project grant eligible for revocation")
	}
	ticket := KanameProjectGrantTicket{BindingID: bindingID}
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodPost, path+":revoke", nil, []byte("{}"), subject, projectOperationLimit, &op); err != nil {
		return ticket, err
	}
	if !teamProjectRevokeOperation(&op, subject, bindingID) {
		return ticket, ambiguousMutation()
	}
	ticket.OperationID = op.GetId()
	return ticket, nil
}

// PollTeamProjectGrantRevoke checks the same soft-revocation operation using its known ticket.
func (c *ChildRegistrationClient) PollTeamProjectGrantRevoke(ctx context.Context, subject, projectID string, ticket KanameProjectGrantTicket) (bool, error) {
	if !validProjectCreateSubject(subject) || !ids.IsValid(projectID, "prj") {
		return false, inputError("expected a canonical user and project")
	}
	op, err := c.readTeamProjectGrantOperation(ctx, subject, ticket)
	if err != nil {
		return false, err
	}
	if !teamProjectRevokeOperation(op, subject, ticket.BindingID) {
		return false, protocolError("Kaname returned a different team project revocation operation")
	}
	binding, err := teamProjectGrantResult(op)
	if err != nil || binding == nil {
		return false, err
	}
	if !teamProjectBinding(binding, projectID, ticket.BindingID) || binding.GetStatus() != iamv1.AccessBinding_REVOKED ||
		!binding.GetRevokedAt().IsValid() || "user:"+binding.GetRevokedByUserId() != subject ||
		binding.GetRevocationReason() != iamv1.AccessBinding_REVOCATION_REASON_REVOKE {
		return false, protocolError("Kaname team project revocation receipt did not verify")
	}
	return true, nil
}

func (c *ChildRegistrationClient) readTeamProjectGrantOperation(ctx context.Context, subject string, ticket KanameProjectGrantTicket) (*operation.Operation, error) {
	if !ids.IsValid(ticket.OperationID, "iop") || !ids.IsValid(ticket.BindingID, "acb") {
		return nil, inputError("invalid Kaname team project grant ticket")
	}
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodGet, nativeKanameOperationsPath+ticket.OperationID, nil, nil, subject, projectOperationLimit, &op); err != nil {
		return nil, err
	}
	if op.GetId() != ticket.OperationID {
		return nil, protocolError("Kaname returned a different team project operation")
	}
	return &op, nil
}

func teamProjectGrantResult(op *operation.Operation) (*iamv1.AccessBinding, error) {
	if !op.GetDone() {
		return nil, nil
	}
	if failure := op.GetError(); failure != nil {
		code := codes.Code(failure.GetCode())
		if code == codes.OK {
			return nil, protocolError("Kaname returned an invalid team project operation error")
		}
		return nil, nativeKanameStatusError(projectGrantErrorStatus(code), true)
	}
	var binding iamv1.AccessBinding
	if op.GetResponse().GetTypeUrl() != projectGrantResponse || op.GetResponse().UnmarshalTo(&binding) != nil {
		return nil, protocolError("Kaname returned an invalid team project operation receipt")
	}
	return &binding, nil
}

func teamProjectRevokeOperation(op *operation.Operation, subject, bindingID string) bool {
	var metadata iamv1.RevokeAccessBindingMetadata
	return projectGrantOperationActor(op, subject) && op.GetMetadata().GetTypeUrl() == teamGrantRevokeMetadata &&
		op.GetMetadata().UnmarshalTo(&metadata) == nil && metadata.GetAccountId() == "" && metadata.GetAccessBindingId() == bindingID
}

func activeTeamProjectGrant(binding *iamv1.AccessBinding, projectID, bindingID string) bool {
	return teamProjectBinding(binding, projectID, bindingID) && binding.GetStatus() == iamv1.AccessBinding_ACTIVE &&
		binding.GetRevokedAt() == nil && binding.GetRevokedByUserId() == "" && binding.RevocationReason == nil
}

func teamProjectBinding(binding *iamv1.AccessBinding, projectID, bindingID string) bool {
	grant, err := ProjectGrantDetails(binding, projectID, bindingID)
	return err == nil && grant.RoleID == ProjectGrantViewerRole && grant.SubjectType == "user" && !binding.GetDeletionProtection()
}
