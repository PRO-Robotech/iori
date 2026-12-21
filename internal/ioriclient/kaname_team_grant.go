// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"errors"
	"net/http"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
)

const teamGrantRevokeMetadata = "type.googleapis.com/kaname.cloud.iam.v1.RevokeAccessBindingMetadata"

type teamGrantPostGuardKey struct{}

// WithTeamGrantPostGuard records a team grant's dispatch immediately before the
// POST. An error from guard prevents submission. Preflight reads skip the guard.
func WithTeamGrantPostGuard(ctx context.Context, guard func() error) context.Context {
	return context.WithValue(ctx, teamGrantPostGuardKey{}, guard)
}

func guardTeamGrantPost(ctx context.Context) error {
	guard, _ := ctx.Value(teamGrantPostGuardKey{}).(func() error)
	if guard == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return guard()
}

// StartTeamProjectGrant grants project navigation to one active member of its account.
func (c *ChildRegistrationClient) StartTeamProjectGrant(ctx context.Context, subject, accountID, projectID, userID string) (KanameProjectGrantTicket, error) {
	grant := teamViewerGrant(projectID, userID)
	if err := c.verifyTeamProjectMember(ctx, subject, accountID, projectID, userID); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	return c.StartProjectGrant(ctx, subject, grant)
}

func (c *ChildRegistrationClient) verifyTeamProjectMember(ctx context.Context, subject, accountID, projectID, userID string) error {
	if !validTeamProjectGrant(subject, projectID, userID) || !ids.IsValid(accountID, "acc") {
		return inputError("expected a canonical account, project, and another user")
	}
	if err := c.verifyTeamProjectAccount(ctx, subject, accountID, projectID); err != nil {
		return err
	}
	member, err := c.GetKanameMembership(ctx, subject, accountID, userID)
	if err != nil && !errors.Is(err, errKanameMembershipNotFound) {
		return err
	}
	if member.State != iamv1.Membership_ACTIVE.String() {
		return &requestError{message: "the selected user must have active Kaname account membership", code: 4}
	}
	return nil
}

func (c *ChildRegistrationClient) verifyTeamProjectAccount(ctx context.Context, subject, accountID, projectID string) error {
	projects, err := c.ListKanameProjects(ctx, subject, accountID)
	if err != nil {
		return err
	}
	for _, project := range projects {
		if project.ID == projectID && project.AccountID == accountID {
			return nil
		}
	}
	return &requestError{message: "Kaname project is not visible in the selected account", code: 5}
}

func teamViewerGrant(projectID, userID string) KanameProjectGrant {
	return KanameProjectGrant{
		ProjectID: projectID, RoleID: ProjectGrantViewerRole,
		Subject: &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: userID},
		Targets: []*iamv1.ResourceRef{{Type: projectScope, Id: projectID}},
	}
}

func validTeamProjectGrant(subject, projectID, userID string) bool {
	return validProjectCreateSubject(subject) && ids.IsValid(projectID, "prj") && ids.IsValid(userID, "usr") && subject != "user:"+userID
}

// PollTeamProjectGrant checks the same creation operation using its known ticket.
func (c *ChildRegistrationClient) PollTeamProjectGrant(ctx context.Context, subject, projectID, userID string, ticket KanameProjectGrantTicket) (bool, error) {
	return c.pollTeamProjectGrant(ctx, subject, teamViewerGrant(projectID, userID), ticket)
}

func (c *ChildRegistrationClient) pollTeamProjectGrant(ctx context.Context, subject string, grant KanameProjectGrant, ticket KanameProjectGrantTicket) (bool, error) {
	if !validTeamProjectGrant(subject, grant.ProjectID, grant.Subject.GetId()) {
		return false, inputError("expected a canonical project and another user")
	}
	if _, err := grant.request(); err != nil {
		return false, err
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
	if _, active := activeTeamProjectGrant(binding, grant.ProjectID, ticket.BindingID); !active ||
		!matchingProjectGrantTarget(binding, ticket.BindingID, grant) ||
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
	details, active := activeTeamProjectGrant(&binding, projectID, bindingID)
	if details.operatorAuthor != "" {
		return KanameProjectGrantTicket{}, inputError("team operator revocation requires --account, --app, and --env")
	}
	if details.databaseMigratorAuthor != "" {
		return KanameProjectGrantTicket{}, inputError("database migrator revocation requires --account, --app, --env, and --database")
	}
	if !active {
		return KanameProjectGrantTicket{}, inputError("expected an active team project grant eligible for revocation")
	}
	ticket := KanameProjectGrantTicket{BindingID: bindingID}
	if details.RoleID == ProjectGrantObserverRole {
		ticket.ObserverRevocation = details.observerRevocationFingerprint()
	}
	return c.startTeamProjectGrantRevoke(ctx, subject, ticket)
}

func (c *ChildRegistrationClient) startTeamProjectGrantRevoke(ctx context.Context, subject string, ticket KanameProjectGrantTicket) (KanameProjectGrantTicket, error) {
	var op operation.Operation
	path := projectBindingPath + "/" + ticket.BindingID + ":revoke"
	if err := c.projectRequest(ctx, http.MethodPost, path, nil, []byte("{}"), subject, projectOperationLimit, &op); err != nil {
		return ticket, err
	}
	if !teamProjectRevokeOperation(&op, subject, ticket.BindingID) {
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
	binding, err := c.readTeamProjectGrantRevocation(ctx, subject, ticket)
	if err != nil || binding == nil {
		return false, err
	}
	details, err := ProjectGrantDetails(binding, projectID, ticket.BindingID)
	if err != nil || !details.MatchesTeamProjectRevocation(ticket) {
		return false, protocolError("Kaname team project revocation receipt did not verify")
	}
	return true, nil
}

func (c *ChildRegistrationClient) readTeamProjectGrantRevocation(ctx context.Context, subject string, ticket KanameProjectGrantTicket) (*iamv1.AccessBinding, error) {
	op, err := c.readTeamProjectGrantOperation(ctx, subject, ticket)
	if err != nil {
		return nil, err
	}
	if !teamProjectRevokeOperation(op, subject, ticket.BindingID) {
		return nil, protocolError("Kaname returned a different team project revocation operation")
	}
	binding, err := teamProjectGrantResult(op)
	if err != nil || binding == nil {
		return binding, err
	}
	if binding.GetDeletionProtection() || binding.GetStatus() != iamv1.AccessBinding_REVOKED ||
		!binding.GetRevokedAt().IsValid() || "user:"+binding.GetRevokedByUserId() != subject ||
		binding.GetRevocationReason() != iamv1.AccessBinding_REVOCATION_REASON_REVOKE {
		return nil, protocolError("Kaname team project revocation receipt did not verify")
	}
	return binding, nil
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
		return nil, kanameOperationFailure(code, "team access operation", nil, nil)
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

func activeTeamProjectGrant(binding *iamv1.AccessBinding, projectID, bindingID string) (KanameProjectGrantDetails, bool) {
	grant, err := ProjectGrantDetails(binding, projectID, bindingID)
	return grant, err == nil && (grant.RoleID == ProjectGrantViewerRole || grant.RoleID == ProjectGrantObserverRole ||
		grant.operatorAuthor != "" || grant.databaseMigratorAuthor != "") &&
		grant.SubjectType == "user" && !binding.GetDeletionProtection() && binding.GetStatus() == iamv1.AccessBinding_ACTIVE &&
		binding.GetRevokedAt() == nil && binding.GetRevokedByUserId() == "" && binding.RevocationReason == nil
}
