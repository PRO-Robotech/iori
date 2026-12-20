// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

// ErrOperatorPreflightAuthentication identifies a rejected primary Iori credential.
var ErrOperatorPreflightAuthentication = errors.New("Iori operator preflight authentication failed")

func teamOperatorGrant(projectID, userID, envID string) KanameProjectGrant {
	// Targeting the parent application would also grant application actions
	// such as reserving new environments.
	return KanameProjectGrant{
		ProjectID: projectID, RoleID: ProjectGrantOperatorRole,
		Subject: &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: userID},
		Targets: []*iamv1.ResourceRef{{Type: "iori.environment", Id: envID}},
	}
}

// StartTeamProjectOperatorGrant lets an active account member operate one confirmed environment.
func (c *ChildRegistrationClient) StartTeamProjectOperatorGrant(ctx context.Context, iori *Client,
	subject, accountID, projectID, userID string, target ProjectObserverTarget,
) (KanameProjectGrantTicket, error) {
	if iori == nil || !target.Valid() {
		return KanameProjectGrantTicket{}, inputError("expected one Iori application and environment")
	}
	if err := c.verifyTeamProjectMember(ctx, subject, accountID, projectID, userID); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	if err := verifyTeamOperatorTarget(ctx, iori, subject, accountID, projectID, target); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	return c.StartProjectGrant(ctx, subject, teamOperatorGrant(projectID, userID, target.EnvironmentID))
}

// PollTeamProjectOperatorGrant checks the receipt for the exact environment and member.
func (c *ChildRegistrationClient) PollTeamProjectOperatorGrant(ctx context.Context, subject, projectID, userID, envID string,
	ticket KanameProjectGrantTicket,
) (bool, error) {
	return c.pollTeamProjectGrant(ctx, subject, teamOperatorGrant(projectID, userID, envID), ticket)
}

// StartTeamProjectOperatorGrantRevoke verifies the author's personal assignment before revoking it.
func (c *ChildRegistrationClient) StartTeamProjectOperatorGrantRevoke(ctx context.Context, iori *Client,
	subject, accountID, projectID, bindingID string, target ProjectObserverTarget,
) (KanameProjectGrantTicket, error) {
	if iori == nil || !target.Valid() || !validProjectCreateSubject(subject) || !ids.IsValid(accountID, "acc") ||
		!ids.IsValid(projectID, "prj") || !ids.IsValid(bindingID, "acb") {
		return KanameProjectGrantTicket{}, inputError("expected a canonical account, project, binding, application, and environment")
	}
	if err := c.verifyTeamProjectAccount(ctx, subject, accountID, projectID); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	var binding iamv1.AccessBinding
	path := projectBindingPath + "/" + bindingID
	if err := c.projectRequest(ctx, http.MethodGet, path, nil, nil, subject, projectReadLimit, &binding); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	details, active := activeTeamProjectGrant(&binding, projectID, bindingID)
	if !active || !target.MatchesTeamProjectOperatorGrant(details, subject) {
		return KanameProjectGrantTicket{}, inputError("expected your active team operator grant for the selected environment")
	}
	if err := verifyTeamOperatorTarget(ctx, iori, subject, accountID, projectID, target); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	return c.startTeamProjectGrantRevoke(ctx, subject, KanameProjectGrantTicket{BindingID: bindingID})
}

// PollTeamProjectOperatorGrantRevoke checks the exact binding and revoking actor.
func (c *ChildRegistrationClient) PollTeamProjectOperatorGrantRevoke(ctx context.Context, subject, projectID string,
	target ProjectObserverTarget, ticket KanameProjectGrantTicket,
) (bool, error) {
	if !validProjectCreateSubject(subject) || !ids.IsValid(projectID, "prj") || !target.Valid() || ticket.ObserverRevocation != "" {
		return false, inputError("expected a canonical user, project, and environment")
	}
	binding, err := c.readTeamProjectGrantRevocation(ctx, subject, ticket)
	if err != nil || binding == nil {
		return false, err
	}
	details, err := ProjectGrantDetails(binding, projectID, ticket.BindingID)
	if err != nil || !target.MatchesTeamProjectOperatorGrant(details, subject) {
		return false, protocolError("Kaname team operator revocation receipt did not verify")
	}
	return true, nil
}

func verifyTeamOperatorTarget(ctx context.Context, iori *Client, subject, accountID, projectID string, target ProjectObserverTarget) error {
	err := target.verify(ctx, iori, subject, accountID, projectID)
	if ExitCode(err) == 3 {
		return fmt.Errorf("%w: %w", ErrOperatorPreflightAuthentication, err)
	}
	return err
}

func validTeamOperatorBinding(binding *iamv1.AccessBinding) bool {
	// Kaname stamps grantedByUserId from a human principal. Service account
	// delegation has separate server-managed provenance and is outside this flow.
	targets := binding.GetTarget().GetResources().GetResources()
	return ids.IsValid(binding.GetGrantedByUserId(), "usr") && len(targets) == 1 && targets[0].GetType() == "iori.environment" &&
		len(binding.GetAccessLabels()) == 0 && binding.GetDelegationId() == "" && validObserverGrantLifecycle(binding)
}

// MatchesTeamProjectOperatorGrant checks the exact target and the grant's human author.
func (t ProjectObserverTarget) MatchesTeamProjectOperatorGrant(g KanameProjectGrantDetails, subject string) bool {
	return t.Valid() && g.operatorAuthor != "" && subject == "user:"+g.operatorAuthor &&
		len(g.Targets) == 1 && g.Targets[0] == (KanameProjectGrantTarget{Type: "iori.environment", ID: t.EnvironmentID})
}
