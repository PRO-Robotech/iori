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

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

const projectDatabaseTargetType = "iori.database"

// ErrDatabaseMigratorPreflightAuthentication identifies a rejected primary Iori credential.
var ErrDatabaseMigratorPreflightAuthentication = errors.New("Iori database migrator preflight authentication failed")

// ProjectDatabaseMigratorTarget names a database order in its source environment.
type ProjectDatabaseMigratorTarget struct {
	ProjectObserverTarget
	SourceID string
}

func (t ProjectDatabaseMigratorTarget) valid() bool {
	return t.ProjectObserverTarget.Valid() && databaseidentity.ValidSourceID(t.SourceID)
}

func (t ProjectDatabaseMigratorTarget) grant(projectID, userID string) KanameProjectGrant {
	return KanameProjectGrant{
		ProjectID: projectID, RoleID: ProjectGrantDatabaseMigratorRole,
		Subject: &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: userID},
		Targets: []*iamv1.ResourceRef{{Type: projectDatabaseTargetType, Id: t.SourceID}},
	}
}

// StartTeamProjectDatabaseMigratorGrant checks current membership and the
// database's published source in Iori before requesting the exact human grant.
func (c *ChildRegistrationClient) StartTeamProjectDatabaseMigratorGrant(ctx context.Context, iori *Client,
	subject, accountID, projectID, userID string, target ProjectDatabaseMigratorTarget,
) (KanameProjectGrantTicket, error) {
	if iori == nil || !target.valid() {
		return KanameProjectGrantTicket{}, inputError("expected a database/ID and its Iori application and environment")
	}
	if err := c.verifyTeamProjectMember(ctx, subject, accountID, projectID, userID); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	if err := target.verifyDatabase(ctx, iori.forTeamGrantSubject(subject), accountID, projectID); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	return c.startProjectGrant(ctx, subject, target.grant(projectID, userID))
}

// PollTeamProjectDatabaseMigratorGrant checks the creation receipt for a specific user and source.
func (c *ChildRegistrationClient) PollTeamProjectDatabaseMigratorGrant(ctx context.Context, subject, projectID, userID string,
	target ProjectDatabaseMigratorTarget, ticket KanameProjectGrantTicket,
) (bool, error) {
	if !target.valid() {
		return false, inputError("expected a database/ID and its Iori application and environment")
	}
	return c.pollTeamProjectGrant(ctx, subject, target.grant(projectID, userID), ticket)
}

// StartTeamProjectDatabaseMigratorGrantRevoke verifies that the caller authored
// the active binding for this database before requesting revocation.
func (c *ChildRegistrationClient) StartTeamProjectDatabaseMigratorGrantRevoke(ctx context.Context, iori *Client,
	subject, accountID, projectID, bindingID string, target ProjectDatabaseMigratorTarget,
) (KanameProjectGrantTicket, error) {
	if iori == nil || !target.valid() || !validProjectCreateSubject(subject) || !ids.IsValid(accountID, "acc") ||
		!ids.IsValid(projectID, "prj") || !ids.IsValid(bindingID, "acb") {
		return KanameProjectGrantTicket{}, inputError("expected a canonical account, project, binding, application, environment, and database")
	}
	if err := c.verifyTeamProjectAccount(ctx, subject, accountID, projectID); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	var binding iamv1.AccessBinding
	if err := c.projectRequest(ctx, http.MethodGet, projectBindingPath+"/"+bindingID, nil, nil, subject, projectReadLimit, &binding); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	details, active := activeTeamProjectGrant(&binding, projectID, bindingID)
	if !active || !target.MatchesBinding(details, subject) {
		return KanameProjectGrantTicket{}, inputError("expected your active database migrator grant for the selected database")
	}
	if err := target.verifyDatabase(ctx, iori.forTeamGrantSubject(subject), accountID, projectID); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	return c.startTeamProjectGrantRevoke(ctx, subject, KanameProjectGrantTicket{BindingID: bindingID})
}

// PollTeamProjectDatabaseMigratorGrantRevoke verifies the exact binding and the human revoker.
func (c *ChildRegistrationClient) PollTeamProjectDatabaseMigratorGrantRevoke(ctx context.Context, subject, projectID string,
	target ProjectDatabaseMigratorTarget, ticket KanameProjectGrantTicket,
) (bool, error) {
	if !validProjectCreateSubject(subject) || !ids.IsValid(projectID, "prj") || !target.valid() || ticket.ObserverRevocation != "" {
		return false, inputError("expected a canonical user, project, and database target")
	}
	binding, err := c.readTeamProjectGrantRevocation(ctx, subject, ticket)
	if err != nil || binding == nil {
		return false, err
	}
	details, err := ProjectGrantDetails(binding, projectID, ticket.BindingID)
	if err != nil || !target.MatchesBinding(details, subject) {
		return false, protocolError("Kaname database migrator revocation receipt did not verify")
	}
	return true, nil
}

func (t ProjectDatabaseMigratorTarget) verifyDatabase(ctx context.Context, iori *Client, accountID, projectID string) error {
	err := t.checkDatabase(ctx, iori, accountID, projectID)
	if ExitCode(err) == 3 {
		return fmt.Errorf("%w: %w", ErrDatabaseMigratorPreflightAuthentication, err)
	}
	return err
}

func (t ProjectDatabaseMigratorTarget) checkDatabase(ctx context.Context, iori *Client, accountID, projectID string) error {
	if err := t.verifyApplication(ctx, iori, accountID, projectID); err != nil {
		return err
	}
	view, _, err := iori.GetEnvironment(ctx, t.EnvironmentID)
	if err != nil {
		return err
	}
	if err := t.verifyEnvironment(view.GetEnvironment(), accountID, projectID); err != nil {
		return err
	}
	_, err = SelectedDatabaseOrder(view, t.EnvironmentID, "database/"+t.SourceID)
	if errors.Is(err, ErrDatabaseOrderNotFound) {
		return &requestError{message: err.Error(), code: 5}
	}
	return err
}

func validTeamDatabaseMigratorBinding(binding *iamv1.AccessBinding) bool {
	author := binding.GetGrantedByUserId()
	return ids.IsValid(author, "usr") && binding.GetSubjects()[0].GetId() != author &&
		len(binding.GetAccessLabels()) == 0 && binding.GetDelegationId() == "" && validObserverGrantLifecycle(binding)
}

// MatchesBinding verifies the human author and the single database source.
func (t ProjectDatabaseMigratorTarget) MatchesBinding(grant KanameProjectGrantDetails, subject string) bool {
	return t.valid() && grant.RoleID == ProjectGrantDatabaseMigratorRole && grant.databaseMigratorAuthor != "" &&
		subject == "user:"+grant.databaseMigratorAuthor && len(grant.Targets) == 1 &&
		grant.Targets[0] == (KanameProjectGrantTarget{Type: projectDatabaseTargetType, ID: t.SourceID})
}
