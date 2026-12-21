// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ErrObserverPreflightAuthentication identifies a rejected primary Iori credential.
var ErrObserverPreflightAuthentication = errors.New("Iori observer preflight authentication failed")

// ProjectObserverTarget names one application and its environment.
type ProjectObserverTarget struct {
	ApplicationID string
	EnvironmentID string
}

func (t ProjectObserverTarget) Valid() bool {
	return applicationID.MatchString(t.ApplicationID) && environmentID.MatchString(t.EnvironmentID)
}

func (t ProjectObserverTarget) grant(projectID, userID string) KanameProjectGrant {
	return KanameProjectGrant{
		ProjectID: projectID, RoleID: ProjectGrantObserverRole,
		Subject: &iamv1.Subject{Type: iamv1.SubjectType_SUBJECT_TYPE_USER, Id: userID},
		Targets: []*iamv1.ResourceRef{
			{Type: "iori.application", Id: t.ApplicationID},
			{Type: "iori.environment", Id: t.EnvironmentID},
		},
	}
}

// StartTeamProjectObserverGrant checks Kaname membership and the confirmed Iori
// resources under the same human subject before requesting the exact grant.
func (c *ChildRegistrationClient) StartTeamProjectObserverGrant(ctx context.Context, iori *Client,
	subject, accountID, projectID, userID string, target ProjectObserverTarget,
) (KanameProjectGrantTicket, error) {
	if iori == nil || !target.Valid() {
		return KanameProjectGrantTicket{}, inputError("expected one Iori application and environment")
	}
	if err := c.verifyTeamProjectMember(ctx, subject, accountID, projectID, userID); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	if err := target.verify(ctx, iori, subject, accountID, projectID); err != nil {
		if ExitCode(err) == 3 {
			err = fmt.Errorf("%w: %w", ErrObserverPreflightAuthentication, err)
		}
		return KanameProjectGrantTicket{}, err
	}
	return c.startProjectGrant(ctx, subject, target.grant(projectID, userID))
}

// PollTeamProjectObserverGrant verifies the receipt for the exact submitted pair.
func (c *ChildRegistrationClient) PollTeamProjectObserverGrant(ctx context.Context,
	subject, projectID, userID string, target ProjectObserverTarget, ticket KanameProjectGrantTicket,
) (bool, error) {
	return c.pollTeamProjectGrant(ctx, subject, target.grant(projectID, userID), ticket)
}

func (t ProjectObserverTarget) verify(ctx context.Context, iori *Client, subject, account, project string) error {
	bound := iori.forTeamGrantSubject(subject)
	if err := t.verifyApplication(ctx, bound, account, project); err != nil {
		return err
	}
	// A restricted environment view still carries the confirmed address.
	view, _, err := bound.GetEnvironmentForDisplay(ctx, t.EnvironmentID)
	if err != nil {
		return err
	}
	return t.verifyEnvironment(view.GetEnvironment(), account, project)
}

func (c *Client) forTeamGrantSubject(subject string) *Client {
	bound := *c
	bound.credentials = func(ctx context.Context) (Credential, error) {
		credential, err := c.credentials(ctx)
		if err != nil {
			return Credential{}, err
		}
		if credential.SubjectID != subject {
			return Credential{}, &requestError{message: "Iori credential no longer matches the grant author", code: 3}
		}
		return credential, nil
	}
	return &bound
}

func (t ProjectObserverTarget) verifyApplication(ctx context.Context, iori *Client, account, project string) error {
	app, _, err := iori.GetApplication(ctx, t.ApplicationID)
	if err != nil {
		return err
	}
	if app.GetRegistration() != "confirmed" || app.GetAccountId() != account || app.GetProjectId() != project {
		return inputError("the application must be confirmed in the selected account and project")
	}
	return nil
}

func (t ProjectObserverTarget) verifyEnvironment(env *ioriv1.Environment, account, project string) error {
	if env.GetId() != t.EnvironmentID || env.GetRegistration() != "confirmed" || env.GetAccountId() != account || env.GetProjectId() != project ||
		env.GetApplicationId() != t.ApplicationID || !validCatalogResource(env.GetName(), env.GetRegistration()) ||
		env.GetCreatedAt().CheckValid() != nil {
		return inputError("the environment must be confirmed in the selected account, project, and application")
	}
	return nil
}

// MatchesBinding checks the exact observer binding read directly from Kaname.
func (t ProjectObserverTarget) MatchesBinding(g KanameProjectGrantDetails, subject string) bool {
	return g.RoleID == ProjectGrantObserverRole && g.matchesProject(g.ProjectID) && t == g.observerTarget() &&
		subject == "user:"+g.observerAuthor
}

func (g KanameProjectGrantDetails) observerTarget() ProjectObserverTarget {
	var target ProjectObserverTarget
	for _, resource := range g.Targets {
		switch resource.Type {
		case "iori.application":
			target.ApplicationID = resource.ID
		case "iori.environment":
			target.EnvironmentID = resource.ID
		}
	}
	return target
}

func (g KanameProjectGrantDetails) observerRevocationFingerprint() string {
	target := g.observerTarget()
	identity := g.BindingID + ":" + g.ProjectID + ":" + g.SubjectID + ":" + g.observerAuthor + ":" + target.ApplicationID + ":" + target.EnvironmentID
	return fmt.Sprintf("%x", sha256.Sum256([]byte(identity)))
}

// MatchesTeamProjectRevocation checks the role and the pinned observer binding.
func (g KanameProjectGrantDetails) MatchesTeamProjectRevocation(ticket KanameProjectGrantTicket) bool {
	if g.BindingID != ticket.BindingID || g.SubjectType != "user" || !g.matchesProject(g.ProjectID) {
		return false
	}
	switch g.RoleID {
	case ProjectGrantViewerRole:
		return ticket.ObserverRevocation == ""
	case ProjectGrantObserverRole:
		return ticket.ObserverRevocation == g.observerRevocationFingerprint()
	default:
		return false
	}
}

func validObserverGrantLifecycle(binding *iamv1.AccessBinding) bool {
	switch binding.GetStatus() {
	case iamv1.AccessBinding_PENDING, iamv1.AccessBinding_ACTIVE:
		return binding.GetRevokedAt() == nil && binding.GetRevokedByUserId() == "" && binding.RevocationReason == nil
	case iamv1.AccessBinding_REVOKED:
		return binding.GetRevokedAt().IsValid()
	default:
		return false
	}
}
