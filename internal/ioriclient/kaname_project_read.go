// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

const (
	ProjectGrantViewerRole           = "rol7ad445624b1d0e9a1"
	ProjectGrantObserverRole         = "rol3fefd7d72cd8f3a8b"
	ProjectGrantOperatorRole         = "role02c272c55c094e54"
	ProjectGrantDatabaseMigratorRole = "rolf47c660b086aaf3a4"
	ProjectGrantControllerRole       = "rol862867c9af78ae1ff"
	ProjectGrantImageUserRole        = "rol125f4a663a1b4206d"
	ProjectGrantImagePublisherRole   = "role154357b4cfd85be9"
	projectGrantListReplyLimit       = 2 << 20
)

// ProjectGrantAccounts identifies the installed recipients of service grants.
type ProjectGrantAccounts struct {
	ReaderID     string `json:"readerId"`
	ControllerID string `json:"controllerId"`
}

func (a ProjectGrantAccounts) Valid() bool {
	return ids.IsValid(a.ReaderID, "sva") && ids.IsValid(a.ControllerID, "sva") && a.ReaderID != a.ControllerID
}

// Allows checks the installed recipient after validating the binding shape.
func (a ProjectGrantAccounts) Allows(g KanameProjectGrantDetails) bool {
	switch g.RoleID {
	case ProjectGrantViewerRole:
		if g.SubjectType == "user" {
			return g.matchesProject(g.ProjectID)
		}
		return a.Valid() && g.SubjectType == "service_account" && (g.SubjectID == a.ReaderID || g.SubjectID == a.ControllerID)
	case ProjectGrantObserverRole:
		return g.matchesProject(g.ProjectID)
	case ProjectGrantControllerRole:
		return a.Valid() && g.SubjectType == "service_account" && g.SubjectID == a.ControllerID
	case ProjectGrantOperatorRole, ProjectGrantDatabaseMigratorRole, ProjectGrantImageUserRole, ProjectGrantImagePublisherRole:
		return g.SubjectType == "user"
	default:
		return false
	}
}

// KanameProjectGrantDetails is the public projection of an exact Iori grant.
type KanameProjectGrantDetails struct {
	BindingID   string                     `json:"bindingId"`
	ProjectID   string                     `json:"projectId"`
	RoleID      string                     `json:"roleId"`
	SubjectType string                     `json:"subjectType"`
	SubjectID   string                     `json:"subjectId"`
	TargetType  string                     `json:"targetType"`
	Targets     []KanameProjectGrantTarget `json:"targets"`
	Status      string                     `json:"status"`

	observerAuthor         string
	operatorAuthor         string
	databaseMigratorAuthor string
}

type KanameProjectGrantTarget struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// KanameProjectGrantList is the projected response from the Iori gateway.
type KanameProjectGrantList struct {
	Grants []KanameProjectGrantDetails `json:"grants"`
}

// ListKanameProjectGrants returns the Iori grants Kaname lets the caller see on
// one project. The gateway applies the same projection as the exact read.
func (c *ChildRegistrationClient) ListKanameProjectGrants(ctx context.Context, subject, projectID string) ([]KanameProjectGrantDetails, error) {
	if !ids.IsValid(projectID, "prj") {
		return nil, inputError("expected a canonical Kaname project ID")
	}
	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, err := c.nativeKanameCredential(ctx, subject)
	if err != nil {
		return nil, err
	}
	path := "/iam/v1/projects/" + projectID + "/ioriGrants"
	raw, _, err := nativeKanameRequestJSONWithOrigin(ctx, c.origin, c.transport, http.MethodGet, path, nil,
		credential.Bearer, c.origin.String(), projectGrantListReplyLimit)
	if err != nil {
		return nil, err
	}
	var list KanameProjectGrantList
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	invalid := protocolError("invalid Iori project grants response")
	if err := decoder.Decode(&list); err != nil || list.Grants == nil {
		return nil, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid
	}
	seen := make(map[string]bool, len(list.Grants))
	for _, grant := range list.Grants {
		if seen[grant.BindingID] || !grant.matchesProject(projectID) || !c.grantAccounts.Allows(grant) {
			return nil, invalid
		}
		seen[grant.BindingID] = true
	}
	return list.Grants, nil
}

// GetKanameProjectGrant reads the binding named by a project grant receipt.
func (c *ChildRegistrationClient) GetKanameProjectGrant(ctx context.Context, subject, projectID, bindingID string) (KanameProjectGrantDetails, error) {
	if !ids.IsValid(projectID, "prj") || !ids.IsValid(bindingID, "acb") {
		return KanameProjectGrantDetails{}, inputError("expected canonical Kaname project and access binding IDs")
	}
	var binding iamv1.AccessBinding
	if err := c.projectRequest(ctx, http.MethodGet, projectBindingPath+"/"+bindingID, nil, nil, subject, projectReadLimit, &binding); err != nil {
		return KanameProjectGrantDetails{}, err
	}
	grant, err := ProjectGrantDetails(&binding, projectID, bindingID)
	if err != nil || !c.grantAccounts.Allows(grant) {
		return KanameProjectGrantDetails{}, protocolError("Kaname did not return a readable Iori project grant")
	}
	return grant, nil
}

// ProjectGrantDetails projects a single exact Iori binding returned by Kaname.
func ProjectGrantDetails(binding *iamv1.AccessBinding, projectID, bindingID string) (KanameProjectGrantDetails, error) {
	invalid := protocolError("Kaname did not return a readable Iori project grant")
	if binding.GetId() != bindingID || binding.GetScopeType() != projectScope || binding.GetScopeId() != projectID ||
		binding.GetSystem() || binding.GetGrantedRelation() != "" || binding.GetExpiresAt() != nil ||
		len(binding.GetSubjects()) != 1 {
		return KanameProjectGrantDetails{}, invalid
	}
	subject := binding.GetSubjects()[0]
	var subjectType string
	switch subject.GetType() {
	case iamv1.SubjectType_SUBJECT_TYPE_USER:
		grantedBy := binding.GetGrantedByUserId()
		switch binding.GetRoleId() {
		case ProjectGrantViewerRole, ProjectGrantObserverRole:
			if !ids.IsValid(grantedBy, "usr") || subject.GetId() == grantedBy || len(binding.GetAccessLabels()) != 0 {
				return KanameProjectGrantDetails{}, invalid
			}
		case ProjectGrantOperatorRole:
			if subject.GetId() != grantedBy && !validTeamOperatorBinding(binding) {
				return KanameProjectGrantDetails{}, invalid
			}
		case ProjectGrantDatabaseMigratorRole:
			if !validTeamDatabaseMigratorBinding(binding) {
				return KanameProjectGrantDetails{}, invalid
			}
		default:
			if subject.GetId() != grantedBy {
				return KanameProjectGrantDetails{}, invalid
			}
		}
		subjectType = "user"
	case iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT:
		subjectType = "service_account"
	default:
		return KanameProjectGrantDetails{}, invalid
	}
	if (binding.GetSubjectType() != "" || binding.GetSubjectId() != "") &&
		(binding.GetSubjectType() != subjectType || binding.GetSubjectId() != subject.GetId()) {
		return KanameProjectGrantDetails{}, invalid
	}
	if binding.GetRoleId() == ProjectGrantObserverRole && !validObserverGrantLifecycle(binding) {
		return KanameProjectGrantDetails{}, invalid
	}
	targets := binding.GetTarget().GetResources().GetResources()
	if len(targets) == 0 || len(targets) > 2 {
		return KanameProjectGrantDetails{}, invalid
	}
	details := KanameProjectGrantDetails{
		BindingID: bindingID, ProjectID: projectID, RoleID: binding.GetRoleId(), SubjectType: subjectType,
		SubjectID: subject.GetId(), TargetType: "resources", Status: binding.GetStatus().String(),
		Targets: make([]KanameProjectGrantTarget, 0, len(targets)),
	}
	if details.RoleID == ProjectGrantObserverRole {
		details.observerAuthor = binding.GetGrantedByUserId()
	}
	if details.RoleID == ProjectGrantOperatorRole && subjectType == "user" && details.SubjectID != binding.GetGrantedByUserId() {
		details.operatorAuthor = binding.GetGrantedByUserId()
	}
	if details.RoleID == ProjectGrantDatabaseMigratorRole && subjectType == "user" {
		details.databaseMigratorAuthor = binding.GetGrantedByUserId()
	}
	for _, target := range targets {
		details.Targets = append(details.Targets, KanameProjectGrantTarget{Type: target.GetType(), ID: target.GetId()})
	}
	if !details.matchesProject(projectID) {
		return KanameProjectGrantDetails{}, invalid
	}
	return details, nil
}

func (g KanameProjectGrantDetails) matchesProject(projectID string) bool {
	if !ids.IsValid(g.BindingID, "acb") || !ids.IsValid(projectID, "prj") || g.ProjectID != projectID ||
		g.TargetType != "resources" || len(g.Targets) == 0 || len(g.Targets) > 2 {
		return false
	}
	switch g.Status {
	case "PENDING", "ACTIVE", "REVOKED":
	default:
		return false
	}
	user := g.SubjectType == "user" && ids.IsValid(g.SubjectID, "usr")
	serviceAccount := g.SubjectType == "service_account" && ids.IsValid(g.SubjectID, "sva")
	if g.RoleID == ProjectGrantDatabaseMigratorRole {
		return user && len(g.Targets) == 1 && g.Targets[0].Type == projectDatabaseTargetType &&
			databaseidentity.ValidSourceID(g.Targets[0].ID)
	}
	app, env, project := 0, 0, 0
	for _, target := range g.Targets {
		switch target.Type {
		case "iori.application":
			if !applicationID.MatchString(target.ID) {
				return false
			}
			app++
		case "iori.environment":
			if !environmentID.MatchString(target.ID) {
				return false
			}
			env++
		case projectScope:
			if target.ID != projectID {
				return false
			}
			project++
		default:
			return false
		}
	}
	switch g.RoleID {
	case ProjectGrantViewerRole:
		return (serviceAccount || user) && project == 1 && len(g.Targets) == 1
	case ProjectGrantObserverRole:
		return user && app == 1 && env == 1
	case ProjectGrantControllerRole:
		return serviceAccount && env == 1 && len(g.Targets) == 1
	case ProjectGrantOperatorRole:
		return user && env == 1 && project == 0 && app <= 1
	case ProjectGrantImageUserRole, ProjectGrantImagePublisherRole:
		return user && app == 1 && len(g.Targets) == 1
	default:
		return false
	}
}
