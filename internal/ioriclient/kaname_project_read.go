// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
)

const (
	ProjectGrantViewerRole         = "rol7ad445624b1d0e9a1"
	ProjectGrantOperatorRole       = "role02c272c55c094e54"
	ProjectGrantControllerRole     = "rol862867c9af78ae1ff"
	ProjectGrantImageUserRole      = "rol125f4a663a1b4206d"
	ProjectGrantImagePublisherRole = "role154357b4cfd85be9"
)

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
}

type KanameProjectGrantTarget struct {
	Type string `json:"type"`
	ID   string `json:"id"`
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
	return projectGrantDetails(&binding, projectID, bindingID)
}

func projectGrantDetails(binding *iamv1.AccessBinding, projectID, bindingID string) (KanameProjectGrantDetails, error) {
	invalid := protocolError("Kaname did not return a readable Iori project grant")
	if binding.GetId() != bindingID || binding.GetScopeType() != projectScope || binding.GetScopeId() != projectID ||
		binding.GetSystem() || binding.GetGrantedRelation() != "" || binding.GetExpiresAt() != nil ||
		len(binding.GetSubjects()) != 1 {
		return KanameProjectGrantDetails{}, invalid
	}
	switch binding.GetStatus() {
	case iamv1.AccessBinding_PENDING, iamv1.AccessBinding_ACTIVE, iamv1.AccessBinding_REVOKED:
	default:
		return KanameProjectGrantDetails{}, invalid
	}
	subject := binding.GetSubjects()[0]
	var subjectType string
	switch subject.GetType() {
	case iamv1.SubjectType_SUBJECT_TYPE_USER:
		// project grant issues the human roles to the same user that creates the binding.
		if !ids.IsValid(subject.GetId(), "usr") || subject.GetId() != binding.GetGrantedByUserId() {
			return KanameProjectGrantDetails{}, invalid
		}
		subjectType = "user"
	case iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT:
		if !ids.IsValid(subject.GetId(), "sva") {
			return KanameProjectGrantDetails{}, invalid
		}
		subjectType = "service_account"
	default:
		return KanameProjectGrantDetails{}, invalid
	}
	if (binding.GetSubjectType() != "" || binding.GetSubjectId() != "") &&
		(binding.GetSubjectType() != subjectType || binding.GetSubjectId() != subject.GetId()) {
		return KanameProjectGrantDetails{}, invalid
	}
	targets := binding.GetTarget().GetResources().GetResources()
	if !projectGrantTargetsMatch(binding.GetRoleId(), projectID, subject.GetType(), targets) {
		return KanameProjectGrantDetails{}, invalid
	}
	details := KanameProjectGrantDetails{
		BindingID: bindingID, ProjectID: projectID, RoleID: binding.GetRoleId(), SubjectType: subjectType,
		SubjectID: subject.GetId(), TargetType: "resources", Status: binding.GetStatus().String(),
		Targets: make([]KanameProjectGrantTarget, 0, len(targets)),
	}
	for _, target := range targets {
		details.Targets = append(details.Targets, KanameProjectGrantTarget{Type: target.GetType(), ID: target.GetId()})
	}
	return details, nil
}

func projectGrantTargetsMatch(roleID, projectID string, subjectType iamv1.SubjectType, targets []*iamv1.ResourceRef) bool {
	user := subjectType == iamv1.SubjectType_SUBJECT_TYPE_USER
	serviceAccount := subjectType == iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT
	app, env, project := 0, 0, 0
	for _, target := range targets {
		switch target.GetType() {
		case "iori.application":
			if !applicationID.MatchString(target.GetId()) {
				return false
			}
			app++
		case "iori.environment":
			if !environmentID.MatchString(target.GetId()) {
				return false
			}
			env++
		case projectScope:
			if target.GetId() != projectID {
				return false
			}
			project++
		default:
			return false
		}
	}
	switch roleID {
	case ProjectGrantViewerRole:
		return serviceAccount && project == 1 && len(targets) == 1
	case ProjectGrantControllerRole:
		return serviceAccount && env == 1 && len(targets) == 1
	case ProjectGrantOperatorRole:
		return user && env == 1 && project == 0 && app <= 1
	case ProjectGrantImageUserRole, ProjectGrantImagePublisherRole:
		return user && app == 1 && len(targets) == 1
	default:
		return false
	}
}
