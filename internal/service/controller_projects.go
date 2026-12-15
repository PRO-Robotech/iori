// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"slices"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

// ListAssignedProjects discovers the controller's own assigned Projects. The
// count index supplies candidates only. Exact current assignments and grants
// are checked again when targets are listed or used.
func (c *Controller) ListAssignedProjects(ctx context.Context, request *ioriv1.ListAssignedProjectsRequest) (*ioriv1.ListAssignedProjectsResponse, error) {
	caller, subject, err := privateControllerAttempt(ctx)
	if err != nil {
		return nil, err
	}
	account := caller.actor.AccountID
	if !kanameIDPattern.MatchString(account) {
		return nil, apierror.Authentication()
	}
	var token *string
	if request != nil {
		token = request.PageToken
	}
	page, err := parseCatalogPage(request.GetPageSize(), nil, token)
	if err != nil {
		return nil, err
	}
	s := c.service
	scope := newCursorScope(caller, ioriv1.InternalControllerService_ListAssignedProjects_FullMethodName, store.Address{AccountID: account}, "")
	scope.Order = "project_id:asc"
	position, err := s.assignments.cursors.open(page.token, scope)
	if err != nil {
		return nil, err
	}
	var after string
	if position != nil {
		if !position.CreatedAt.IsZero() || !kanameIDPattern.MatchString(position.ID) {
			return nil, invalidCursor()
		}
		after = position.ID
	}
	if err := s.chargeRequest(ctx, caller, scope.Parent, false); err != nil {
		return nil, err
	}
	projects, err := s.assignedProjectCandidates(ctx, account, subject, after, page.size+1)
	if err != nil {
		return nil, err
	}
	response := &ioriv1.ListAssignedProjectsResponse{}
	if len(projects) != 0 {
		response.ProjectIds, err = s.admitAssignedProjects(ctx, caller, account, projects[:min(len(projects), page.size)])
		if err != nil {
			return nil, err
		}
		current, err := s.assignedProjectCandidates(ctx, account, subject, after, page.size+1)
		if err != nil {
			return nil, err
		}
		if !slices.Equal(projects, current) {
			return nil, apierror.Dependency()
		}
	}
	if err := s.revalidateCatalogCredential(ctx, caller); err != nil {
		return nil, err
	}
	if len(projects) > page.size {
		// Candidates the caller cannot read do not appear in the response.
		// Seal the scan position so an empty page can still advance.
		token := s.assignments.cursors.seal(scope, pagetoken.Cursor{ID: projects[page.size-1]})
		if token == "" {
			return nil, apierror.Dependency()
		}
		response.NextPageToken = &token
	}
	return response, nil
}

func (s *Service) assignedProjectCandidates(ctx context.Context, account, subject, after string, limit int) ([]string, error) {
	projects, err := s.assignments.repo.ListAssignedControllerProjects(ctx, account, subject, after, limit)
	if err != nil {
		return nil, storageError(err)
	}
	if ctx.Err() != nil || len(projects) > limit {
		return nil, apierror.Dependency()
	}
	for _, id := range projects {
		if id <= after || !kanameIDPattern.MatchString(id) {
			return nil, apierror.Dependency()
		}
		after = id
	}
	return projects, nil
}

func (s *Service) admitAssignedProjects(ctx context.Context, caller attempt, account string, projects []string) ([]string, error) {
	checks, checkCtx := errgroup.WithContext(ctx)
	checks.SetLimit(controllerListParallelism)
	visible := make([]bool, len(projects))
	for i, id := range projects {
		checks.Go(func() error {
			object := "project:" + id
			allowed, err := s.catalogPermission(checkCtx, caller, object, "v_get")
			if err != nil || !allowed {
				return err
			}
			project, err := s.resolveCatalogProject(checkCtx, id)
			if status.Code(err) == codes.NotFound {
				return nil
			}
			if err != nil {
				return err
			}
			if project.AccountID != account {
				return nil
			}
			visible[i], err = s.catalogPermission(checkCtx, caller, object, "v_get")
			return err
		})
	}
	if err := checks.Wait(); err != nil {
		return nil, err
	}
	result := make([]string, 0, len(projects))
	for i, id := range projects {
		if visible[i] {
			result = append(result, id)
		}
	}
	return result, nil
}
