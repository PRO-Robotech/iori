// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"context"
	"errors"
	"slices"
	"sync"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/fenceproof"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	assignedProjectPageSize      int32 = 20
	assignedProjectPagesPerPoll        = 4
	nativeProjectListParallelism       = 4
)

var (
	errAssignedProjects         = errors.New("invalid assigned Project discovery response")
	errDiscoveryInProgress      = errors.New("assigned Project discovery has not completed a successful scan")
	errDiscoveryOwnerEnrollment = errors.New("assigned Project requires owners enrolled for its Account")
)

type accountDiscovery struct {
	reader              AccountReader
	template            Enrollment
	installation        installationAccountReader
	workloadFactory     *InstallationWorkloadFactory
	mu                  sync.Mutex
	scan                projectScan
	ready               bool
	onCursorReset       func()
	strictTargets       bool
	rejectExpiredCursor bool
}

type projectScan struct {
	token, previousProject string
	failed                 bool

	// Brent's cycle detection retains one earlier cursor while widening the
	// checkpoint interval. Empty pages can advance without any visible IDs.
	checkpoint string
	distance   uint64
	span       uint64
}

func (s *projectScan) advance(next string) bool {
	if next == s.token || next == s.checkpoint {
		return false
	}
	if s.distance == s.span {
		s.checkpoint, s.distance = s.token, 0
		s.span = min(max(s.span*2, 1), 1<<62)
	}
	s.distance++
	s.token = next
	return true
}

func (c *Controller) visitAssignedProjects(ctx context.Context, account *accountDiscovery,
	visit func(targetCandidate) error, onError func(Event),
) error {
	account.mu.Lock()
	defer account.mu.Unlock()

	resetExpired := false
	pageSize := assignedProjectPageSize
	for attempt := 0; attempt < assignedProjectPagesPerPoll && ctx.Err() == nil; attempt++ {
		scan := &account.scan
		request := &ioriv1.ListAssignedProjectsRequest{PageSize: &pageSize}
		if scan.token != "" {
			token := scan.token
			request.PageToken = &token
		}
		page, err := account.reader.ListAssignedProjects(ctx, request)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			account.ready = false
			if scan.token != "" && !resetExpired && !account.rejectExpiredCursor && expiredProjectCursor(err) {
				account.scan, resetExpired = projectScan{}, true
				if account.onCursorReset != nil {
					account.onCursorReset()
				}
				continue
			}
			onError(Event{Address: account.template.Address, Err: err})
			return err
		}
		if err := c.visitAssignedProjectPage(ctx, account, page, visit, onError); err != nil {
			return err
		}
		if account.scan.token == "" {
			break
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !account.ready {
		return errDiscoveryInProgress
	}
	return nil
}

func (c *Controller) visitAssignedProjectPage(ctx context.Context, account *accountDiscovery,
	page *ioriv1.ListAssignedProjectsResponse, visit func(targetCandidate) error, onError func(Event),
) error {
	scan := account.scan
	projectIDs := page.GetProjectIds()
	invalid := page == nil || len(projectIDs) > int(assignedProjectPageSize)
	next := page.GetNextPageToken()
	if next != "" && !scan.advance(next) {
		invalid = true
	}
	for _, projectID := range projectIDs {
		if !jwsv1.ValidID(projectID) || projectID <= scan.previousProject {
			invalid = true
			break
		}
		scan.previousProject = projectID
	}
	if invalid {
		account.scan, account.ready = projectScan{}, false
		onError(Event{Address: account.template.Address, Err: errAssignedProjects})
		return errAssignedProjects
	}
	project := projectTargets{template: &account.template, strictListing: account.strictTargets}
	visitProject := func(projectID string, first *projectTargetPage) {
		scope := fenceproof.Address{AccountID: account.template.Address.AccountID, ProjectID: projectID}
		c.visitProjectTargets(ctx, scope, project, first, visit, func(event Event) {
			scan.failed, account.ready = true, false
			onError(event)
		})
	}
	if account.strictTargets {
		c.visitNativeProjectPages(ctx, projectIDs, visitProject)
	} else {
		for _, projectID := range projectIDs {
			visitProject(projectID, nil)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if next == "" {
		account.scan, account.ready = projectScan{}, !scan.failed
	} else {
		account.scan = scan
	}
	return nil
}

// Projects have independent first-page reads and request quotas. Keep their
// walk and candidate validation ordered, with one cursor per Project.
func (c *Controller) visitNativeProjectPages(ctx context.Context, projectIDs []string, visit func(string, *projectTargetPage)) {
	for batch := range slices.Chunk(projectIDs, nativeProjectListParallelism) {
		if ctx.Err() != nil {
			return
		}
		if len(batch) == 1 {
			visit(batch[0], nil)
			continue
		}
		firstPages := make([]projectTargetPage, len(batch))
		var reads sync.WaitGroup
		for i, projectID := range batch {
			reads.Go(func() { firstPages[i] = c.listProjectTargetPage(ctx, projectID, nil) })
		}
		reads.Wait()
		for i, projectID := range batch {
			visit(projectID, &firstPages[i])
		}
	}
}

func expiredProjectCursor(err error) bool {
	failure := status.Convert(err)
	if failure.Code() != codes.InvalidArgument {
		return false
	}
	for _, detail := range failure.Details() {
		if info, ok := detail.(*errdetails.ErrorInfo); ok && info.GetDomain() == apierror.Domain && info.GetReason() == "INVALID_CURSOR" {
			return true
		}
	}
	return false
}
