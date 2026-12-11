// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"errors"
	"strconv"

	"github.com/PRO-Robotech/corelib/pagetoken"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const readSpecHistory = "v_readspechistory"

type HistoryRepository interface {
	ListSpecRevisions(context.Context, store.Address, *int64, int) ([]store.SpecRevisionSummary, error)
	ReadSpecRevision(context.Context, store.Address, int64) (*store.Snapshot, error)
}

type history struct {
	repo    HistoryRepository
	cursors *CursorKeys
}

// WithHistory enables declaration history with scoped pagination keys.
func (s *Service) WithHistory(repo HistoryRepository, cursors *CursorKeys) (*Service, error) {
	if repo == nil || cursors == nil {
		return nil, errors.New("revision history requires a repository and cursor keys")
	}
	enabled := *s
	enabled.history = &history{repo: repo, cursors: cursors}
	return &enabled, nil
}

func (s *Service) HistoryEnabled() bool { return s.history != nil }

func (s *Service) ListSpecRevisions(ctx context.Context, request *ioriv1.ListSpecRevisionsRequest) (*ioriv1.ListSpecRevisionsResponse, error) {
	if !s.HistoryEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	var token *string
	if request != nil {
		token = request.PageToken
	}
	page, err := parseCatalogPage(request.GetPageSize(), nil, token)
	if err != nil {
		return nil, err
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, request.GetEnvironmentId(), readSpecHistory)
	if err != nil {
		return nil, err
	}
	scope := newCursorScope(caller, ioriv1.EnvironmentService_ListSpecRevisions_FullMethodName, address, "")
	scope.Order = "revision:desc"
	position, err := s.history.cursors.open(page.token, scope)
	if err != nil {
		return nil, err
	}
	var before *int64
	if position != nil {
		revision, err := strconv.ParseInt(position.ID, 10, 64)
		if err != nil || revision <= 0 || strconv.FormatInt(revision, 10) != position.ID {
			return nil, invalidCursor()
		}
		before = &revision
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return nil, err
	}
	rows, err := s.history.repo.ListSpecRevisions(ctx, address, before, page.size+1)
	if err != nil {
		return nil, storageError(err)
	}
	result := new(ioriv1.ListSpecRevisionsResponse)
	if len(rows) > page.size {
		rows = rows[:page.size]
		last := rows[len(rows)-1]
		token := s.history.cursors.seal(scope, pagetoken.Cursor{
			ID: strconv.FormatInt(last.Revision, 10), CreatedAt: last.CreatedAt,
		})
		if token == "" {
			return nil, apierror.Dependency()
		}
		result.NextPageToken = &token
	}
	result.SpecRevisions = make([]*ioriv1.SpecRevisionSummary, 0, len(rows))
	for _, row := range rows {
		result.SpecRevisions = append(result.SpecRevisions, &ioriv1.SpecRevisionSummary{
			Revision: row.Revision, SpecDigest: row.Digest, CreatedAt: timestamppb.New(row.CreatedAt),
		})
	}
	return result, nil
}

func (s *Service) GetSpecRevision(ctx context.Context, request *ioriv1.GetSpecRevisionRequest) (*ioriv1.SpecSnapshot, error) {
	if !s.HistoryEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	revision := request.GetRevision()
	if revision <= 0 {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/revision", "RANGE", "use a positive revision")
	}
	address, err := s.authorizedReadEnvironment(ctx, caller, request.GetEnvironmentId(), readSpecHistory)
	if err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, address, false); err != nil {
		return nil, err
	}
	snapshot, err := s.history.repo.ReadSpecRevision(ctx, address, revision)
	if err != nil {
		return nil, storageError(err)
	}
	if snapshot == nil {
		return nil, apierror.Detail(codes.NotFound, "REVISION_NOT_FOUND", "revision not found", "choose_context", false)
	}
	result, err := snapshotMessage(snapshot)
	if err != nil {
		return nil, apierror.Internal()
	}
	return result, nil
}

func (s *Service) authorizedReadEnvironment(ctx context.Context, caller attempt, id, relation string) (store.Address, error) {
	if !environmentIDPattern.MatchString(id) {
		return store.Address{}, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/environmentId", "FORMAT", "invalid environment ID")
	}
	decision := s.checkAccess(ctx, caller, "iori_environment:"+id, relation, readEnvironment)
	if decision != nil && status.Code(decision) != codes.PermissionDenied {
		return store.Address{}, decision
	}
	address, err := s.confirmedReadEnvironment(ctx, id)
	if err != nil {
		return store.Address{}, err
	}
	return address, decision
}

func (s *Service) confirmedReadEnvironment(ctx context.Context, id string) (store.Address, error) {
	env, err := s.repo.GetEnvironment(ctx, id)
	if err != nil {
		return store.Address{}, storageError(err)
	}
	address := env.Address
	if !env.Confirmed || address.EnvironmentID != id || !validApplicationAddress(applicationAddress(address), address.ApplicationID) {
		return store.Address{}, apierror.NotFound()
	}
	registered, err := s.registration.Confirmed(ctx, address)
	if err != nil {
		return store.Address{}, authorityError(err)
	}
	if !registered {
		return store.Address{}, apierror.NotFound()
	}
	return address, nil
}
