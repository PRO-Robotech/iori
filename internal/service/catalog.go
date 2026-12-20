// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/PRO-Robotech/corelib/filter"
	"github.com/PRO-Robotech/corelib/pagetoken"
	"github.com/PRO-Robotech/corelib/validate"
	"github.com/PRO-Robotech/corelib/validate/nameform"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/access"
	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/store"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	readApplication  = "v_readapplication"
	listEnvironments = "v_listenvironments"
	readDraft        = "v_readdraft"
	maxCatalogPage   = 100
	cursorLifetime   = 15 * time.Minute
)

type CatalogRepository interface {
	ReadApplication(context.Context, store.Address) (store.Application, error)
	ScanApplications(context.Context, store.Address, store.CatalogQuery, func([]store.Application) (bool, error)) error
	ScanEnvironments(context.Context, store.Address, store.CatalogQuery, func([]store.Environment) (bool, error)) error
}

type catalogCredentialAuthority interface {
	Revalidate(context.Context, access.Actor) error
}

type catalog struct {
	repo    CatalogRepository
	cursors *CursorKeys
}

// WithCatalog enables the resource read routes with explicit cursor keys.
func (s *Service) WithCatalog(repo CatalogRepository, cursors *CursorKeys) (*Service, error) {
	if s.reservations == nil || repo == nil || cursors == nil {
		return nil, errors.New("resource reads require a catalog repository, registration authorities, and cursor keys")
	}
	enabled := *s
	enabled.catalog = &catalog{repo: repo, cursors: cursors}
	return &enabled, nil
}

func (s *Service) CatalogEnabled() bool { return s.catalog != nil }

func (a *Applications) Get(ctx context.Context, request *ioriv1.GetApplicationRequest) (*ioriv1.Application, error) {
	s := a.service
	if !s.CatalogEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	id := request.GetApplicationId()
	if err := validateApplicationID(id); err != nil {
		return nil, err
	}
	app, err := s.reservations.repo.GetApplication(ctx, id)
	if err != nil {
		return nil, storageError(err)
	}
	if !validApplicationAddress(app.Address, id) {
		return nil, apierror.NotFound()
	}
	if err := s.admitApplicationRead(ctx, caller, app); err != nil {
		return nil, err
	}
	if err := s.chargeRequest(ctx, caller, app.Address, false); err != nil {
		return nil, err
	}
	current, err := s.catalog.repo.ReadApplication(ctx, app.Address)
	if err != nil {
		return nil, storageError(err)
	}
	if current.Address != app.Address {
		return nil, apierror.NotFound()
	}
	// Confirmation may win the race between the locator and the scoped read.
	if current.Confirmed != app.Confirmed || (!current.Confirmed && !isDraftCreator(caller, current.Creator)) {
		if err := s.admitApplicationRead(ctx, caller, current); err != nil {
			return nil, err
		}
	}
	result := applicationMessage(current)
	if operationID := request.GetWorkloadEnrollmentOperationId(); operationID != "" || request.GetCurrentWorkloadEnrollment() {
		result.WorkloadEnrollment, err = s.ownedWorkloadEnrollment(ctx, caller, current, operationID, request.GetCurrentWorkloadEnrollment())
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

func (s *Service) admitApplicationRead(ctx context.Context, caller attempt, app store.Application) error {
	allowed, err := s.canReadApplication(ctx, caller, app, true)
	if err != nil {
		return err
	}
	if !allowed {
		return apierror.NotFound()
	}
	return nil
}

func (a *Applications) List(ctx context.Context, request *ioriv1.ListApplicationsRequest) (*ioriv1.ListApplicationsResponse, error) {
	s := a.service
	if !s.CatalogEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	id := request.GetProjectId()
	if !kanameIDPattern.MatchString(id) {
		return nil, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/projectId", "FORMAT", "invalid project ID")
	}
	page, err := parseCatalogPage(request.GetPageSize(), request.Filter, request.PageToken)
	if err != nil {
		return nil, err
	}
	decision := s.checkAccess(ctx, caller, "project:"+id, "viewer", "v_get")
	if decision != nil && status.Code(decision) != codes.PermissionDenied {
		return nil, decision
	}
	project, err := s.resolveCatalogProject(ctx, id)
	if err != nil {
		return nil, err
	}
	if decision != nil {
		return nil, decision
	}
	parent := store.Address{AccountID: project.AccountID, ProjectID: project.ProjectID}
	scope := newCursorScope(caller, ioriv1.ApplicationService_List_FullMethodName, parent, page.name)
	applications, next, err := readCatalogPage(ctx, s, caller, s.catalog.cursors, scope, page, s.catalog.repo.ScanApplications,
		func(checkCtx context.Context, app store.Application) (*ioriv1.Application, pagetoken.Cursor, error) {
			if app.Address.AccountID != parent.AccountID || app.Address.ProjectID != parent.ProjectID ||
				!validApplicationAddress(app.Address, app.Address.ApplicationID) {
				return nil, pagetoken.Cursor{}, apierror.Dependency()
			}
			allowed, err := s.canReadApplication(checkCtx, caller, app, page.name != "")
			if !allowed || err != nil {
				return nil, pagetoken.Cursor{}, err
			}
			return applicationMessage(app), pagetoken.Cursor{CreatedAt: app.CreatedAt, ID: app.Address.ApplicationID}, nil
		})
	if err != nil {
		return nil, err
	}
	return &ioriv1.ListApplicationsResponse{Applications: applications, NextPageToken: next}, nil
}

func (s *Service) List(ctx context.Context, request *ioriv1.ListEnvironmentsRequest) (*ioriv1.ListEnvironmentsResponse, error) {
	if !s.CatalogEnabled() {
		return nil, apierror.NotFound()
	}
	caller, err := publicAttempt(ctx)
	if err != nil {
		return nil, err
	}
	id := request.GetApplicationId()
	if err := validateApplicationID(id); err != nil {
		return nil, err
	}
	page, err := parseCatalogPage(request.GetPageSize(), request.Filter, request.PageToken)
	if err != nil {
		return nil, err
	}
	decision := s.checkAccess(ctx, caller, "iori_application:"+id, listEnvironments, readApplication)
	if decision != nil && status.Code(decision) != codes.PermissionDenied {
		return nil, decision
	}
	parent, err := s.confirmedCatalogApplication(ctx, id)
	if err != nil {
		return nil, err
	}
	if decision != nil {
		return nil, decision
	}
	scope := newCursorScope(caller, ioriv1.EnvironmentService_List_FullMethodName, parent, page.name)
	environments, next, err := readCatalogPage(ctx, s, caller, s.catalog.cursors, scope, page, s.catalog.repo.ScanEnvironments,
		func(checkCtx context.Context, env store.Environment) (*ioriv1.Environment, pagetoken.Cursor, error) {
			if applicationAddress(env.Address) != parent || !environmentIDPattern.MatchString(env.Address.EnvironmentID) {
				return nil, pagetoken.Cursor{}, apierror.Dependency()
			}
			allowed, err := s.canReadListedEnvironment(checkCtx, caller, env, page.name != "")
			if !allowed || err != nil {
				return nil, pagetoken.Cursor{}, err
			}
			return environmentMessage(env), pagetoken.Cursor{CreatedAt: env.CreatedAt, ID: env.Address.EnvironmentID}, nil
		})
	if err != nil {
		return nil, err
	}
	return &ioriv1.ListEnvironmentsResponse{Environments: environments, NextPageToken: next}, nil
}

func validateApplicationID(id string) error {
	if !applicationIDPattern.MatchString(id) {
		return apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/applicationId", "FORMAT", "invalid application ID")
	}
	return nil
}

func validApplicationAddress(address store.Address, id string) bool {
	return applicationIDPattern.MatchString(id) && address.ApplicationID == id && address.EnvironmentID == "" &&
		kanameIDPattern.MatchString(address.AccountID) && kanameIDPattern.MatchString(address.ProjectID)
}

func applicationAddress(address store.Address) store.Address {
	address.EnvironmentID = ""
	return address
}

func (s *Service) resolveCatalogProject(ctx context.Context, id string) (ProjectReference, error) {
	project, found, err := s.reservations.authority.ResolveProject(ctx, id)
	if err != nil {
		return ProjectReference{}, authorityError(err)
	}
	if !found {
		return ProjectReference{}, apierror.NotFound()
	}
	if project.ProjectID != id || !kanameIDPattern.MatchString(project.AccountID) {
		return ProjectReference{}, apierror.Dependency()
	}
	return project, nil
}

func (s *Service) confirmedCatalogApplication(ctx context.Context, id string) (store.Address, error) {
	app, err := s.reservations.repo.GetApplication(ctx, id)
	if err != nil {
		return store.Address{}, storageError(err)
	}
	if !app.Confirmed || !validApplicationAddress(app.Address, id) {
		return store.Address{}, apierror.NotFound()
	}
	registered, err := s.reservations.authority.ApplicationConfirmed(ctx, app.Address)
	if err != nil {
		return store.Address{}, authorityError(err)
	}
	if !registered {
		return store.Address{}, apierror.NotFound()
	}
	return app.Address, nil
}

func (s *Service) canReadApplication(ctx context.Context, caller attempt, app store.Application, exact bool) (bool, error) {
	address := app.Address
	if app.Confirmed {
		allowed, err := s.catalogPermission(ctx, caller, "iori_application:"+address.ApplicationID, readApplication)
		if !allowed || err != nil {
			return false, err
		}
		registered, err := s.reservations.authority.ApplicationConfirmed(ctx, address)
		if err != nil {
			return false, authorityError(err)
		}
		return registered, nil
	}
	// A support role alone does not convey a trusted, auditable support case.
	if !exact || !isDraftCreator(caller, app.Creator) {
		return false, nil
	}
	allowed, err := s.catalogPermission(ctx, caller, "project:"+address.ProjectID, "editor")
	if !allowed || err != nil {
		return false, err
	}
	project, err := s.resolveCatalogProject(ctx, address.ProjectID)
	if status.Code(err) == codes.NotFound {
		return false, nil
	}
	return project.AccountID == address.AccountID, err
}

func (s *Service) canReadListedEnvironment(ctx context.Context, caller attempt, env store.Environment, exact bool) (bool, error) {
	if !env.Confirmed {
		if !exact || !isDraftCreator(caller, env.Creator) {
			return false, nil
		}
		return s.catalogPermission(ctx, caller, "iori_application:"+env.Address.ApplicationID, readDraft)
	}
	permission, err := s.environmentReadPermission(ctx, caller, env.Address.EnvironmentID)
	if err != nil {
		return false, authorityError(err)
	}
	if permission == environmentReadDenied {
		return false, nil
	}
	registered, err := s.registration.Confirmed(ctx, env.Address)
	if err != nil {
		return false, authorityError(err)
	}
	return registered, nil
}

func (s *Service) authorizedApplicationDraftEnvironment(ctx context.Context, caller attempt, env store.Environment) (bool, error) {
	if !isDraftCreator(caller, env.Creator) {
		return false, nil
	}
	allowed, err := s.catalogPermission(ctx, caller, "iori_application:"+env.Address.ApplicationID, readDraft)
	if !allowed || err != nil {
		return false, err
	}
	parent, err := s.confirmedCatalogApplication(ctx, env.Address.ApplicationID)
	if status.Code(err) == codes.NotFound {
		return false, nil
	}
	return parent == applicationAddress(env.Address), err
}

func isDraftCreator(caller attempt, creator *store.Creator) bool {
	if creator == nil || creator.SubjectID != caller.actor.SubjectID {
		return false
	}
	kind, _, ok := strings.Cut(caller.actor.SubjectID, ":")
	return ok && kind == creator.SubjectKind
}

func (s *Service) catalogPermission(ctx context.Context, caller attempt, object, relation string) (bool, error) {
	allowed, err := s.authority.Check(ctx, caller.actor, object, relation)
	if err != nil {
		return false, authorityError(err)
	}
	return allowed, nil
}

func (s *Service) revalidateCatalogCredential(ctx context.Context, caller attempt) error {
	if authority, ok := s.authority.(catalogCredentialAuthority); ok {
		if err := authority.Revalidate(ctx, caller.actor); err != nil {
			return authorityError(err)
		}
	}
	return nil
}

func applicationMessage(app store.Application) *ioriv1.Application {
	registration := "pending"
	if app.Confirmed {
		registration = "confirmed"
	}
	return &ioriv1.Application{Id: app.Address.ApplicationID, AccountId: app.Address.AccountID, ProjectId: app.Address.ProjectID,
		Name: app.Name, Registration: registration, CreatedAt: timestamppb.New(app.CreatedAt.Truncate(time.Second))}
}

type catalogPage struct {
	size        int
	name, token string
}

func parseCatalogPage(size int32, expression, token *string) (catalogPage, error) {
	pageSize, err := validate.PageSize("/pageSize", int64(size))
	if err != nil || pageSize > maxCatalogPage {
		return catalogPage{}, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/pageSize", "RANGE", "use a page size from 0 to 100")
	}
	page := catalogPage{size: int(pageSize)}
	if token != nil {
		if *token == "" {
			return catalogPage{}, invalidCursor()
		}
		page.token = *token
	}
	if expression != nil {
		parsed, err := filter.Parse(*expression, []string{"name"})
		if err != nil || parsed == nil || parsed.Op != filter.OpEquals || !nameform.OK(parsed.Value) ||
			*expression != `name="`+parsed.Value+`"` {
			return catalogPage{}, apierror.Field(codes.InvalidArgument, "BAD_REQUEST", "/filter", "FORMAT", "use one exact name filter")
		}
		page.name = parsed.Value
	}
	return page, nil
}

func readCatalogPage[Row, View any](ctx context.Context, s *Service, caller attempt, keys *CursorKeys, scope cursorScope, page catalogPage,
	scan func(context.Context, store.Address, store.CatalogQuery, func([]Row) (bool, error)) error,
	projectRow func(context.Context, Row) (*View, pagetoken.Cursor, error)) ([]*View, *string, error) {
	after, err := keys.open(page.token, scope)
	if err != nil {
		return nil, nil, err
	}
	if err := s.chargeRequest(ctx, caller, scope.Parent, false); err != nil {
		return nil, nil, err
	}
	views := make([]*View, 0, page.size)
	var last pagetoken.Cursor
	var more bool
	var examined int
	query := store.CatalogQuery{Name: page.name, After: after, Limit: store.CatalogCandidateLimit + 1}
	err = scan(ctx, scope.Parent, query, func(rows []Row) (bool, error) {
		if len(rows) > store.CatalogBatchSize || ctx.Err() != nil {
			return false, apierror.Dependency()
		}
		eligible := min(len(rows), store.CatalogCandidateLimit-examined)
		examined += eligible
		stop, err := projectCatalogBatch(ctx, rows[:eligible], projectRow, func(view *View, position pagetoken.Cursor) bool {
			if len(views) == page.size {
				more = true
				return true
			}
			views = append(views, view)
			last = position
			return false
		})
		if err == nil && !stop && eligible < len(rows) {
			return false, apierror.Dependency()
		}
		return stop, err
	})
	if err != nil {
		return nil, nil, storageError(err)
	}
	if ctx.Err() != nil {
		return nil, nil, apierror.Dependency()
	}
	// Credential state may have changed while checking D2 registrations or
	// confirming WAL. Validate the exact original bearer before publishing
	// any catalog data or continuation.
	if err := s.revalidateCatalogCredential(ctx, caller); err != nil {
		return nil, nil, err
	}
	if !more {
		return views, nil, nil
	}
	token := keys.seal(scope, last)
	if token == "" {
		return nil, nil, apierror.Dependency()
	}
	return views, &token, nil
}

func projectCatalogBatch[Row, View any](ctx context.Context, rows []Row,
	projectRow func(context.Context, Row) (*View, pagetoken.Cursor, error),
	visit func(*View, pagetoken.Cursor) bool,
) (stop bool, err error) {
	if len(rows) == 1 {
		view, position, err := projectRow(ctx, rows[0])
		return err == nil && view != nil && visit(view, position), err
	}
	type decision struct {
		view     *View
		position pagetoken.Cursor
		err      error
	}
	checkCtx, cancel := context.WithCancel(ctx)
	var checks sync.WaitGroup
	ordered := make([]chan decision, len(rows))
	defer func() {
		cancel()
		checks.Wait()
		// An observed credential rejection applies to the entire request.
		for _, ready := range ordered {
			select {
			case result := <-ready:
				if status.Code(result.err) == codes.Unauthenticated {
					stop, err = false, result.err
					return
				}
			default:
			}
		}
	}()
	for i, row := range rows {
		ordered[i] = make(chan decision, 1)
		checks.Go(func() {
			view, position, err := projectRow(checkCtx, row)
			ordered[i] <- decision{view: view, position: position, err: err}
		})
	}
	// Consume decisions in SQL order even when checks finish out of order.
	// Only the ordered prefix through the next permitted row determines completeness.
	for _, ready := range ordered {
		select {
		case <-ctx.Done():
			return false, apierror.Dependency()
		case result := <-ready:
			if result.err != nil {
				return false, result.err
			}
			if result.view != nil && visit(result.view, result.position) {
				return true, nil
			}
		}
	}
	return false, nil
}

// CursorKeys encrypts and authenticates positions with keys dedicated to pagination.
// An empty active key permits reads using configured old keys while pausing issuance.
type CursorKeys struct {
	active string
	keys   map[string]cipher.AEAD
}

func NewCursorKeys(active string, secrets map[string][]byte) (*CursorKeys, error) {
	keys := make(map[string]cipher.AEAD, len(secrets))
	for id, secret := range secrets {
		if !keyIDPattern.MatchString(id) || len(secret) != 32 {
			return nil, errors.New("invalid cursor key configuration")
		}
		block, err := aes.NewCipher(secret)
		if err != nil {
			return nil, err
		}
		key, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		keys[id] = key
	}
	if active != "" && keys[active] == nil {
		return nil, errors.New("active cursor key is missing")
	}
	return &CursorKeys{active: active, keys: keys}, nil
}

type cursorScope struct {
	Subject, Client, ActorAccount, Method, Filter, Order string
	Parent                                               store.Address
}

func newCursorScope(caller attempt, method string, parent store.Address, exactName string) cursorScope {
	return cursorScope{Subject: caller.actor.SubjectID, Client: caller.actor.ClientID, ActorAccount: caller.actor.AccountID,
		Method: method, Filter: exactName, Order: "created_at,id:asc", Parent: parent}
}

type cursorPayload struct {
	ExpiresAt int64
	Position  string
}

func (k *CursorKeys) seal(scope cursorScope, position pagetoken.Cursor) string {
	key := k.keys[k.active]
	if key == nil {
		return ""
	}
	prefix := "v1." + k.active
	payload, _ := json.Marshal(cursorPayload{ExpiresAt: time.Now().Add(cursorLifetime).Unix(), Position: pagetoken.Encode(position)})
	return prefix + "." + base64.RawURLEncoding.EncodeToString(key.Seal(nil, nil, payload, cursorAAD(prefix, scope)))
}

func (k *CursorKeys) open(token string, scope cursorScope) (*pagetoken.Cursor, error) {
	if token == "" {
		return nil, nil
	}
	if len(token) < 16 || len(token) > 2048 {
		return nil, invalidCursor()
	}
	version, tail, _ := strings.Cut(token, ".")
	id, encoded, _ := strings.Cut(tail, ".")
	key := k.keys[id]
	if version != "v1" || key == nil || strings.ContainsAny(encoded, "\r\n") {
		return nil, invalidCursor()
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, invalidCursor()
	}
	plaintext, err := key.Open(nil, nil, raw, cursorAAD(version+"."+id, scope))
	if err != nil {
		return nil, invalidCursor()
	}
	var payload cursorPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil || time.Now().Unix() >= payload.ExpiresAt {
		return nil, invalidCursor()
	}
	position, ok := pagetoken.Decode(payload.Position)
	if !ok || position == nil {
		return nil, invalidCursor()
	}
	return position, nil
}

func cursorAAD(prefix string, scope cursorScope) []byte {
	data, _ := json.Marshal(scope)
	return append([]byte("iori/catalog-cursor\x00"+prefix+"\x00"), data...)
}

func invalidCursor() error {
	return apierror.Field(codes.InvalidArgument, "INVALID_CURSOR", "/pageToken", "FORMAT", "use a current page token for this list")
}
