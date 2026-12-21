// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
)

const (
	projectBindingPath   = "/iam/v1/accessBindings"
	projectScope         = "iam.project"
	projectGrantMetadata = "type.googleapis.com/kaname.cloud.iam.v1.CreateAccessBindingMetadata"
	projectGrantResponse = "type.googleapis.com/kaname.cloud.iam.v1.AccessBinding"
	projectReadLimit     = 128 << 10
	// Project also carries both label maps, even when we display only its
	// identity. Bound a page separately from WhoAmI and operation replies.
	projectCatalogPageSize  = 25
	projectCatalogPageLimit = 2 << 20
	projectOperationLimit   = 16 << 10
)

var ErrProjectGrantConflict = errors.New("Kaname reports an existing exact grant whose binding ID must be verified")

type KanameProject struct {
	ID          string `json:"projectId"`
	Name        string `json:"name"`
	AccountID   string `json:"accountId"`
	AccountName string `json:"accountName"`
}

// KanameAccount is limited to the tenant switcher fields used by Iori.
type KanameAccount struct {
	ID   string `json:"accountId"`
	Name string `json:"name"`
}

// ListKanameAccounts verifies the user before exposing account metadata.
// Do not copy the rest of WhoAmI (email, cluster flags, IAM roles).
func (c *ChildRegistrationClient) ListKanameAccounts(ctx context.Context, subject string) ([]KanameAccount, error) {
	var me iamv1.WhoAmIResponse
	if err := c.projectRequest(ctx, http.MethodGet, "/iam/v1/me", nil, nil, subject, projectReadLimit, &me); err != nil {
		return nil, err
	}
	if me.GetSubject() != subject || me.GetSubject() != "user:"+me.GetUserId() || !ids.IsValid(me.GetUserId(), "usr") {
		return nil, protocolError("Kaname project catalog returned a different user")
	}
	accounts := make([]KanameAccount, 0, len(me.GetAccounts()))
	seen := make(map[string]bool, len(me.GetAccounts()))
	for _, account := range me.GetAccounts() {
		id := account.GetAccountId()
		if seen[id] || !ids.IsValid(id, "acc") {
			return nil, protocolError("Kaname catalog returned an invalid account")
		}
		seen[id] = true
		accounts = append(accounts, KanameAccount{ID: id, Name: account.GetAccountName()})
	}
	return accounts, nil
}

// ListKanameProjects relies on ProjectService.List to authorize projects.
// A direct grant can make a project visible without Account membership.
func (c *ChildRegistrationClient) ListKanameProjects(ctx context.Context, subject, accountFilter string) ([]KanameProject, error) {
	if accountFilter != "" && !ids.IsValid(accountFilter, "acc") {
		return nil, inputError("invalid Kaname account ID")
	}
	accounts, err := c.ListKanameAccounts(ctx, subject)
	if err != nil {
		return nil, err
	}
	accountNames := make(map[string]string, len(accounts))
	for _, account := range accounts {
		accountNames[account.ID] = account.Name
	}
	projects := make([]KanameProject, 0)
	seenProjects, seenTokens := map[string]bool{}, map[string]bool{}
	query := url.Values{"pageSize": {strconv.Itoa(projectCatalogPageSize)}}
	if accountFilter != "" {
		query.Set("accountId", accountFilter)
	}
	for {
		var page iamv1.ListProjectsResponse
		if err := c.projectRequest(ctx, http.MethodGet, "/iam/v1/projects", query, nil, subject, projectCatalogPageLimit, &page); err != nil {
			return nil, err
		}
		if len(page.GetProjects()) > projectCatalogPageSize {
			return nil, protocolError("Kaname project catalog exceeded the requested page size")
		}
		for _, project := range page.GetProjects() {
			id, accountID := project.GetId(), project.GetAccountId()
			if !ids.IsValid(id, "prj") || !ids.IsValid(accountID, "acc") || (accountFilter != "" && accountID != accountFilter) || project.GetName() == "" || seenProjects[id] {
				return nil, protocolError("Kaname returned an invalid or repeated project")
			}
			seenProjects[id] = true
			projects = append(projects, KanameProject{ID: id, Name: project.GetName(), AccountID: accountID, AccountName: accountNames[accountID]})
		}
		token := page.GetNextPageToken()
		if token == "" {
			break
		}
		if len(token) > 4096 || seenTokens[token] {
			return nil, protocolError("Kaname project catalog returned an invalid page cursor")
		}
		seenTokens[token] = true
		query.Set("pageToken", token)
	}
	return projects, nil
}

// KanameProjectGrant is an exact per-object binding scoped to one project.
type KanameProjectGrant struct {
	ProjectID string
	RoleID    string
	Subject   *iamv1.Subject
	Targets   []*iamv1.ResourceRef
}

type KanameProjectGrantTicket struct {
	OperationID string `json:"operationId"`
	BindingID   string `json:"bindingId"`

	// ObserverRevocation pins the binding read before a team observer revoke.
	ObserverRevocation string `json:"-"`
}

func (g KanameProjectGrant) request() (*iamv1.CreateAccessBindingRequest, error) {
	validSubject := g.Subject.GetType() == iamv1.SubjectType_SUBJECT_TYPE_SERVICE_ACCOUNT && ids.IsValid(g.Subject.GetId(), "sva") ||
		g.Subject.GetType() == iamv1.SubjectType_SUBJECT_TYPE_USER && ids.IsValid(g.Subject.GetId(), "usr")
	if !ids.IsValid(g.ProjectID, "prj") || !ids.IsValid(g.RoleID, "rol") || !validSubject || len(g.Targets) == 0 || len(g.Targets) > 2 {
		return nil, inputError("invalid exact Kaname project grant")
	}
	switch g.RoleID {
	case ProjectGrantObserverRole:
		if g.Subject.GetType() != iamv1.SubjectType_SUBJECT_TYPE_USER || len(g.Targets) != 2 {
			return nil, inputError("invalid exact Iori observer grant")
		}
		first, second := g.Targets[0], g.Targets[1]
		if first.GetType() == "iori.environment" {
			first, second = second, first
		}
		if first.GetType() != "iori.application" || second.GetType() != "iori.environment" ||
			!(ProjectObserverTarget{ApplicationID: first.GetId(), EnvironmentID: second.GetId()}).Valid() {
			return nil, inputError("invalid exact Iori observer grant")
		}
	case ProjectGrantDatabaseMigratorRole:
		if g.Subject.GetType() != iamv1.SubjectType_SUBJECT_TYPE_USER || len(g.Targets) != 1 ||
			g.Targets[0].GetType() != projectDatabaseTargetType || !databaseidentity.ValidSourceID(g.Targets[0].GetId()) {
			return nil, inputError("invalid exact Iori database migrator grant")
		}
	case workloadUseRole:
		if !g.validWorkloadGrant() {
			return nil, inputError("invalid exact Kaname workload grant")
		}
	default:
		if err := g.validateProjectTargets(); err != nil {
			return nil, err
		}
	}
	return &iamv1.CreateAccessBindingRequest{
		ScopeType: projectScope, ScopeId: g.ProjectID, RoleId: g.RoleID, Subjects: []*iamv1.Subject{g.Subject},
		Target: &iamv1.AccessTarget{Target: &iamv1.AccessTarget_Resources{Resources: &iamv1.AccessTargetResources{Resources: g.Targets}}},
	}, nil
}

func (g KanameProjectGrant) validateProjectTargets() error {
	for _, target := range g.Targets {
		switch target.GetType() {
		case projectScope:
			if len(g.Targets) != 1 || target.GetId() != g.ProjectID {
				return inputError("grant target is not the selected Project")
			}
		case "iori.application":
			if !applicationID.MatchString(target.GetId()) {
				return inputError("invalid grant Application ID")
			}
		case "iori.environment":
			if !environmentID.MatchString(target.GetId()) {
				return inputError("invalid grant Environment ID")
			}
		default:
			return inputError("unsupported Kaname project grant target")
		}
	}
	return nil
}

func (c *ChildRegistrationClient) StartProjectGrant(ctx context.Context, subject string, grant KanameProjectGrant) (KanameProjectGrantTicket, error) {
	if grant.RoleID == ProjectGrantObserverRole {
		return KanameProjectGrantTicket{}, inputError("Iori observer grants require verified team membership and catalog targets")
	}
	if grant.RoleID == ProjectGrantDatabaseMigratorRole {
		return KanameProjectGrantTicket{}, inputError("Iori database migrator grants require verified team membership and a database source")
	}
	return c.startProjectGrant(ctx, subject, grant)
}

func (c *ChildRegistrationClient) startProjectGrant(ctx context.Context, subject string, grant KanameProjectGrant) (KanameProjectGrantTicket, error) {
	input, err := grant.request()
	if err != nil {
		return KanameProjectGrantTicket{}, err
	}
	body, err := protojson.Marshal(input)
	if err != nil {
		return KanameProjectGrantTicket{}, inputError("could not encode Kaname project grant")
	}
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodPost, projectBindingPath, nil, body, subject, projectOperationLimit, &op); err != nil {
		return KanameProjectGrantTicket{}, err
	}
	ticket, err := projectGrantOperation(&op, subject)
	if err != nil {
		return KanameProjectGrantTicket{}, ambiguousMutation()
	}
	return ticket, nil
}

func (c *ChildRegistrationClient) PollProjectGrant(ctx context.Context, subject string, grant KanameProjectGrant, ticket KanameProjectGrantTicket) (bool, error) {
	if _, err := grant.request(); err != nil {
		return false, err
	}
	if !ids.IsValid(ticket.OperationID, "iop") || !ids.IsValid(ticket.BindingID, "acb") {
		return false, inputError("invalid Kaname project grant ticket")
	}
	var op operation.Operation
	if err := c.projectRequest(ctx, http.MethodGet, nativeKanameOperationsPath+ticket.OperationID, nil, nil, subject, projectOperationLimit, &op); err != nil {
		return false, err
	}
	if got, err := projectGrantOperation(&op, subject); err != nil || got != ticket {
		return false, protocolError("Kaname returned a different project grant operation")
	}
	if !op.GetDone() {
		return false, nil
	}
	if failure := op.GetError(); failure != nil {
		if codes.Code(failure.GetCode()) == codes.AlreadyExists {
			return false, ErrProjectGrantConflict
		}
		return false, kanameOperationFailure(codes.Code(failure.GetCode()), "access binding operation", nil, nil)
	}
	var binding iamv1.AccessBinding
	if op.GetResponse().GetTypeUrl() != projectGrantResponse || op.GetResponse().UnmarshalTo(&binding) != nil ||
		!matchingProjectGrant(&binding, ticket.BindingID, grant) {
		return false, protocolError("Kaname project grant receipt did not verify")
	}
	return true, nil
}

func (c *ChildRegistrationClient) VerifyProjectGrant(ctx context.Context, subject string, grant KanameProjectGrant, bindingID string) error {
	if _, err := grant.request(); err != nil {
		return err
	}
	if !ids.IsValid(bindingID, "acb") {
		return inputError("invalid Kaname project binding ID")
	}
	var binding iamv1.AccessBinding
	if err := c.projectRequest(ctx, http.MethodGet, projectBindingPath+"/"+bindingID, nil, nil, subject, projectOperationLimit, &binding); err != nil {
		return err
	}
	if !matchingProjectGrant(&binding, bindingID, grant) {
		return protocolError("Kaname project grant is no longer active with its exact scope and targets")
	}
	return nil
}

func projectGrantOperation(op *operation.Operation, subject string) (KanameProjectGrantTicket, error) {
	var metadata iamv1.CreateAccessBindingMetadata
	if !projectGrantOperationActor(op, subject) ||
		op.GetMetadata().GetTypeUrl() != projectGrantMetadata || op.GetMetadata().UnmarshalTo(&metadata) != nil ||
		metadata.GetAccountId() != "" || !ids.IsValid(metadata.GetAccessBindingId(), "acb") {
		return KanameProjectGrantTicket{}, protocolError("Kaname project grant operation did not verify")
	}
	return KanameProjectGrantTicket{OperationID: op.GetId(), BindingID: metadata.GetAccessBindingId()}, nil
}

func projectGrantOperationActor(op *operation.Operation, subject string) bool {
	return ids.IsValid(op.GetId(), "iop") && op.GetPrincipalType() == "user" && "user:"+op.GetPrincipalId() == subject &&
		op.GetCreatedBy() == op.GetPrincipalId() && op.GetDone() == (op.GetResult() != nil)
}

func matchingProjectGrant(binding *iamv1.AccessBinding, id string, grant KanameProjectGrant) bool {
	return matchingProjectGrantTarget(binding, id, grant) && binding.GetStatus() == iamv1.AccessBinding_ACTIVE &&
		binding.GetRevokedAt() == nil && binding.GetExpiresAt() == nil
}

func matchingProjectGrantTarget(binding *iamv1.AccessBinding, id string, grant KanameProjectGrant) bool {
	if binding.GetId() != id || binding.GetScopeType() != projectScope || binding.GetScopeId() != grant.ProjectID ||
		binding.GetRoleId() != grant.RoleID || len(binding.GetSubjects()) != 1 ||
		!proto.Equal(binding.GetSubjects()[0], grant.Subject) {
		return false
	}
	targets := binding.GetTarget().GetResources().GetResources()
	if len(targets) != len(grant.Targets) {
		return false
	}
	for _, target := range targets {
		if !proto.Equal(target, grant.Targets[0]) && (len(grant.Targets) != 2 || !proto.Equal(target, grant.Targets[1])) {
			return false
		}
	}
	return len(targets) != 2 || !proto.Equal(targets[0], targets[1])
}

func (c *ChildRegistrationClient) projectRequest(ctx context.Context, method, path string, query url.Values,
	body []byte, subject string, limit int, into proto.Message,
) error {
	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, err := c.nativeKanameCredential(ctx, subject)
	if err != nil {
		return err
	}
	endpoint := c.origin
	endpoint.Path = path
	endpoint.RawQuery = query.Encode()
	if method == http.MethodGet && !strings.HasPrefix(path, projectBindingPath+"/") {
		raw, _, err := nativeKanameRequestJSON(ctx, endpoint, c.transport, method, path, nil, credential.Bearer, limit)
		if err != nil {
			return err
		}
		if wireJSON.Unmarshal(raw, into) != nil {
			return invalidNativeKanameReply(false)
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return inputError("cannot build exact Kaname grant request")
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Authorization", "Bearer "+credential.Bearer)
	req.Header.Set("Origin", c.origin.String())
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	mutation := method == http.MethodPost
	if mutation {
		if err := guardTeamGrantPost(ctx); err != nil {
			return err
		}
	}
	response, err := c.transport.RoundTrip(req)
	if err != nil {
		return transportError(err, mutation)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nativeKanameStatusError(response.StatusCode, mutation)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return invalidNativeKanameReply(mutation)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return transportError(err, mutation)
	}
	if len(raw) > limit || wireJSON.Unmarshal(raw, into) != nil {
		return invalidNativeKanameReply(mutation)
	}
	return nil
}
