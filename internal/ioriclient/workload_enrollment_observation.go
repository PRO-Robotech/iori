// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/proto"

	"github.com/PRO-Robotech/iori/internal/registrationversion"
)

const (
	// WorkloadReservationLabel ties the original Kaname requests to an Iori
	// reservation. Recovery checks the immutable operation response as well.
	WorkloadReservationLabel = "iori-reservation"

	workloadAccountCreationMetadataType = "type.googleapis.com/kaname.cloud.iam.v1.CreateServiceAccountMetadata"
	workloadAccountCreationResponseType = "type.googleapis.com/kaname.cloud.iam.v1.ServiceAccount"
	workloadObservationPageSize         = 20
	workloadObservationMaxPages         = 5
	workloadObservationMaxCursor        = 4096
)

// NativeWorkloadEnrollmentObservation is the scope of a verified Iori
// application reservation. The caller supplies these coordinates from that
// reservation and the verified Kaname bearer of the original registrant.
type NativeWorkloadEnrollmentObservation struct {
	AccountID              string
	ApplicationID          string
	SubjectID              string
	ReservationOperationID string
	ReservationCreatedAt   time.Time
}

// ObservedWorkloadFederationIssuance identifies an original successful issue
// operation and its matching live Kaname key metadata. The Kubernetes issuer
// trust and service account UID are verified at the workload boundary.
type ObservedWorkloadFederationIssuance struct {
	OperationID               string
	ClientID                  string
	ServiceAccountID          string
	ServiceAccountOperationID string
	ExpiresAt                 time.Time
}

type observedWorkloadAccount struct {
	ticket          WorkloadServiceAccountTicket
	createdAt       time.Time
	issueOperations map[string]string
}

// ObserveWorkloadEnrollment recovers the original creation receipt for an
// enabled service account at the pinned Kaname origin. An error leaves the
// original mutation outcome unresolved.
func (c *WorkloadEnrollmentVerifier) ObserveWorkloadEnrollment(ctx context.Context, expected NativeWorkloadEnrollmentObservation, bearer string) (WorkloadServiceAccountTicket, error) {
	ctx, cancel, err := c.workloadObservationContext(ctx, expected, bearer)
	if err != nil {
		return WorkloadServiceAccountTicket{}, err
	}
	defer cancel()
	account, err := c.observeWorkloadAccount(ctx, expected, bearer)
	if err != nil {
		return WorkloadServiceAccountTicket{}, err
	}
	return account.ticket, nil
}

// ObserveWorkloadFederationIssuance recovers the original issue receipt for
// the same reservation using the caller-owned operation and matching live
// key metadata. The result is a positive observation of that issue only.
func (c *WorkloadEnrollmentVerifier) ObserveWorkloadFederationIssuance(ctx context.Context, expected NativeWorkloadEnrollmentObservation, audience, bearer string) (ObservedWorkloadFederationIssuance, error) {
	if !validWorkloadFederationAudience(audience) {
		return ObservedWorkloadFederationIssuance{}, ErrNativeWorkloadEnrollmentRejected
	}
	ctx, cancel, err := c.workloadObservationContext(ctx, expected, bearer)
	if err != nil {
		return ObservedWorkloadFederationIssuance{}, err
	}
	defer cancel()

	account, err := c.observeWorkloadAccount(ctx, expected, bearer)
	if err != nil {
		return ObservedWorkloadFederationIssuance{}, err
	}
	key, err := c.observeWorkloadKey(ctx, expected, account.ticket.ServiceAccountID, bearer)
	if err != nil {
		return ObservedWorkloadFederationIssuance{}, err
	}
	issueID := account.issueOperations[key.GetId()]
	if issueID == "" {
		return ObservedWorkloadFederationIssuance{}, ErrNativeWorkloadEnrollmentRejected
	}
	return c.observeWorkloadIssue(ctx, expected, audience, bearer, account, key, issueID)
}

func (c *WorkloadEnrollmentVerifier) workloadObservationContext(ctx context.Context, expected NativeWorkloadEnrollmentObservation, bearer string) (context.Context, context.CancelFunc, error) {
	if c == nil || c.transport == nil {
		return nil, nil, protocolError("Kaname workload enrollment verifier is unavailable")
	}
	user, human := strings.CutPrefix(expected.SubjectID, "user:")
	if !human || !ids.IsValid(user, "usr") || !ids.IsValid(expected.AccountID, "acc") ||
		!applicationID.MatchString(expected.ApplicationID) || !ids.IsValid(expected.ReservationOperationID, "ior") ||
		!registrationversion.Valid(expected.ReservationCreatedAt) ||
		expected.ReservationCreatedAt.After(time.Now().Add(workloadFederationClockSkew)) ||
		len(bearer) > 16<<10 || !compactJWT.MatchString(bearer) {
		return nil, nil, ErrNativeWorkloadEnrollmentRejected
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	return ctx, cancel, nil
}

func (c *WorkloadEnrollmentVerifier) observeWorkloadAccount(ctx context.Context, expected NativeWorkloadEnrollmentObservation, bearer string) (observedWorkloadAccount, error) {
	query := url.Values{
		"accountId": {expected.AccountID}, "pageSize": {"2"},
		"filter": {`name = "iori-` + expected.ApplicationID + `"`},
	}
	var candidates iamv1.ListServiceAccountsResponse
	if err := c.readWorkloadObservation(ctx, createWorkloadServiceAccountPath, query, bearer, projectReadLimit, &candidates); err != nil {
		return observedWorkloadAccount{}, err
	}
	if len(candidates.GetServiceAccounts()) != 1 || candidates.GetNextPageToken() != "" {
		return observedWorkloadAccount{}, ErrNativeWorkloadEnrollmentRejected
	}
	candidate := candidates.GetServiceAccounts()[0]
	if !expected.matchesWorkloadAccount(candidate) {
		return observedWorkloadAccount{}, ErrNativeWorkloadEnrollmentRejected
	}

	serviceAccountID := candidate.GetId()
	createID, issues, err := c.listWorkloadAccountOperations(ctx, expected, serviceAccountID, bearer)
	if err != nil {
		return observedWorkloadAccount{}, err
	}
	var creation operation.Operation
	if err := c.readWorkloadObservation(ctx, nativeKanameOperationsPath+createID, nil, bearer, projectOperationLimit, &creation); err != nil {
		return observedWorkloadAccount{}, err
	}
	defer clear(creation.GetResponse().GetValue())
	var metadata iamv1.CreateServiceAccountMetadata
	var created iamv1.ServiceAccount
	if creation.GetId() != createID || !expected.matchesWorkloadOperation(&creation) ||
		!creation.GetDone() || creation.GetError() != nil ||
		creation.GetMetadata().GetTypeUrl() != workloadAccountCreationMetadataType ||
		creation.GetMetadata().UnmarshalTo(&metadata) != nil ||
		metadata.GetAccountId() != expected.AccountID || metadata.GetServiceAccountId() != serviceAccountID ||
		creation.GetResponse().GetTypeUrl() != workloadAccountCreationResponseType ||
		creation.GetResponse().UnmarshalTo(&created) != nil ||
		!expected.matchesWorkloadAccount(&created) || created.GetId() != serviceAccountID {
		return observedWorkloadAccount{}, ErrNativeWorkloadEnrollmentRejected
	}
	createdAt := created.GetCreatedAt().AsTime()
	if !createdAt.Equal(candidate.GetCreatedAt().AsTime()) ||
		createdAt.Before(creation.GetCreatedAt().AsTime()) || createdAt.After(creation.GetModifiedAt().AsTime()) {
		return observedWorkloadAccount{}, ErrNativeWorkloadEnrollmentRejected
	}

	var live iamv1.ServiceAccount
	if err := c.readWorkloadObservation(ctx, nativeKanameServiceAccountsPath+serviceAccountID, nil, bearer, projectReadLimit, &live); err != nil {
		return observedWorkloadAccount{}, err
	}
	if !expected.matchesWorkloadAccount(&live) || live.GetId() != serviceAccountID || !live.GetCreatedAt().AsTime().Equal(createdAt) {
		return observedWorkloadAccount{}, ErrNativeWorkloadEnrollmentRejected
	}
	if err := ctx.Err(); err != nil {
		return observedWorkloadAccount{}, err
	}
	return observedWorkloadAccount{
		ticket:    WorkloadServiceAccountTicket{OperationID: createID, ServiceAccountID: serviceAccountID},
		createdAt: createdAt, issueOperations: issues,
	}, nil
}

func (e NativeWorkloadEnrollmentObservation) matchesWorkloadAccount(account *iamv1.ServiceAccount) bool {
	return ids.IsValid(account.GetId(), "sva") && account.GetAccountId() == e.AccountID &&
		account.GetName() == "iori-"+e.ApplicationID && account.GetEnabled() &&
		account.GetLabels()[WorkloadReservationLabel] == e.ReservationOperationID &&
		account.GetCreatedAt().CheckValid() == nil && e.observedDuringReservation(account.GetCreatedAt().AsTime())
}

func (e NativeWorkloadEnrollmentObservation) observedDuringReservation(at time.Time) bool {
	// Kaname's read projections publish timestamps at second precision.
	return !at.Before(e.ReservationCreatedAt.Truncate(time.Second)) &&
		!at.After(time.Now().Add(workloadFederationClockSkew))
}

func (e NativeWorkloadEnrollmentObservation) ownsWorkloadOperation(op *operation.Operation) bool {
	return ids.IsValid(op.GetId(), "iop") && op.GetPrincipalType() == "user" &&
		e.SubjectID == "user:"+op.GetPrincipalId() && op.GetCreatedBy() == op.GetPrincipalId()
}

func (e NativeWorkloadEnrollmentObservation) matchesWorkloadOperation(op *operation.Operation) bool {
	created, modified := op.GetCreatedAt(), op.GetModifiedAt()
	return e.ownsWorkloadOperation(op) && created.CheckValid() == nil && modified.CheckValid() == nil &&
		e.observedDuringReservation(created.AsTime()) && e.observedDuringReservation(modified.AsTime()) &&
		!modified.AsTime().Before(created.AsTime())
}

func (c *WorkloadEnrollmentVerifier) listWorkloadAccountOperations(ctx context.Context, expected NativeWorkloadEnrollmentObservation, serviceAccountID, bearer string) (string, map[string]string, error) {
	query := url.Values{"pageSize": {strconv.Itoa(workloadObservationPageSize)}}
	path := nativeKanameServiceAccountsPath + serviceAccountID + "/operations"
	seenIDs := make(map[string]bool)
	seenTokens := make(map[string]bool)
	issues := make(map[string]string)
	var createID string
	for range workloadObservationMaxPages {
		var page iamv1.ListServiceAccountOperationsResponse
		err := c.readWorkloadObservation(ctx, path, query, bearer, projectReadLimit, &page)
		for _, op := range page.GetOperations() {
			// List supplies only candidate IDs and metadata. Read selected
			// outcomes from their exact owner-scoped Get operation.
			clear(op.GetResponse().GetValue())
		}
		if err != nil {
			return "", nil, err
		}
		if len(page.GetOperations()) > workloadObservationPageSize {
			return "", nil, ErrNativeWorkloadEnrollmentRejected
		}
		for _, op := range page.GetOperations() {
			id := op.GetId()
			if !expected.ownsWorkloadOperation(op) || seenIDs[id] {
				return "", nil, ErrNativeWorkloadEnrollmentRejected
			}
			seenIDs[id] = true
			switch op.GetMetadata().GetTypeUrl() {
			case workloadAccountCreationMetadataType:
				var meta iamv1.CreateServiceAccountMetadata
				if createID != "" || op.GetMetadata().UnmarshalTo(&meta) != nil ||
					meta.GetAccountId() != expected.AccountID || meta.GetServiceAccountId() != serviceAccountID {
					return "", nil, ErrNativeWorkloadEnrollmentRejected
				}
				createID = id
			case workloadFederationMetadataType:
				var meta iamv1.IssueSAKeyMetadata
				if op.GetMetadata().UnmarshalTo(&meta) != nil ||
					meta.GetAccountId() != expected.AccountID || meta.GetServiceAccountId() != serviceAccountID ||
					!ids.IsValid(meta.GetKeyId(), "soc") || issues[meta.GetKeyId()] != "" {
					return "", nil, ErrNativeWorkloadEnrollmentRejected
				}
				issues[meta.GetKeyId()] = id
			}
		}
		token := page.GetNextPageToken()
		if token == "" && createID != "" {
			return createID, issues, nil
		}
		if token == "" || len(token) > workloadObservationMaxCursor || seenTokens[token] ||
			len(page.GetOperations()) != workloadObservationPageSize {
			break
		}
		seenTokens[token] = true
		query.Set("pageToken", token)
	}
	return "", nil, ErrNativeWorkloadEnrollmentRejected
}

func (c *WorkloadEnrollmentVerifier) observeWorkloadKey(ctx context.Context, expected NativeWorkloadEnrollmentObservation, serviceAccountID, bearer string) (*iamv1.ServiceAccountOAuthClient, error) {
	query := url.Values{"pageSize": {strconv.Itoa(workloadObservationPageSize)}}
	path := nativeKanameServiceAccountsPath + serviceAccountID + "/keys"
	user := strings.TrimPrefix(expected.SubjectID, "user:")
	var selected *iamv1.ServiceAccountOAuthClient
	var previousID string
	for range workloadObservationMaxPages {
		var page iamv1.ListSAKeysResponse
		if err := c.readWorkloadObservation(ctx, path, query, bearer, projectReadLimit, &page); err != nil {
			return nil, err
		}
		if len(page.GetKeys()) > workloadObservationPageSize {
			return nil, ErrNativeWorkloadEnrollmentRejected
		}
		for _, key := range page.GetKeys() {
			id := key.GetId()
			if !ids.IsValid(id, "soc") || key.GetSvaId() != serviceAccountID || id <= previousID {
				return nil, ErrNativeWorkloadEnrollmentRejected
			}
			previousID = id
			if key.GetLabels()[WorkloadReservationLabel] != expected.ReservationOperationID {
				continue
			}
			if selected != nil || key.GetName() != expected.ApplicationID || key.GetCreatedByUserId() != user ||
				key.GetCredentialKind() != iamv1.CredentialKind_CREDENTIAL_KIND_FEDERATED {
				return nil, ErrNativeWorkloadEnrollmentRejected
			}
			selected = key
		}
		token := page.GetNextPageToken()
		if token == "" && selected != nil {
			return selected, nil
		}
		if token == "" || token != previousID || len(page.GetKeys()) != workloadObservationPageSize {
			break
		}
		query.Set("pageToken", token)
	}
	return nil, ErrNativeWorkloadEnrollmentRejected
}

func (c *WorkloadEnrollmentVerifier) observeWorkloadIssue(ctx context.Context, expected NativeWorkloadEnrollmentObservation, audience, bearer string,
	account observedWorkloadAccount, key *iamv1.ServiceAccountOAuthClient, issueID string,
) (ObservedWorkloadFederationIssuance, error) {
	input := WorkloadFederationInput{
		AccountID: expected.AccountID, ApplicationID: expected.ApplicationID,
		ServiceAccountID: account.ticket.ServiceAccountID, VaultAudience: audience,
	}
	ticket := WorkloadFederationTicket{OperationID: issueID, ClientID: key.GetId(), SubjectID: expected.SubjectID}
	raw, err := c.read(ctx, nativeKanameOperationsPath+issueID, bearer)
	if err != nil {
		return ObservedWorkloadFederationIssuance{}, err
	}
	defer clear(raw)
	op, _, err := decodeWorkloadFederationOperation(raw, input, ticket)
	if err != nil {
		return ObservedWorkloadFederationIssuance{}, ErrNativeWorkloadEnrollmentRejected
	}
	defer clear(op.GetResponse().GetValue())
	var historical iamv1.IssueSAKeyResponse
	if !expected.matchesWorkloadOperation(op) || !op.GetDone() || op.GetError() != nil ||
		op.GetCreatedAt().AsTime().Before(account.createdAt) ||
		op.GetResponse().GetTypeUrl() != workloadFederationResponseType ||
		op.GetResponse().UnmarshalTo(&historical) != nil ||
		historical.GetKey().GetLabels()[WorkloadReservationLabel] != expected.ReservationOperationID {
		return ObservedWorkloadFederationIssuance{}, ErrNativeWorkloadEnrollmentRejected
	}
	createdAt, expiresAt, err := verifyWorkloadFederationResult(op, input, ticket)
	if err != nil || key.GetCreatedAt().CheckValid() != nil || key.GetExpiresAt().CheckValid() != nil ||
		!createdAt.Equal(key.GetCreatedAt().AsTime()) || !expiresAt.Equal(key.GetExpiresAt().AsTime()) ||
		createdAt.Before(op.GetCreatedAt().AsTime()) || createdAt.After(op.GetModifiedAt().AsTime()) {
		return ObservedWorkloadFederationIssuance{}, ErrNativeWorkloadEnrollmentRejected
	}
	if err := ctx.Err(); err != nil {
		return ObservedWorkloadFederationIssuance{}, err
	}
	return ObservedWorkloadFederationIssuance{
		OperationID: issueID, ClientID: key.GetId(), ExpiresAt: expiresAt,
		ServiceAccountID: account.ticket.ServiceAccountID, ServiceAccountOperationID: account.ticket.OperationID,
	}, nil
}

func (c *WorkloadEnrollmentVerifier) readWorkloadObservation(ctx context.Context, path string, query url.Values, bearer string, limit int, into proto.Message) error {
	endpoint := c.origin
	endpoint.RawQuery = query.Encode()
	raw, _, err := nativeKanameRequestJSON(ctx, endpoint, c.transport, http.MethodGet, path, nil, bearer, limit)
	switch ExitCode(err) {
	case 3, 4, 5:
		return ErrNativeWorkloadEnrollmentRejected
	}
	if err != nil {
		return err
	}
	defer clear(raw)
	if wireJSON.Unmarshal(raw, into) != nil {
		return ErrNativeWorkloadEnrollmentRejected
	}
	return nil
}
