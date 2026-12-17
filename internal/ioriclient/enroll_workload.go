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
	"strings"
	"time"

	operation "github.com/PRO-Robotech/corelib/api/corelib/operation"
	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	"github.com/PRO-Robotech/iori/internal/wirejson"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	workloadEnrollmentReceiptType = "type.googleapis.com/kacho.cloud.iori.v1.WorkloadEnrollmentReceipt"
	maxWorkloadEnrollmentReply    = 16 << 10
)

// WorkloadEnrollmentInput binds the verified Kaname issuance to an exact Iori
// Application. An empty ExpectedClientID requests the initial binding.
type WorkloadEnrollmentInput struct {
	AccountID, ProjectID, ApplicationID, ClusterID                  string
	ServiceAccountID, ClientID, KanameOperationID, ExpectedClientID string
	ExpiresAt                                                       time.Time
}

// EnrollWorkloadIdentity submits one request to the pinned Iori origin. The
// registration credential provider must verify the dedicated human Kaname
// profile for the original user.
func (c *Client) EnrollWorkloadIdentity(ctx context.Context, input WorkloadEnrollmentInput, key, expectedSubjectID string,
	registrationCredentials CredentialProvider,
) (*operation.Operation, ResponseMeta, error) {
	if !input.valid() || !idempotency.MatchString(key) || !registrationUser(expectedSubjectID) || registrationCredentials == nil {
		return nil, ResponseMeta{}, inputError("invalid Iori workload enrollment")
	}
	body, err := protojson.Marshal(&ioriv1.EnrollWorkloadIdentityInput{
		ClusterId: input.ClusterID, ServiceAccountId: input.ServiceAccountID, ClientId: input.ClientID,
		KanameOperationId: input.KanameOperationID, ExpiresAt: timestamppb.New(input.ExpiresAt),
		ExpectedClientId: input.ExpectedClientID,
	})
	if err != nil {
		return nil, ResponseMeta{}, inputError("cannot encode Iori workload enrollment")
	}

	ctx, cancel := context.WithTimeout(ctx, min(c.timeout, defaultRequestTimeout))
	defer cancel()
	primary, err := c.credentials(ctx)
	if ctx.Err() != nil {
		return nil, ResponseMeta{}, transportError(ctx.Err(), false)
	}
	if err != nil || primary.SubjectID != expectedSubjectID || !kanameID.MatchString(primary.ClientID) ||
		len(primary.Bearer) > 16<<10 || !bearerToken.MatchString(primary.Bearer) {
		return nil, ResponseMeta{}, &requestError{message: "Iori credential verification failed", code: 3}
	}
	registration, err := registrationCredentials(ctx)
	if ctx.Err() != nil {
		return nil, ResponseMeta{}, transportError(ctx.Err(), false)
	}
	if err != nil || registration.SubjectID != expectedSubjectID || !kanameID.MatchString(registration.ClientID) ||
		registration.ClientID == primary.ClientID || registration.Bearer == primary.Bearer ||
		len(registration.Bearer) > 16<<10 || !compactJWT.MatchString(registration.Bearer) {
		return nil, ResponseMeta{}, &requestError{message: "Kaname registration credential verification failed", code: 3}
	}

	endpoint := c.origin
	endpoint.Path = applicationListPath + "/" + input.ApplicationID + ":enrollWorkloadIdentity"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return nil, ResponseMeta{}, inputError("cannot build Iori workload enrollment request")
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Authorization", "Bearer "+primary.Bearer)
	req.Header.Set(wirejson.RegistrationAuthorizationHeader, "Bearer "+registration.Bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Idempotency-Key", key)

	response, err := c.writes.RoundTrip(req)
	if err != nil {
		return nil, ResponseMeta{Failure: ResponseTransportFailure}, transportError(err, true)
	}
	defer response.Body.Close()
	meta := responseMetadata(response.Header, response.StatusCode)
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return nil, meta, ambiguousMutation()
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxWorkloadEnrollmentReply+1))
	defer clear(raw)
	if err != nil {
		meta.Failure = ResponseBodyFailure
		return nil, meta, transportError(err, true)
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if len(raw) > maxWorkloadEnrollmentReply || err != nil || mediaType != "application/json" || response.Header.Get("Content-Encoding") != "" {
		return nil, meta, unexpectedResponse(response.StatusCode, true)
	}
	if response.StatusCode != http.StatusOK {
		return nil, meta, parseAPIError(raw, response.StatusCode, meta.Challenge, true)
	}
	op, err := readOperation(raw)
	if err != nil || "user:"+op.GetPrincipalId() != expectedSubjectID {
		return nil, meta, ambiguousMutation()
	}
	receipt, err := parseWorkloadEnrollmentReceipt(op)
	address := receipt.GetApplication()
	if err != nil || address.GetAccountId() != input.AccountID || address.GetProjectId() != input.ProjectID ||
		address.GetApplicationId() != input.ApplicationID {
		return nil, meta, ambiguousMutation()
	}
	return op, meta, nil
}

func (input WorkloadEnrollmentInput) valid() bool {
	return ids.IsValid(input.AccountID, "acc") && kanameID.MatchString(input.ProjectID) &&
		applicationID.MatchString(input.ApplicationID) && kanameID.MatchString(input.ClusterID) &&
		ids.IsValid(input.ServiceAccountID, "sva") && ids.IsValid(input.ClientID, "soc") &&
		ids.IsValid(input.KanameOperationID, "iop") && registrationversion.Valid(input.ExpiresAt) &&
		(input.ExpectedClientID == "" || (ids.IsValid(input.ExpectedClientID, "soc") && input.ExpectedClientID != input.ClientID))
}

// ReadWorkloadEnrollment binds the requested receipt to the live enrollment
// selected by Iori, under the same verified human credential.
func (c *Client) ReadWorkloadEnrollment(ctx context.Context, application *ioriv1.ApplicationAddress,
	operationID, subject string,
) (*ioriv1.WorkloadEnrollment, error) {
	user, human := strings.CutPrefix(subject, "user:")
	if !human || !ids.IsValid(user, "usr") || !ids.IsValid(operationID, "ior") ||
		!ids.IsValid(application.GetAccountId(), "acc") || !ids.IsValid(application.GetProjectId(), "prj") ||
		!applicationID.MatchString(application.GetApplicationId()) {
		return nil, inputError("invalid Iori workload enrollment coordinates")
	}
	raw, err := c.readEnrollmentResource(ctx, "/operations/"+operationID, nil, subject)
	if err != nil {
		return nil, err
	}
	op, err := readExactOperation(raw, operationID)
	if err != nil {
		return nil, err
	}
	receipt, err := parseWorkloadEnrollmentReceipt(op)
	if err != nil || op.GetPrincipalId() != user || !proto.Equal(receipt.GetApplication(), application) {
		return nil, protocolError("Iori workload enrollment receipt does not match this Application and user")
	}

	query := url.Values{"workloadEnrollmentOperationId": {operationID}}
	raw, err = c.readEnrollmentResource(ctx, applicationListPath+"/"+application.GetApplicationId(), query, subject)
	if err != nil {
		return nil, err
	}
	var app ioriv1.Application
	invalid := protocolError("invalid current Iori workload enrollment response")
	if wireJSON.Unmarshal(raw, &app) != nil || app.GetId() != application.GetApplicationId() ||
		app.GetAccountId() != application.GetAccountId() || app.GetProjectId() != application.GetProjectId() ||
		app.GetRegistration() != "confirmed" || !validCatalogResource(app.GetName(), app.GetRegistration()) ||
		app.GetCreatedAt().CheckValid() != nil {
		return nil, invalid
	}
	enrollment := app.GetWorkloadEnrollment()
	expires := enrollment.GetExpiresAt()
	if enrollment.GetOperationId() != operationID || !jwsv1.ValidID(enrollment.GetClusterId()) ||
		!ids.IsValid(enrollment.GetServiceAccountId(), "sva") || !ids.IsValid(enrollment.GetClientId(), "soc") ||
		!ids.IsValid(enrollment.GetKanameOperationId(), "iop") || !validWorkloadFederationAudience(enrollment.GetAudience()) ||
		expires.CheckValid() != nil || !registrationversion.Valid(expires.AsTime()) ||
		!expires.AsTime().After(time.Now()) || !expires.AsTime().After(receipt.GetCommittedAt().AsTime()) {
		return nil, invalid
	}
	return enrollment, nil
}

// readEnrollmentResource retries only a complete, explicitly retryable
// dependency response to a GET. Recheck the same actor on every exchange.
// All attempts share the original read budget. Never replay a grant write.
func (c *Client) readEnrollmentResource(ctx context.Context, path string, query url.Values, subject string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	delays := [...]time.Duration{200 * time.Millisecond, 600 * time.Millisecond}
	for attempt := 0; ; attempt++ {
		raw, meta, err := c.doRequest(ctx, http.MethodGet, path, query, nil, "", nil, subject)
		var remote *APIError
		if err == nil || attempt == len(delays) || meta.HTTPStatus != http.StatusServiceUnavailable ||
			!errors.As(err, &remote) || remote.Reason != "DEPENDENCY_UNAVAILABLE" ||
			!remote.Retryable || remote.NextAction != "retry_same_request" {
			return raw, err
		}
		wait := max(delays[attempt], meta.RetryAfter)
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= wait {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, transportError(ctx.Err(), false)
		case <-time.After(wait):
		}
	}
}

func parseWorkloadEnrollmentReceipt(op *operation.Operation) (*ioriv1.WorkloadEnrollmentReceipt, error) {
	invalid := protocolError("invalid Iori workload enrollment receipt")
	response := op.GetResponse()
	if !validOperationEnvelope(op) || op.GetPrincipalType() != "user" || !kanameID.MatchString(op.GetPrincipalId()) ||
		op.GetCreatedBy() != op.GetPrincipalId() || response.GetTypeUrl() != workloadEnrollmentReceiptType {
		return nil, invalid
	}
	receipt := new(ioriv1.WorkloadEnrollmentReceipt)
	if response.UnmarshalTo(receipt) != nil || receipt.GetCommittedAt().CheckValid() != nil || receipt.GetResult() != "enrolled" {
		return nil, invalid
	}
	at := receipt.GetCommittedAt().AsTime()
	address := receipt.GetApplication()
	if !at.Equal(op.GetCreatedAt().AsTime()) || !at.Equal(op.GetModifiedAt().AsTime()) ||
		!ids.IsValid(address.GetAccountId(), "acc") || !kanameID.MatchString(address.GetProjectId()) ||
		!applicationID.MatchString(address.GetApplicationId()) {
		return nil, invalid
	}
	return receipt, nil
}
