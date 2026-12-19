// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"bytes"
	"context"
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
	ServiceAccountOperationID                                       string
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
		ServiceAccountOperationId: input.ServiceAccountOperationID,
		KanameOperationId:         input.KanameOperationID, ExpiresAt: timestamppb.New(input.ExpiresAt),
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
		ids.IsValid(input.ServiceAccountOperationID, "iop") && input.ServiceAccountOperationID != input.KanameOperationID &&
		ids.IsValid(input.KanameOperationID, "iop") && registrationversion.Valid(input.ExpiresAt) &&
		(input.ExpectedClientID == "" || (ids.IsValid(input.ExpectedClientID, "soc") && input.ExpectedClientID != input.ClientID))
}

func validWorkloadRead(application *ioriv1.ApplicationAddress, subject string) bool {
	user, human := strings.CutPrefix(subject, "user:")
	return human && ids.IsValid(user, "usr") && ids.IsValid(application.GetAccountId(), "acc") &&
		ids.IsValid(application.GetProjectId(), "prj") && applicationID.MatchString(application.GetApplicationId())
}

// ReadCurrentWorkloadEnrollment recovers the current owner's receipt after an
// attach session ends. Re-read by receipt, so rotation cannot switch the target.
func (c *Client) ReadCurrentWorkloadEnrollment(ctx context.Context, application *ioriv1.ApplicationAddress, subject string) (*ioriv1.WorkloadEnrollment, error) {
	if !validWorkloadRead(application, subject) {
		return nil, inputError("invalid Iori workload enrollment coordinates")
	}
	observed, err := c.readSelectedEnrollment(ctx, application, subject, url.Values{"currentWorkloadEnrollment": {"true"}})
	if err != nil {
		return nil, err
	}
	confirmed, err := c.ReadWorkloadEnrollment(ctx, application, observed.GetOperationId(), subject)
	if err != nil {
		return nil, err
	}
	if !proto.Equal(confirmed, observed) {
		return nil, protocolError("workload enrollment changed during recovery")
	}
	return confirmed, nil
}

// ReadWorkloadEnrollment binds the requested receipt to the live enrollment
// selected by Iori, under the same verified human credential.
func (c *Client) ReadWorkloadEnrollment(ctx context.Context, application *ioriv1.ApplicationAddress,
	operationID, subject string,
) (*ioriv1.WorkloadEnrollment, error) {
	if !validWorkloadRead(application, subject) || !ids.IsValid(operationID, "ior") {
		return nil, inputError("invalid Iori workload enrollment coordinates")
	}
	raw, _, err := c.readWithRetry(ctx, "/operations/"+operationID, nil, readRetryPolicy{enrollmentSubject: subject})
	if err != nil {
		return nil, err
	}
	op, err := readExactOperation(raw, operationID)
	if err != nil {
		return nil, err
	}
	receipt, err := parseWorkloadEnrollmentReceipt(op)
	if err != nil || "user:"+op.GetPrincipalId() != subject || !proto.Equal(receipt.GetApplication(), application) {
		return nil, protocolError("Iori workload enrollment receipt does not match this Application and user")
	}

	query := url.Values{"workloadEnrollmentOperationId": {operationID}}
	enrollment, err := c.readSelectedEnrollment(ctx, application, subject, query)
	if err != nil {
		return nil, err
	}
	if enrollment.GetOperationId() != operationID || !enrollment.GetExpiresAt().AsTime().After(receipt.GetCommittedAt().AsTime()) {
		return nil, protocolError("Iori workload enrollment does not match the requested receipt")
	}
	return enrollment, nil
}

func (c *Client) readSelectedEnrollment(ctx context.Context, application *ioriv1.ApplicationAddress, subject string, query url.Values) (*ioriv1.WorkloadEnrollment, error) {
	raw, _, err := c.readWithRetry(ctx, applicationListPath+"/"+application.GetApplicationId(), query, readRetryPolicy{enrollmentSubject: subject})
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
	if !ids.IsValid(enrollment.GetOperationId(), "ior") || !jwsv1.ValidID(enrollment.GetClusterId()) ||
		!ids.IsValid(enrollment.GetServiceAccountId(), "sva") || !ids.IsValid(enrollment.GetClientId(), "soc") ||
		!ids.IsValid(enrollment.GetServiceAccountOperationId(), "iop") || enrollment.GetServiceAccountOperationId() == enrollment.GetKanameOperationId() ||
		!ids.IsValid(enrollment.GetKanameOperationId(), "iop") || !validWorkloadFederationAudience(enrollment.GetAudience()) ||
		expires.CheckValid() != nil || !registrationversion.Valid(expires.AsTime()) ||
		!expires.AsTime().After(time.Now()) {
		return nil, invalid
	}
	return enrollment, nil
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
