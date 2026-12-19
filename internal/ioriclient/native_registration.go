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
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	"github.com/PRO-Robotech/iori/internal/registrationversion"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const (
	childRegistrationPath     = "/iam/v1/childRegistrations:register"
	maxChildRegistrationReply = 4 << 10
	registrationReceiptType   = "type.googleapis.com/kacho.cloud.iori.v1.RegistrationReceipt"
)

// NativeRegistrationWrite binds both endpoints to one definite reservation.
type NativeRegistrationWrite struct {
	target      *ioriv1.RegistrationAddress
	confirmPath string
	child       *iamv1.RegisterChildRequest
}

// PrepareNativeRegistration selects an Application or Environment from its
// complete reservation address. An Application reservation includes its first Environment.
func PrepareNativeRegistration(address *ioriv1.EnvironmentAddress, application bool) (NativeRegistrationWrite, error) {
	if !completeAddress(address) {
		return NativeRegistrationWrite{}, inputError("invalid Iori registration reservation address")
	}
	projectID, appID, envID := address.GetProjectId(), address.GetApplicationId(), address.GetEnvironmentId()
	write := NativeRegistrationWrite{
		target: &ioriv1.RegistrationAddress{
			AccountId: address.GetAccountId(), ProjectId: projectID, ApplicationId: appID,
		},
	}
	if application {
		write.confirmPath = applicationListPath + "/" + appID + ":confirmRegistration"
		write.child = &iamv1.RegisterChildRequest{
			ResourceType: "iori.application", ResourceId: appID, ParentId: projectID, ProjectId: projectID,
		}
	} else {
		write.target.EnvironmentId = &envID
		write.confirmPath = environmentsPath + envID + ":confirmRegistration"
		write.child = &iamv1.RegisterChildRequest{
			ResourceType: "iori.environment", ResourceId: envID, ParentId: appID, ProjectId: projectID,
		}
	}
	return write, nil
}

// ChildRegistrationConfig binds the public Kaname origin, its CA and a provider
// of already verified human credentials for that surface.
type ChildRegistrationConfig struct {
	GrantAccounts ProjectGrantAccounts
	Origin        string
	CAFile        string
	Credentials   CredentialProvider
}

// ChildRegistrationClient uses the public Kaname registration and enrollment endpoints.
type ChildRegistrationClient struct {
	grantAccounts ProjectGrantAccounts
	origin        url.URL
	transport     *http.Transport
	credentials   CredentialProvider
}

func NewChildRegistrationClient(config ChildRegistrationConfig) (*ChildRegistrationClient, error) {
	origin, err := parseOrigin(config.Origin)
	if err != nil || config.Credentials == nil {
		return nil, inputError("Kaname child registration requires a verified HTTPS origin and credential provider")
	}
	transport, err := NewSingleExchangeTransport(config.CAFile)
	if err != nil {
		return nil, err
	}
	return &ChildRegistrationClient{
		origin: origin, transport: transport, credentials: config.Credentials, grantAccounts: config.GrantAccounts,
	}, nil
}

func (c *ChildRegistrationClient) CloseIdleConnections() { c.transport.CloseIdleConnections() }

// RegisterChild submits the immutable coordinates and returns the precise version
// assigned by Kaname. Repeating the request delegates replay decisions to Kaname.
func (c *ChildRegistrationClient) RegisterChild(ctx context.Context, write NativeRegistrationWrite, expectedSubjectID string) (time.Time, ResponseMeta, error) {
	if write.confirmPath == "" || write.child == nil {
		return time.Time{}, ResponseMeta{}, inputError("Kaname child registration requires a reservation and user")
	}
	return c.registerNativeChild(ctx, write.child, expectedSubjectID)
}

// RegisterDatabase registers the source returned for an accepted order. The
// provider rechecks the timestamp, all ancestors and the active IAM grant.
func (c *ChildRegistrationClient) RegisterDatabase(ctx context.Context, project, environment, source, subject string) (string, error) {
	if !ids.IsValid(project, "prj") || !environmentID.MatchString(environment) || !databaseidentity.ValidSourceID(source) {
		return "", inputError("invalid PostgreSQL registration target")
	}
	stamp, _, err := c.registerNativeChild(ctx, &iamv1.RegisterChildRequest{ResourceType: "iori.database", ResourceId: source,
		ParentId: environment, ProjectId: project}, subject)
	if err != nil {
		return "", err
	}
	version := databaseidentity.RegisteredVersion(stamp)
	if version == "" {
		return "", ambiguousMutation()
	}
	return version, nil
}

func (c *ChildRegistrationClient) registerNativeChild(ctx context.Context, child *iamv1.RegisterChildRequest, expectedSubjectID string) (time.Time, ResponseMeta, error) {
	if !registrationUser(expectedSubjectID) {
		return time.Time{}, ResponseMeta{}, inputError("Kaname child registration requires a reservation and user")
	}
	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, err := c.nativeKanameCredential(ctx, expectedSubjectID)
	if err != nil {
		return time.Time{}, ResponseMeta{}, err
	}
	body, err := protojson.Marshal(child)
	if err != nil {
		return time.Time{}, ResponseMeta{}, inputError("cannot encode Kaname child registration")
	}
	endpoint := c.origin
	endpoint.Path = childRegistrationPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), bytes.NewReader(body))
	if err != nil {
		return time.Time{}, ResponseMeta{}, inputError("cannot build Kaname child registration request")
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Authorization", "Bearer "+credential.Bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	response, err := c.transport.RoundTrip(req)
	if err != nil {
		return time.Time{}, ResponseMeta{Failure: ResponseTransportFailure}, transportError(err, true)
	}
	defer response.Body.Close()
	meta := responseMetadata(response.Header, response.StatusCode)
	if response.StatusCode != http.StatusOK {
		return time.Time{}, meta, childRegistrationStatusError(response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxChildRegistrationReply+1))
	if err != nil {
		meta.Failure = ResponseBodyFailure
		return time.Time{}, meta, transportError(err, true)
	}
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	var reply iamv1.RegisterChildResponse
	if len(raw) > maxChildRegistrationReply || mediaErr != nil || mediaType != "application/json" ||
		wireJSON.Unmarshal(raw, &reply) != nil ||
		reply.GetVersion().CheckValid() != nil || !registrationversion.Valid(reply.GetVersion().AsTime()) {
		return time.Time{}, meta, ambiguousMutation()
	}
	return reply.GetVersion().AsTime().UTC(), meta, nil
}

func childRegistrationStatusError(status int) error {
	switch status {
	case http.StatusBadRequest:
		return inputError("Kaname rejected the child registration request")
	case http.StatusUnauthorized:
		return &requestError{message: "Kaname rejected the registration credential", code: 3}
	case http.StatusForbidden:
		return &requestError{message: "Kaname denied child registration", code: 4}
	case http.StatusNotFound:
		return &requestError{message: "Kaname child registration endpoint is unavailable", code: 5}
	case http.StatusConflict:
		return &requestError{message: "Kaname child registration conflicted", code: 6}
	case http.StatusTooManyRequests:
		return &requestError{message: "Kaname limited child registration requests", code: 10}
	default:
		return ambiguousMutation()
	}
}

// ConfirmRegistration submits the exact version and stable idempotency key to Iori.
func (c *Client) ConfirmRegistration(ctx context.Context, write NativeRegistrationWrite, version time.Time, key, expectedSubjectID string) (*operation.Operation, ResponseMeta, error) {
	if write.confirmPath == "" || !registrationversion.Valid(version) || !idempotency.MatchString(key) || !registrationUser(expectedSubjectID) {
		return nil, ResponseMeta{}, inputError("invalid Iori native registration confirmation")
	}
	body, err := protojson.Marshal(&ioriv1.ConfirmRegistrationInput{
		KanameSourceVersion: timestamppb.New(version),
	})
	if err != nil {
		return nil, ResponseMeta{}, inputError("cannot encode Iori native registration confirmation")
	}
	raw, meta, err := c.doRequest(ctx, http.MethodPost, write.confirmPath, nil, body, key, nil, expectedSubjectID)
	if err != nil {
		return nil, meta, err
	}
	op, err := readOperation(raw)
	if err != nil {
		return nil, meta, ambiguousMutation()
	}
	if _, err := write.DecodeReceipt(op, expectedSubjectID); err != nil {
		return nil, meta, ambiguousMutation()
	}
	op.Description = "Confirm resource registration"
	return op, meta, nil
}

// DecodeReceipt verifies a successful confirmation by the expected user and
// for the exact reserved Application or Environment.
func (w NativeRegistrationWrite) DecodeReceipt(op *operation.Operation, expectedSubjectID string) (*ioriv1.RegistrationReceipt, error) {
	receipt, err := parseRegistrationReceipt(op)
	if err != nil {
		return nil, err
	}
	if !registrationUser(expectedSubjectID) || op.GetPrincipalType() != "user" ||
		expectedSubjectID != "user:"+op.GetPrincipalId() {
		return nil, protocolError("invalid Iori registration confirmation actor")
	}
	address := receipt.GetAddress()
	if w.target == nil || address.GetAccountId() != w.target.GetAccountId() ||
		address.GetProjectId() != w.target.GetProjectId() || address.GetApplicationId() != w.target.GetApplicationId() ||
		address.GetEnvironmentId() != w.target.GetEnvironmentId() {
		return nil, protocolError("Iori registration confirmation belongs to a different reservation")
	}
	return receipt, nil
}

func registrationUser(subject string) bool {
	id, user := strings.CutPrefix(subject, "user:")
	return user && kanameID.MatchString(id)
}

func parseRegistrationReceipt(op *operation.Operation) (*ioriv1.RegistrationReceipt, error) {
	invalid := protocolError("invalid Iori registration confirmation receipt")
	if !validOperationEnvelope(op) || op.GetResponse().GetTypeUrl() != registrationReceiptType ||
		!kanameID.MatchString(op.GetPrincipalId()) || op.GetCreatedBy() != op.GetPrincipalId() ||
		(op.GetPrincipalType() != "user" && op.GetPrincipalType() != "service_account") {
		return nil, invalid
	}
	receipt := new(ioriv1.RegistrationReceipt)
	if op.GetResponse().UnmarshalTo(receipt) != nil || receipt.GetCommittedAt().CheckValid() != nil ||
		(receipt.GetResult() != "confirmed" && receipt.GetResult() != "already_confirmed") {
		return nil, invalid
	}
	address := receipt.GetAddress()
	at := receipt.GetCommittedAt().AsTime()
	if !at.Equal(op.GetCreatedAt().AsTime()) || !at.Equal(op.GetModifiedAt().AsTime()) ||
		!kanameID.MatchString(address.GetAccountId()) || !kanameID.MatchString(address.GetProjectId()) ||
		!applicationID.MatchString(address.GetApplicationId()) ||
		(address.EnvironmentId != nil && !environmentID.MatchString(address.GetEnvironmentId())) {
		return nil, invalid
	}
	return receipt, nil
}
