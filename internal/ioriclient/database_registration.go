// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/PRO-Robotech/iori/internal/databaseidentity"
	ioriv1 "github.com/PRO-Robotech/iori/pkg/api/kacho/cloud/iori/v1"
)

const databaseRegistrationReadPath = "/iam/v1/childRegistrations/iori/database/"

// DatabaseRegistrationScope identifies one PostgreSQL registration and its exact
// workload binding. The caller supplies the coordinates from the current Iori view.
type DatabaseRegistrationScope struct {
	Address          *ioriv1.EnvironmentAddress
	SourceID         string
	ServiceAccountID string
	BindingID        string
}

// ReadDatabaseRegistration retrieves the immutable native registration version
// under the same human login used for workload bindings.
func (c *ChildRegistrationClient) ReadDatabaseRegistration(ctx context.Context, scope DatabaseRegistrationScope, subject string) (string, error) {
	address := scope.Address
	user, human := strings.CutPrefix(subject, "user:")
	if !human || !ids.IsValid(user, "usr") || !completeAddress(address) ||
		!ids.IsValid(address.GetAccountId(), "acc") || !ids.IsValid(address.GetProjectId(), "prj") ||
		!databaseidentity.ValidSourceID(scope.SourceID) || !ids.IsValid(scope.ServiceAccountID, "sva") ||
		!ids.IsValid(scope.BindingID, "acb") {
		return "", inputError("invalid coordinates for the exact PostgreSQL registration read")
	}
	query := url.Values{
		"account_id":         {address.GetAccountId()},
		"project_id":         {address.GetProjectId()},
		"application_id":     {address.GetApplicationId()},
		"environment_id":     {address.GetEnvironmentId()},
		"service_account_id": {scope.ServiceAccountID},
		"access_binding_id":  {scope.BindingID},
	}
	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, err := c.nativeKanameCredential(ctx, subject)
	if err != nil {
		return "", err
	}
	endpoint := c.origin
	endpoint.RawQuery = query.Encode()
	raw, meta, err := nativeKanameRequestJSON(ctx, endpoint, c.transport, http.MethodGet,
		databaseRegistrationReadPath+scope.SourceID, nil, credential.Bearer, maxChildRegistrationReply)
	if err != nil {
		switch meta.HTTPStatus {
		case http.StatusNotFound, http.StatusNotImplemented:
			return "", &requestError{message: "Kaname PostgreSQL registration lookup is unavailable for this binding", code: 5}
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return "", &requestError{message: "Kaname could not verify the PostgreSQL registration at this time", code: 10}
		default:
			return "", err
		}
	}
	// The field set mirrors IoriDatabaseRegistrationReceipt in Kaname's REST API.
	// The pinned Kaname SDK predates this recovery endpoint.
	var reply structpb.Struct
	if wireJSON.Unmarshal(raw, &reply) != nil {
		return "", protocolError("invalid Kaname PostgreSQL registration receipt")
	}
	fields := reply.GetFields()
	if len(fields) != 8 || fields["sourceId"].GetStringValue() != scope.SourceID ||
		fields["accountId"].GetStringValue() != address.GetAccountId() ||
		fields["projectId"].GetStringValue() != address.GetProjectId() ||
		fields["applicationId"].GetStringValue() != address.GetApplicationId() ||
		fields["environmentId"].GetStringValue() != address.GetEnvironmentId() ||
		fields["serviceAccountId"].GetStringValue() != scope.ServiceAccountID ||
		fields["accessBindingId"].GetStringValue() != scope.BindingID {
		return "", protocolError("Kaname PostgreSQL registration receipt did not match the exact coordinates")
	}
	rawVersion := fields["version"].GetStringValue()
	var stamp timestamppb.Timestamp
	if !strings.HasSuffix(rawVersion, "Z") || strings.Contains(rawVersion, ",") ||
		wireJSON.Unmarshal([]byte(strconv.Quote(rawVersion)), &stamp) != nil {
		return "", protocolError("Kaname PostgreSQL registration receipt has an invalid timestamp")
	}
	version := databaseidentity.RegisteredVersion(stamp.AsTime())
	if version == "" {
		return "", protocolError("Kaname PostgreSQL registration receipt has an invalid timestamp")
	}
	return version, nil
}
