// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package ioriclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	iamv1 "github.com/PRO-Robotech/kaname/pkg/api/kaname/cloud/iam/v1"
	"github.com/gowebpki/jcs"
)

// WorkloadGrantLookup identifies one grant made by the current human to
// the enrolled application service account. No generic IAM filters are exposed.
type WorkloadGrantLookup struct {
	Subject string
	Grant   KanameProjectGrant
}

func (s WorkloadGrantLookup) query() (url.Values, bool) {
	user, ok := strings.CutPrefix(s.Subject, "user:")
	if !ok || !ids.IsValid(user, "usr") || !s.Grant.validWorkloadGrant() {
		return nil, false
	}
	target := s.Grant.Targets[0]
	return url.Values{
		"grantedByUserId": {user}, "serviceAccountId": {s.Grant.Subject.GetId()},
		"targetType": {target.GetType()}, "targetId": {target.GetId()},
	}, true
}

// ParseWorkloadGrantLookup requires exactly the parameters emitted by the client.
func ParseWorkloadGrantLookup(projectID, rawQuery string) (WorkloadGrantLookup, bool) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil || len(values) != 4 {
		return WorkloadGrantLookup{}, false
	}
	kind := strings.TrimPrefix(values.Get("targetType"), "iori.")
	s := WorkloadGrantLookup{Subject: "user:" + values.Get("grantedByUserId"),
		Grant: WorkloadProjectGrant(projectID, values.Get("serviceAccountId"), kind, values.Get("targetId"))}
	want, ok := s.query()
	if !ok || rawQuery != want.Encode() {
		return WorkloadGrantLookup{}, false
	}
	return s, true
}

// LiveBinding selects only a visible, unrevoked binding of the original issuer.
func (s WorkloadGrantLookup) LiveBinding(binding *iamv1.AccessBinding) bool {
	id := binding.GetId()
	return ids.IsValid(id, "acb") && binding.GetStatus() != iamv1.AccessBinding_REVOKED &&
		matchingWorkloadGrant(binding, s.Subject, id, s.Grant)
}

// WorkloadGrantMatch deliberately carries no upstream page, grant metadata or actor.
type WorkloadGrantMatch struct {
	BindingID string `json:"bindingId"`
}

// FindWorkloadGrant returns a candidate identity only. The caller must read
// that binding again under the original actor before trusting its current state.
func (c *ChildRegistrationClient) FindWorkloadGrant(ctx context.Context, subject string, grant KanameProjectGrant) (string, error) {
	query, ok := (WorkloadGrantLookup{Subject: subject, Grant: grant}).query()
	if !ok {
		return "", inputError("invalid Iori workload grant selector")
	}
	ctx, cancel := context.WithTimeout(ctx, defaultRequestTimeout)
	defer cancel()
	credential, err := c.nativeKanameCredential(ctx, subject)
	if err != nil {
		return "", err
	}
	path := "/iam/v1/projects/" + grant.ProjectID + "/ioriGrants"
	endpoint := c.origin
	endpoint.RawQuery = query.Encode()
	raw, meta, err := nativeKanameRequestJSONWithOrigin(ctx, endpoint, c.transport, http.MethodGet, path, nil,
		credential.Bearer, c.origin.String(), 1024)
	if err != nil {
		switch meta.HTTPStatus {
		case http.StatusNotFound:
			return "", &requestError{message: "no active or pending workload grant by this user is visible for the selected resource", code: 5}
		case http.StatusConflict:
			return "", &requestError{message: "more than one matching workload grant is visible. Specify the exact --binding ID", code: 6}
		}
		return "", err
	}
	var obj map[string]json.RawMessage
	var id string
	if _, err := jcs.Transform(raw); err != nil || json.Unmarshal(raw, &obj) != nil || len(obj) != 1 ||
		json.Unmarshal(obj["bindingId"], &id) != nil || !ids.IsValid(id, "acb") {
		return "", protocolError("invalid Iori workload grant lookup response")
	}
	return id, nil
}
