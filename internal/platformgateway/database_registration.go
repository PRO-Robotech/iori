// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package platformgateway

import (
	"io"
	"net/http"
	"net/url"

	"github.com/PRO-Robotech/corelib/ids"
)

// Match has already checked the source ID in the path. These six query
// parameters complete the coordinates that Kaname checks against the caller.
func validDatabaseRegistrationRequest(r *http.Request, query url.Values, headers http.Header) bool {
	if len(query) != 6 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(headers.Values("Content-Encoding")) != 0 {
		return false
	}
	for _, coordinate := range [...]struct{ key, prefix string }{
		{"account_id", "acc"}, {"project_id", "prj"}, {"service_account_id", "sva"}, {"access_binding_id", "acb"},
	} {
		values := query[coordinate.key]
		if len(values) != 1 || !ids.IsValid(values[0], coordinate.prefix) {
			return false
		}
	}
	application, environment := query["application_id"], query["environment_id"]
	if len(application) != 1 || !parentApplication.MatchString(application[0]) ||
		len(environment) != 1 || !parentEnvironment.MatchString(environment[0]) {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	var firstByte [1]byte
	_, err := io.ReadFull(r.Body, firstByte[:])
	return err == io.EOF
}
