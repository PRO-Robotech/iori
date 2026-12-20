// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"encoding/json"
	"net/http"
	"regexp"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
)

const databaseOrderStatusOperation = "DatabaseOrderStatus_Read"

var databaseOrderStatusPath = regexp.MustCompile(`^/iori/v1/environments/([^/:]+)/databaseRequests/([^/:]+)/status$`)

func (e *edge) serveDatabaseOrderStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "database order status takes no query parameters", "fix_input", false))
		return
	}
	target := databaseOrderStatusPath.FindStringSubmatch(r.URL.Path)
	status, err := e.observability.ReadDatabaseOrderStatus(r.Context(), target[1], target[2])
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}
