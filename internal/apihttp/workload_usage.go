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

const workloadUsageOperation = "WorkloadUsage_Read"

var workloadUsagePath = regexp.MustCompile(`^/iori/v1/environments/([^/:]+)/resources$`)

func (e *edge) serveWorkloadUsage(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "resource usage reads the current environment", "fix_input", false))
		return
	}
	id := workloadUsagePath.FindStringSubmatch(r.URL.Path)[1]
	view, err := e.observability.ReadWorkloadUsage(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(view)
}
