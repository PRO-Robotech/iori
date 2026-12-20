// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apihttp

import (
	"encoding/json"
	"net/http"
	"regexp"

	"google.golang.org/grpc/codes"

	"github.com/PRO-Robotech/iori/internal/apierror"
	"github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

const workloadUsageOperation = "WorkloadUsage_Read"

var workloadUsagePath = regexp.MustCompile(`^/iori/v1/environments/([^/:]+)/resources$`)

func (e *edge) serveWorkloadUsage(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeError(w, apierror.Detail(codes.InvalidArgument, "BAD_REQUEST", "resource usage reads the current environment", "fix_input", false))
		return
	}
	id := workloadUsagePath.FindStringSubmatch(r.URL.Path)[1]
	prefer := r.Header.Values("Prefer")
	includeIO := len(prefer) == 1 && prefer[0] == contract.IOPreference
	view, err := e.observability.ReadWorkloadUsage(r.Context(), id, includeIO)
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Add("Vary", "Prefer")
	if includeIO {
		w.Header().Set("Preference-Applied", contract.IOPreference)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(view)
}
