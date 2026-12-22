// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"net/url"

	"github.com/PRO-Robotech/iori/internal/httpquery"
)

// ParseQuery parses the public application metrics query string. Use Query.Valid
// to check the selected metric and time window.
func ParseQuery(raw string) (Query, bool) {
	if len(raw) > 256 {
		return Query{}, false
	}
	params, err := url.ParseQuery(raw)
	if err != nil || len(params) != 4 || len(params["metric"]) != 1 {
		return Query{}, false
	}
	start, startOK := httpquery.SinglePositiveInt64(params["start"])
	end, endOK := httpquery.SinglePositiveInt64(params["end"])
	step, stepOK := httpquery.SinglePositiveInt64(params["step"])
	if !startOK || !endOK || !stepOK {
		return Query{}, false
	}
	return Query{Metric: params["metric"][0], Start: start, End: end, Step: step}, true
}
