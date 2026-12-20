// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"math"
	"time"
)

// PublicWindow uses the same Unix seconds as top env. Individual observations
// retain the original millisecond timestamp from VictoriaMetrics.
type PublicWindow struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
}

func (w PublicWindow) Query(now time.Time) (Query, bool) {
	if w.Start <= 0 || w.Start >= w.End || w.End > math.MaxInt64/1000 {
		return Query{}, false
	}
	q := Query{Start: w.Start * 1000, End: w.End * 1000}
	return q, q.Valid(now)
}

// PublicResponse deliberately has no provider labels, credentials, cluster
// names or routing identifiers. Revision is the declaration verified twice.
type PublicResponse struct {
	EnvironmentID string `json:"environmentId"`
	RequestID     string `json:"requestId"`
	SourceID      string `json:"sourceId"`
	Revision      int64  `json:"revision,string"`
	PublicWindow
	Series []Series `json:"series"`
}
