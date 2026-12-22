// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package appmetrics

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PRO-Robotech/iori/internal/metricsgrant"
	"github.com/PRO-Robotech/iori/internal/observabilityhttp"
	registry "github.com/PRO-Robotech/iori/internal/observationregistry/contract"
	"github.com/PRO-Robotech/iori/internal/store"
)

const maxRouteWindows = 64

var routeBindingDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RouteWindow binds a verified route digest to a half-open interval of Unix seconds.
type RouteWindow struct {
	Digest string
	Start  int64
	End    int64
}

// ReadBound queries Envoy statistics for a trusted tenant and verified route windows.
// The caller must establish ownership for every window in the supplied scope.
func (c *Client) ReadBound(ctx context.Context, address store.Address, query Query, tenant registry.Tenant, windows []RouteWindow) ([]Sample, error) {
	if c == nil || c.transport == nil || c.victoria == nil || c.victoria.resolve != nil || ctx == nil || ctx.Err() != nil ||
		!validVictoriaLogsAddress(address) {
		return nil, ErrUnavailable
	}
	now := time.Now()
	if _, verified := metricsgrant.VerifiedQueryTime(ctx, address.EnvironmentID, query, now); !verified &&
		!observabilityhttp.ValidReadWindow(now, query.End, query.Valid) {
		return nil, ErrUnavailable
	}
	ordered, ok := orderedRouteWindows(query, windows)
	if !ok {
		return nil, ErrUnavailable
	}
	return c.queryVictoriaLogs(ctx, address, query, tenant, ordered)
}

func orderedRouteWindows(query Query, windows []RouteWindow) ([]RouteWindow, bool) {
	if len(windows) == 0 || len(windows) > maxRouteWindows {
		return nil, false
	}
	ordered := slices.Clone(windows)
	for _, window := range ordered {
		if window.Start < query.Start || window.End > query.End || window.Start >= window.End ||
			!routeBindingDigest.MatchString(window.Digest) {
			return nil, false
		}
	}
	slices.SortFunc(ordered, func(a, b RouteWindow) int {
		if a.Digest != b.Digest {
			return cmp.Compare(a.Digest, b.Digest)
		}
		return cmp.Compare(a.Start, b.Start)
	})
	for i, window := range ordered[1:] {
		previous := ordered[i]
		if window.Digest == previous.Digest && window.Start < previous.End {
			return nil, false
		}
	}
	return ordered, true
}

func victoriaLogsRouteFilter(windows []RouteWindow) string {
	filters := make([]string, 0, len(windows))
	for _, window := range windows {
		filters = append(filters, "(route_binding:="+strconv.Quote(window.Digest)+" AND "+victoriaLogsTimeFilter(window.Start, window.End)+")")
	}
	return "(" + strings.Join(filters, " OR ") + ")"
}
