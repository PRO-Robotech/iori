// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package cliportal

import (
	"context"
	"errors"
	"time"

	appmetrics "github.com/PRO-Robotech/iori/internal/appmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/cliportal/portalroute"
	dbmetrics "github.com/PRO-Robotech/iori/internal/cnpgmetrics/contract"
	"github.com/PRO-Robotech/iori/internal/dborderstatus"
	"github.com/PRO-Robotech/iori/internal/ioriclient"
	workload "github.com/PRO-Robotech/iori/internal/workloadusage/contract"
)

const consoleStatisticsWindow = 15 * time.Minute

var (
	errStatisticsScope           = errors.New("invalid browser statistics scope")
	errStatisticsRevision        = errors.New("database observation is older than the current catalog revision")
	errBrowserDatabaseRestricted = errors.New("database orders require access to the current environment spec")
)

type resourcesDisplay struct {
	Revision    int64                      `json:"revision,string"`
	EvaluatedAt time.Time                  `json:"evaluatedAt"`
	Components  []componentResourceDisplay `json:"components"`
}

type componentResourceDisplay struct {
	ID         string                 `json:"componentId"`
	Kind       string                 `json:"kind"`
	State      string                 `json:"state"`
	Status     string                 `json:"usageStatus"`
	ObservedAt *time.Time             `json:"observedAt,omitempty"`
	Usage      *resourceMeasurement   `json:"usage,omitempty"`
	Network    *workload.NetworkUsage `json:"networkUsage,omitempty"`
	BlockIO    *workload.BlockIOUsage `json:"blockIoUsage,omitempty"`
}

type resourceMeasurement struct {
	CPUMillicores         float64   `json:"cpuMillicores"`
	MemoryWorkingSetBytes uint64    `json:"memoryWorkingSetBytes,string"`
	PodCount              int       `json:"podCount"`
	SampledFrom           time.Time `json:"sampledFrom"`
	SampledThrough        time.Time `json:"sampledThrough"`
}

type httpMetricsDisplay struct {
	appmetrics.Query
	Unit           string                `json:"unit"`
	Samples        []appmetrics.Sample   `json:"samples"`
	CoverageStatus string                `json:"coverageStatus"`
	Coverage       []appmetrics.Interval `json:"coverage"`
}

type databaseOrderDisplay struct {
	RequestID string `json:"requestId"`
	Class     string `json:"class"`
}

type databaseCatalogDisplay struct {
	Revision int64                  `json:"revision,string"`
	Orders   []databaseOrderDisplay `json:"orders"`
}

type databaseStatusDisplay struct {
	databaseOrderDisplay
	Revision       int64      `json:"revision,string"`
	Phase          string     `json:"phase"`
	Reason         string     `json:"reason"`
	NextAction     string     `json:"nextAction"`
	EvaluatedAt    time.Time  `json:"evaluatedAt"`
	ObservedAt     *time.Time `json:"observedAt,omitempty"`
	FreshUntil     *time.Time `json:"freshUntil,omitempty"`
	FreshForMillis int64      `json:"freshForMillis,omitempty"`
}

type databaseMetricDisplay struct {
	Metric  string             `json:"metric"`
	Unit    string             `json:"unit"`
	Samples []dbmetrics.Sample `json:"samples"`
}

type databaseMetricsDisplay struct {
	Revision int64 `json:"revision,string"`
	dbmetrics.PublicWindow
	Series []databaseMetricDisplay `json:"series"`
}

func (h *Handler) statistics(ctx context.Context, route portalroute.Route, now time.Time) (any, ioriclient.ResponseMeta, error) {
	switch route.Scope {
	case "resources":
		snapshot, meta, err := h.revisions.ReadWorkloadUsageWithIO(ctx, route.ID)
		if err != nil {
			return nil, meta, err
		}
		return projectResources(snapshot), meta, nil
	case "metrics":
		series, meta, err := h.revisions.ReadApplicationMetrics(ctx, route.ID, appmetrics.Query{
			Metric: route.Metric, Start: now.Add(-consoleStatisticsWindow).Unix(), End: now.Unix(), Step: 60,
		})
		if err != nil {
			return nil, meta, err
		}
		return projectHTTPMetrics(series), meta, nil
	case "database-status", "database-metrics":
		return h.databaseStatistics(ctx, route, now)
	default:
		return nil, ioriclient.ResponseMeta{}, errStatisticsScope
	}
}

func projectResources(snapshot workload.Snapshot) resourcesDisplay {
	view := resourcesDisplay{
		Revision: snapshot.Revision, EvaluatedAt: snapshot.EvaluatedAt,
		Components: make([]componentResourceDisplay, 0, len(snapshot.Components)),
	}
	for _, component := range snapshot.Components {
		row := componentResourceDisplay{
			ID: component.ID, Kind: component.Kind, State: component.State, Status: component.Status,
			ObservedAt: component.ObservedAt, Network: component.Network, BlockIO: component.BlockIO,
		}
		if usage := component.Usage; usage != nil {
			row.Usage = &resourceMeasurement{
				CPUMillicores: *usage.CPUMillicores, MemoryWorkingSetBytes: *usage.MemoryWorkingSetBytes,
				PodCount: usage.PodCount, SampledFrom: usage.SampledFrom, SampledThrough: usage.SampledThrough,
			}
		}
		view.Components = append(view.Components, row)
	}
	return view
}

func projectHTTPMetrics(series appmetrics.Series) httpMetricsDisplay {
	view := httpMetricsDisplay{
		Query: series.Query, Unit: "requests/s", Samples: series.Samples,
		CoverageStatus: "unknown", Coverage: series.Coverage,
	}
	switch {
	case len(series.Coverage) == 0:
		view.Coverage = []appmetrics.Interval{}
	case len(series.Coverage) == 1 && series.Coverage[0].Start == series.Start && series.Coverage[0].End == series.End:
		view.CoverageStatus = "complete"
	default:
		view.CoverageStatus = "partial"
	}
	return view
}

func (h *Handler) databaseStatistics(ctx context.Context, route portalroute.Route, now time.Time) (any, ioriclient.ResponseMeta, error) {
	started := time.Now()
	if route.Database == "" && route.Scope == "database-metrics" {
		return nil, ioriclient.ResponseMeta{}, errStatisticsScope
	}
	env, meta, err := h.revisions.GetEnvironmentForDisplay(ctx, route.ID)
	if err != nil {
		return nil, meta, err
	}
	if env.GetSpecState() == "restricted" {
		return nil, meta, errBrowserDatabaseRestricted
	}
	revision := env.GetCurrent().GetRevision()
	if route.Database == "" {
		orders, err := ioriclient.DatabaseOrderCatalog(env)
		if err != nil {
			return nil, meta, err
		}
		view := databaseCatalogDisplay{Revision: revision, Orders: make([]databaseOrderDisplay, 0, len(orders))}
		for _, order := range orders {
			view.Orders = append(view.Orders, databaseOrderDisplay{RequestID: order.RequestID, Class: order.Class})
		}
		return view, meta, nil
	}
	order, err := ioriclient.SelectedDatabaseOrder(env, route.ID, route.Database)
	if err != nil {
		return nil, meta, err
	}
	if route.Scope == "database-status" {
		status, meta, err := h.revisions.GetDatabaseOrderStatus(ctx, route.ID, order.RequestID, order.SourceID)
		if err != nil {
			return nil, meta, err
		}
		if status.Revision < revision {
			return nil, meta, errStatisticsRevision
		}
		return projectDatabaseStatus(status, now, time.Since(started)), meta, nil
	}

	window := dbmetrics.PublicWindow{Start: now.Add(-consoleStatisticsWindow).Unix(), End: now.Unix()}
	metrics, meta, err := h.revisions.ReadDatabaseMetrics(ctx, route.ID, order.RequestID, order.SourceID, window)
	if err != nil {
		return nil, meta, err
	}
	if metrics.Revision < revision {
		return nil, meta, errStatisticsRevision
	}
	view := databaseMetricsDisplay{
		Revision: metrics.Revision, PublicWindow: window, Series: make([]databaseMetricDisplay, 0, len(metrics.Series)),
	}
	for _, series := range metrics.Series {
		view.Series = append(view.Series, databaseMetricDisplay{
			Metric: series.Metric, Unit: databaseMetricUnit(series.Metric), Samples: series.Samples,
		})
	}
	return view, meta, nil
}

func projectDatabaseStatus(status dborderstatus.Status, now time.Time, elapsed time.Duration) databaseStatusDisplay {
	view := databaseStatusDisplay{
		databaseOrderDisplay: databaseOrderDisplay{RequestID: status.RequestID, Class: status.Class},
		Revision:             status.Revision, Phase: status.Phase, Reason: status.Reason,
		NextAction: status.NextAction, EvaluatedAt: status.EvaluatedAt,
	}
	if status.FreshUntil == nil {
		return view
	}
	// Bound the freshness by the local clock and by the upstream's remaining
	// lease, conservatively subtracting the full exchange from both.
	deadlineBudget := min(status.FreshUntil.Sub(now), status.FreshUntil.Sub(status.EvaluatedAt))
	if deadlineBudget <= elapsed || deadlineBudget-elapsed < time.Millisecond {
		view.Reason = dborderstatus.OwnerObservationStale
		view.Phase, view.NextAction = dborderstatus.Condition(view.Reason)
		return view
	}
	view.ObservedAt, view.FreshUntil = status.ObservedAt, status.FreshUntil
	view.FreshForMillis = (deadlineBudget - elapsed).Milliseconds()
	return view
}

func databaseMetricUnit(metric string) string {
	switch metric {
	case dbmetrics.DatabaseSizeBytes, dbmetrics.TemporaryBytes:
		return "bytes"
	case dbmetrics.TransactionsCommitted, dbmetrics.TransactionsRolledBack:
		return "transactions"
	case dbmetrics.BlocksHit, dbmetrics.BlocksRead:
		return "blocks"
	case dbmetrics.Deadlocks:
		return "deadlocks"
	default:
		return ""
	}
}
