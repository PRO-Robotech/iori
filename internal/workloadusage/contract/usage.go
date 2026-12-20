// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

// Package contract defines the public, scoped snapshot of workload usage.
package contract

import (
	"math"
	"regexp"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

const (
	MaxComponents = 32
	Freshness     = 120 * time.Second
	IOPreference  = "include=io"

	Available       = "available"
	Unassigned      = "unassigned"
	AwaitingOwner   = "awaiting_ownership"
	OwnerChanged    = "ownership_changed"
	NoSamples       = "samples_missing"
	SourceOffline   = "source_unavailable"
	SourceDisabled  = "source_not_configured"
	Suspended       = "suspended"
	UnsupportedKind = "unsupported_kind"
	NotReported     = "not_reported"
)

type Address struct {
	AccountID     string `json:"accountId"`
	ProjectID     string `json:"projectId"`
	ApplicationID string `json:"applicationId"`
	EnvironmentID string `json:"environmentId"`
}

// Cohort is private. Only the owner-verified current status reporter produces it.
type Cohort struct {
	ComponentID string   `json:"componentId"`
	ClusterID   string   `json:"clusterId"`
	PodUIDs     []string `json:"podUids"`
}

var podUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func ValidPodUID(uid string) bool { return podUID.MatchString(uid) }

func (c Cohort) Valid() bool {
	if !jwsv1.ValidID(c.ComponentID) || !jwsv1.ValidID(c.ClusterID) || len(c.PodUIDs) < 1 || len(c.PodUIDs) > 50 {
		return false
	}
	var previous string
	for _, uid := range c.PodUIDs {
		if uid <= previous || !ValidPodUID(uid) {
			return false
		}
		previous = uid
	}
	return true
}

type Snapshot struct {
	Address     Address     `json:"address"`
	Revision    int64       `json:"revision,string"`
	EvaluatedAt time.Time   `json:"evaluatedAt"`
	Components  []Component `json:"components"`
}

type Component struct {
	ID         string        `json:"componentId"`
	Kind       string        `json:"kind"`
	State      string        `json:"state"`
	Status     string        `json:"usageStatus"`
	ObservedAt *time.Time    `json:"observedAt,omitempty"`
	Usage      *Measurement  `json:"usage,omitempty"`
	Network    *NetworkUsage `json:"networkUsage,omitempty"`
	BlockIO    *BlockIOUsage `json:"blockIoUsage,omitempty"`
}

type Measurement struct {
	CPUMillicores         *float64  `json:"cpuMillicores"`
	MemoryWorkingSetBytes *uint64   `json:"memoryWorkingSetBytes"`
	PodCount              int       `json:"podCount"`
	SampledFrom           time.Time `json:"sampledFrom"`
	SampledThrough        time.Time `json:"sampledThrough"`
}

type NetworkUsage struct {
	Status                 string   `json:"status"`
	ReceiveBytesPerSecond  *float64 `json:"receiveBytesPerSecond,omitempty"`
	TransmitBytesPerSecond *float64 `json:"transmitBytesPerSecond,omitempty"`
}

type BlockIOUsage struct {
	Status              string   `json:"status"`
	ReadBytesPerSecond  *float64 `json:"readBytesPerSecond,omitempty"`
	WriteBytesPerSecond *float64 `json:"writeBytesPerSecond,omitempty"`
}

func (s Snapshot) Valid(environmentID string) bool {
	if s.Address.EnvironmentID != environmentID || !jwsv1.ValidEnvironmentID(environmentID) ||
		!jwsv1.ValidApplicationID(s.Address.ApplicationID) || !jwsv1.ValidID(s.Address.ProjectID) || !jwsv1.ValidID(s.Address.AccountID) ||
		s.Revision < 0 || s.EvaluatedAt.IsZero() || s.Components == nil || len(s.Components) > MaxComponents ||
		(s.Revision == 0) != (len(s.Components) == 0) {
		return false
	}
	var previous string
	for _, row := range s.Components {
		if row.ID <= previous || !validComponent(row, s.EvaluatedAt) {
			return false
		}
		previous = row.ID
	}
	return true
}

func validComponent(row Component, at time.Time) bool {
	if !jwsv1.ValidID(row.ID) ||
		!slices.Contains([]string{"worker", "web", "job"}, row.Kind) ||
		!slices.Contains([]string{"unknown", "pending", "ready", "retrying", "failed", "running", "succeeded", "suspended"}, row.State) ||
		(row.ObservedAt != nil && (row.ObservedAt.IsZero() || row.ObservedAt.After(at))) {
		return false
	}
	if row.Network != nil && !validIORate(row.Network.Status, row.Network.ReceiveBytesPerSecond, row.Network.TransmitBytesPerSecond, row) ||
		row.BlockIO != nil && !validIORate(row.BlockIO.Status, row.BlockIO.ReadBytesPerSecond, row.BlockIO.WriteBytesPerSecond, row) {
		return false
	}
	switch row.Status {
	case Available:
		value := row.Usage
		return value != nil && row.Kind != "job" && row.State == "ready" && row.ObservedAt != nil &&
			value.PodCount >= 1 && value.PodCount <= 50 &&
			value.CPUMillicores != nil && *value.CPUMillicores >= 0 && !math.IsInf(*value.CPUMillicores, 0) &&
			value.MemoryWorkingSetBytes != nil &&
			!value.SampledFrom.IsZero() && value.SampledThrough.After(value.SampledFrom) &&
			!value.SampledThrough.After(*row.ObservedAt) && at.Sub(value.SampledThrough) <= Freshness
	case Unassigned, AwaitingOwner, OwnerChanged, NoSamples, SourceOffline, SourceDisabled, Suspended, UnsupportedKind:
		return row.Usage == nil
	default:
		return false
	}
}

func validIORate(status string, first, second *float64, row Component) bool {
	switch status {
	case Available:
		return row.Status == Available && nonnegativeRate(first) && nonnegativeRate(second)
	case NoSamples, SourceOffline, SourceDisabled, NotReported:
		return first == nil && second == nil
	default:
		return false
	}
}

func nonnegativeRate(rate *float64) bool {
	return rate != nil && *rate >= 0 && !math.IsInf(*rate, 0)
}
