// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package assignmentcontroller

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/rolloutsampler"
	"github.com/PRO-Robotech/iori/internal/routeledger"
	"github.com/PRO-Robotech/iori/internal/store"
)

var errRoutedEnrollment = errors.New("routed bootstrap requires an exact route, two enrolled Deployment slots and a separate sampler")

type RoutedBootstrapSlot struct {
	TargetID      string `json:"targetId"`
	ClusterID     string `json:"clusterId"`
	NamespaceUID  string `json:"namespaceUid"`
	DeploymentUID string `json:"deploymentUid"`
}

func (s RoutedBootstrapSlot) valid() bool {
	return jwsv1.ValidID(s.TargetID) && jwsv1.ValidID(s.ClusterID) &&
		jwsv1.ValidID(s.NamespaceUID) && jwsv1.ValidID(s.DeploymentUID)
}

type RoutedBootstrapSettings struct {
	ComponentID       string                `json:"componentId"`
	RouteTargetID     string                `json:"routeTargetId"`
	RouteID           string                `json:"routeId"`
	RouteVersion      string                `json:"routeVersion"`
	Slots             []RoutedBootstrapSlot `json:"slots"`
	BootstrapTargetID string                `json:"bootstrapTargetId"`
}

type routedSampler interface {
	Sample(context.Context, routeledger.Scope, string, rolloutsampler.Request) (rolloutsampler.Observation, error)
}

// RoutedBootstrap opts one Environment into initial publication of one HTTPS
// pool and optionally prepares later revisions on the inactive slot. The
// separately pinned sampler confirms readiness independently of the route and
// workload control endpoints.
type RoutedBootstrap struct {
	RoutedBootstrapSettings
	Sampler        routedSampler
	SamplerBinding string
	Successor      *RoutedSuccessor
}

// RoutedSuccessor pins the second physical slot's independent native and bound
// observation path. Installing it enables later revisions on either slot.
type RoutedSuccessor struct {
	TargetID       string
	Sampler        routedSampler
	SamplerBinding string
}

type installedRoutedBootstrap struct {
	RoutedBootstrap
	binding          string
	successorBinding string
	route            Owner
	workload         Owner
	workloads        [2]Owner
	scope            routeledger.Scope
	chosen           int
}

func (b installedRoutedBootstrap) slotIndex(targetID string) int {
	return slices.IndexFunc(b.Slots, func(slot RoutedBootstrapSlot) bool { return slot.TargetID == targetID })
}

func (b installedRoutedBootstrap) slotSampler(targetID string) routedSampler {
	if targetID == b.BootstrapTargetID {
		return b.Sampler
	}
	if b.Successor != nil && targetID == b.Successor.TargetID {
		return b.Successor.Sampler
	}
	return nil
}
func (b RoutedBootstrap) installed(enrollment Enrollment) (installedRoutedBootstrap, error) {
	if !componentPattern.MatchString(b.ComponentID) || b.Sampler == nil || !digestPattern.MatchString(b.SamplerBinding) ||
		len(b.Slots) != 2 || !b.Slots[0].valid() || !b.Slots[1].valid() ||
		b.Slots[0].TargetID == b.Slots[1].TargetID || b.Slots[0].DeploymentUID == b.Slots[1].DeploymentUID {
		return installedRoutedBootstrap{}, errRoutedEnrollment
	}
	b.Slots = slices.Clone(b.Slots)
	slices.SortFunc(b.Slots, func(a, b RoutedBootstrapSlot) int { return cmp.Compare(a.TargetID, b.TargetID) })
	chosen := slices.IndexFunc(b.Slots, func(slot RoutedBootstrapSlot) bool { return slot.TargetID == b.BootstrapTargetID })
	routeIndex := ownerIndex(enrollment, "routes", b.RouteTargetID)
	if chosen < 0 || routeIndex < 0 {
		return installedRoutedBootstrap{}, errRoutedEnrollment
	}
	route := enrollment.Owners[routeIndex]
	scope := routeledger.Scope{InstallationID: route.InstallationID, TargetID: b.RouteTargetID,
		RouteID: b.RouteID, RouteVersion: b.RouteVersion, Address: store.Address(enrollment.Address)}
	if !scope.Valid() {
		return installedRoutedBootstrap{}, errRoutedEnrollment
	}
	var workloads [2]Owner
	for i, slot := range b.Slots {
		index := ownerIndex(enrollment, "workloads", slot.TargetID)
		if index < 0 {
			return installedRoutedBootstrap{}, errRoutedEnrollment
		}
		owner := enrollment.Owners[index]
		if owner.InstallationID != route.InstallationID || owner.ControllerID != route.ControllerID || owner.OrdinaryWorkloadComponentID != "" {
			return installedRoutedBootstrap{}, errRoutedEnrollment
		}
		workloads[i] = owner
	}
	if slices.ContainsFunc(enrollment.Owners, func(o Owner) bool {
		return o.OrdinaryWorkloadComponentID == b.ComponentID || o.JobComponentID == b.ComponentID
	}) {
		return installedRoutedBootstrap{}, errRoutedEnrollment
	}
	body, err := json.Marshal(struct {
		Version    int
		Enrollment string
		Sampler    string
		Settings   RoutedBootstrapSettings
	}{routedJournalVersion, enrollment.Binding, b.SamplerBinding, b.RoutedBootstrapSettings})
	if err != nil {
		return installedRoutedBootstrap{}, errRoutedEnrollment
	}
	installed := installedRoutedBootstrap{RoutedBootstrap: b, binding: fmt.Sprintf("sha256:%x", sha256.Sum256(body)),
		route: route, workload: workloads[chosen], workloads: workloads, scope: scope, chosen: chosen}
	if next := b.Successor; next != nil {
		if next.TargetID != b.Slots[1-chosen].TargetID || next.Sampler == nil ||
			!digestPattern.MatchString(next.SamplerBinding) || next.SamplerBinding == b.SamplerBinding {
			return installedRoutedBootstrap{}, errRoutedEnrollment
		}
		binding, err := json.Marshal(struct {
			Bootstrap, TargetID, Sampler string
		}{installed.binding, next.TargetID, next.SamplerBinding})
		if err != nil {
			return installedRoutedBootstrap{}, errRoutedEnrollment
		}
		installed.successorBinding = fmt.Sprintf("sha256:%x", sha256.Sum256(binding))
	}
	return installed, nil
}

func ownerIndex(e Enrollment, kind, targetID string) int {
	return slices.IndexFunc(e.Owners, func(owner Owner) bool {
		return owner.Target == (store.FenceTarget{Kind: kind, TargetID: targetID})
	})
}
