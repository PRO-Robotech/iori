// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"cmp"
	"encoding/json"
	"slices"

	"github.com/PRO-Robotech/iori/internal/placementseal"
	"github.com/PRO-Robotech/iori/internal/store"
)

func fixedPlacementBindings(profiles map[wireAddress]*fixedPlacement) ([]placementseal.Binding, error) {
	bindings := make([]placementseal.Binding, 0, len(profiles))
	for _, profile := range profiles {
		topology, err := placementSealBinding(profile.address, "topology", nil, profile.sealedTopology())
		if err != nil {
			return nil, err
		}
		bindings = append(bindings, topology)
		for scope, target := range profile.retiredRoutes {
			binding, err := placementSealBinding(profile.address, "route-retirement-scope", scope, target)
			if err != nil {
				return nil, err
			}
			bindings = append(bindings, binding)
		}
		// Покрытие эпизода общее для всех областей чтения. Для каждой области
		// отдельно закрепляется идентификатор снимка.
		for episode, coverage := range profile.retiredCoverage {
			binding, err := placementSealBinding(profile.address, "retirement-coverage", episode, coverage)
			if err != nil {
				return nil, err
			}
			bindings = append(bindings, binding)
		}
		for scope, snapshot := range profile.retired {
			binding, err := placementSealBinding(profile.address, "retirement-snapshot", scope, snapshot)
			if err != nil {
				return nil, err
			}
			bindings = append(bindings, binding)
		}
	}
	slices.SortFunc(bindings, func(a, b placementseal.Binding) int {
		return cmp.Compare(a.Key, b.Key)
	})
	return bindings, nil
}

type fixedPlacementTopology struct {
	Targets          []store.FenceTarget   `json:"targets"`
	WorkloadTargetID string                `json:"workloadTargetId"`
	JobTargetID      string                `json:"jobTargetId"`
	Routes           []FixedPlacementRoute `json:"routes"`
}

func (p *fixedPlacement) sealedTopology() fixedPlacementTopology {
	routes := make([]FixedPlacementRoute, 0, len(p.routes))
	for ref, target := range p.routes {
		routes = append(routes, FixedPlacementRoute{RouteID: ref.ID, RouteVersion: ref.Version, TargetID: target.TargetID})
	}
	slices.SortFunc(routes, func(a, b FixedPlacementRoute) int {
		return cmp.Or(cmp.Compare(a.RouteID, b.RouteID), cmp.Compare(a.RouteVersion, b.RouteVersion))
	})
	return fixedPlacementTopology{
		Targets: p.targets, WorkloadTargetID: p.workloadTarget.TargetID, JobTargetID: p.jobTarget.TargetID, Routes: routes,
	}
}

func placementSealBinding(address wireAddress, kind string, keyFacts, valueFacts any) (placementseal.Binding, error) {
	key, err := placementSealHash(address, "key/"+kind, keyFacts)
	if err != nil {
		return placementseal.Binding{}, err
	}
	digest, err := placementSealHash(address, "value/"+kind, valueFacts)
	if err != nil {
		return placementseal.Binding{}, err
	}
	return placementseal.Binding{Address: store.Address(address), Key: key, Digest: digest}, nil
}

func placementSealHash(address wireAddress, domain string, fact any) (string, error) {
	packet := struct {
		Domain  string      `json:"domain"`
		Address wireAddress `json:"address"`
		Fact    any         `json:"fact"`
	}{Domain: "iori/fixed-placement/v1/" + domain, Address: address, Fact: fact}
	raw, err := json.Marshal(packet)
	if err != nil {
		return "", err
	}
	return jcsDigest(raw)
}
