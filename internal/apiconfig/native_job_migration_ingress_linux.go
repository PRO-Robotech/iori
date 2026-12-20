//go:build linux

// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/PRO-Robotech/iori/internal/dborderowner"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

// NetworkPolicy ingress is additive. Check the entire CNPG namespace for
// another policy that could admit this Job to a database instance on 5432.
func (k *cnpgNetworkKubernetes) confirmMigrationIngress(ctx context.Context,
	wanted cnpgMigrationNetworkIntent,
) (cnpgMigrationNetworkIntent, error) {
	current := wanted
	var isolated, conflict bool
	err := k.visitPolicies(ctx, "", func(raw json.RawMessage) error {
		var item cnpgIngressInspection
		if json.Unmarshal(raw, &item) != nil || !listedNetworkPolicyType(item.APIVersion, item.Kind) ||
			item.Metadata.Name == "" || item.Metadata.Namespace != cnpgNetworkPolicyNamespace {
			return dborderowner.ErrUnavailable
		}
		if item.Metadata.Name == wanted.name() {
			stored, ok := decodeCNPGMigrationNetworkPolicy(raw, k.namespaceUID)
			if !ok || stored.Lease != wanted.Lease || stored.Witness != wanted.Witness {
				return dborderowner.ErrDenied
			}
			current = stored
			return nil
		}
		if item.isolatesCNPGInstances() {
			isolated = true
		}
		if item.couldAdmitMigration(wanted) {
			conflict = true
		}
		return nil
	})
	if err != nil {
		return current, err
	}
	if !isolated || conflict {
		return current, dborderowner.ErrDenied
	}
	return current, nil
}

type cnpgIngressInspection struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name              string     `json:"name"`
		Namespace         string     `json:"namespace"`
		DeletionTimestamp *time.Time `json:"deletionTimestamp"`
	} `json:"metadata"`
	Spec struct {
		PodSelector cnpgIngressLabelSelector `json:"podSelector"`
		PolicyTypes []string                 `json:"policyTypes"`
		Ingress     []cnpgIngressRule        `json:"ingress"`
	} `json:"spec"`
}

type cnpgIngressRule struct {
	From  []cnpgIngressPeer `json:"from"`
	Ports []cnpgIngressPort `json:"ports"`
}

type cnpgIngressPeer struct {
	NamespaceSelector *cnpgIngressLabelSelector `json:"namespaceSelector"`
	PodSelector       *cnpgIngressLabelSelector `json:"podSelector"`
	IPBlock           json.RawMessage           `json:"ipBlock"`
}

type cnpgIngressPort struct {
	Port     json.RawMessage `json:"port"`
	Protocol string          `json:"protocol"`
	EndPort  int             `json:"endPort"`
}

type cnpgIngressLabelSelector struct {
	MatchLabels      map[string]string `json:"matchLabels"`
	MatchExpressions []struct {
		Key      string   `json:"key"`
		Operator string   `json:"operator"`
		Values   []string `json:"values"`
	} `json:"matchExpressions"`
}

type cnpgIngressLabel struct {
	value  string
	absent bool
}

func (p cnpgIngressInspection) isolatesCNPGInstances() bool {
	// A CNPG Pod selected by no ingress policy has open ingress by default.
	selector := p.Spec.PodSelector
	return p.Metadata.Name == "iori-cnpg-instances" && p.Metadata.DeletionTimestamp == nil && slices.Contains(p.Spec.PolicyTypes, "Ingress") &&
		len(selector.MatchLabels) == 1 && selector.MatchLabels["cnpg.io/podRole"] == "instance" && len(selector.MatchExpressions) == 0
}

func (p cnpgIngressInspection) couldAdmitMigration(intent cnpgMigrationNetworkIntent) bool {
	if len(p.Spec.PolicyTypes) != 0 && !slices.Contains(p.Spec.PolicyTypes, "Ingress") {
		return false
	}
	if !p.Spec.PodSelector.couldSelect(map[string]cnpgIngressLabel{"cnpg.io/podRole": {value: "instance"}}) {
		return false
	}
	job := intent.Lease.Job.Address
	namespace := map[string]cnpgIngressLabel{"kubernetes.io/metadata.name": {value: job.AccountID}}
	pod := map[string]cnpgIngressLabel{
		assignmentWorkloadEnvironmentLabel:    {value: job.EnvironmentID},
		cnpgMigrationJobUIDLabel:              {value: intent.Lease.Key.JobUID},
		"controller-uid":                      {value: intent.Lease.Key.JobUID},
		workloaddelivery.DatabaseNetworkLabel: {absent: true},
	}
	for _, rule := range p.Spec.Ingress {
		if len(rule.Ports) > 0 && !slices.ContainsFunc(rule.Ports, cnpgIngressPort.couldAllowSQL) {
			continue
		}
		if len(rule.From) == 0 || slices.ContainsFunc(rule.From, func(peer cnpgIngressPeer) bool {
			return peer.couldSelect(namespace, pod)
		}) {
			return true
		}
	}
	return false
}

func (p cnpgIngressPort) couldAllowSQL() bool {
	if p.Protocol != "" && p.Protocol != "TCP" {
		return false
	}
	var port int
	// An omitted or named port can resolve to the PostgreSQL listener.
	if len(p.Port) == 0 || json.Unmarshal(p.Port, &port) != nil || port == 0 {
		return true
	}
	return port <= 5432 && 5432 <= max(port, p.EndPort)
}

func (p cnpgIngressPeer) couldSelect(namespace, pod map[string]cnpgIngressLabel) bool {
	if len(p.IPBlock) != 0 {
		return true
	}
	if p.NamespaceSelector == nil {
		// A pod-only peer stays in the policy's namespace.
		return p.PodSelector == nil
	}
	return p.NamespaceSelector.couldSelect(namespace) && (p.PodSelector == nil || p.PodSelector.couldSelect(pod))
}

func (s cnpgIngressLabelSelector) couldSelect(labels map[string]cnpgIngressLabel) bool {
	for key, expected := range s.MatchLabels {
		if known, ok := labels[key]; ok && (known.absent || known.value != expected) {
			return false
		}
	}
	for _, expression := range s.MatchExpressions {
		known, ok := labels[expression.Key]
		if !ok {
			continue
		}
		switch expression.Operator {
		case "In":
			if known.absent || !slices.Contains(expression.Values, known.value) {
				return false
			}
		case "NotIn":
			if !known.absent && slices.Contains(expression.Values, known.value) {
				return false
			}
		case "Exists":
			if known.absent {
				return false
			}
		case "DoesNotExist":
			if !known.absent {
				return false
			}
		}
	}
	return true
}
