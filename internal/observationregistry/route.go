// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package observationregistry

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/spec"
)

type routeScope struct {
	InstallationID string `json:"installation_id"`
	ClusterID      string `json:"cluster_id"`
	AccountID      string `json:"account_id"`
	ProjectID      string `json:"project_id"`
	ApplicationID  string `json:"application_id"`
	EnvironmentID  string `json:"environment_id"`
	ComponentID    string `json:"component_id"`
}

func (s routeScope) address() kubeobserve.RouteReferenceAddress {
	return kubeobserve.RouteReferenceAddress{
		AccountID: s.AccountID, ProjectID: s.ProjectID, ApplicationID: s.ApplicationID, EnvironmentID: s.EnvironmentID,
	}
}

type routeOwner struct {
	routeScope
	GatewayNamespace string `json:"gateway_namespace"`
	GatewayName      string `json:"gateway_name"`
	RouteNamespace   string `json:"route_namespace"`
	RouteName        string `json:"route_name"`
}

// routeStamp is also a tombstone, independent of the active lookup table.
type routeStamp struct {
	routeOwner
	GatewayUID        string   `json:"gateway_uid"`
	RouteUID          string   `json:"route_uid"`
	GatewayGeneration uint64   `json:"gateway_generation"`
	RouteGeneration   uint64   `json:"route_generation"`
	Revision          revision `json:"revision"`
}

type routeRecord struct {
	routeStamp
	NamespaceUID  string `json:"namespace_uid"`
	DeploymentUID string `json:"deployment_uid"`
}

type revision struct {
	Generation    int64  `json:"generation"`
	Revision      int64  `json:"revision"`
	TargetsDigest string `json:"targets_digest"`
}

func (r revision) valid() bool {
	digest, ok := strings.CutPrefix(r.TargetsDigest, "sha256:")
	return r.Generation > 0 && r.Revision > 0 && ok && validDigest(digest)
}

func (r revision) advances(previous revision) bool {
	// Match the assignment ordering used by the managed HTTPS receipt.
	return (r.Generation > previous.Generation && r.Revision >= previous.Revision) ||
		(r.Generation == previous.Generation && r.Revision > previous.Revision && r.TargetsDigest == previous.TargetsDigest)
}

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validDigest(digest string) bool {
	return digestPattern.MatchString(digest)
}

func validUID(raw string) bool {
	uid, err := uuid.Parse(raw)
	return err == nil && uid != uuid.Nil && uid.String() == raw
}

func recordFor(binding kubeobserve.ManagedHTTPSAccessLogBinding) routeRecord {
	return routeRecord{
		routeStamp: routeStamp{
			routeOwner: routeOwner{
				routeScope: routeScope{
					InstallationID: binding.InstallationID, ClusterID: binding.ClusterID,
					AccountID: binding.Address.AccountID, ProjectID: binding.Address.ProjectID,
					ApplicationID: binding.Address.ApplicationID, EnvironmentID: binding.Address.EnvironmentID,
					ComponentID: binding.ComponentID,
				},
				GatewayNamespace: binding.Gateway.Namespace, GatewayName: binding.Gateway.Name,
				RouteNamespace: binding.HTTPRoute.Namespace, RouteName: binding.HTTPRoute.Name,
			},
			GatewayUID: binding.Gateway.UID, RouteUID: binding.HTTPRoute.UID,
			GatewayGeneration: binding.GatewayGeneration, RouteGeneration: binding.HTTPRouteGeneration,
			Revision: revision(binding.Revision),
		},
		NamespaceUID: binding.NamespaceUID, DeploymentUID: binding.DeploymentUID,
	}
}

func (r routeRecord) binding(digest string) kubeobserve.ManagedHTTPSAccessLogBinding {
	return kubeobserve.ManagedHTTPSAccessLogBinding{
		Digest: digest, InstallationID: r.InstallationID, ClusterID: r.ClusterID, ComponentID: r.ComponentID,
		Address:      r.address(),
		NamespaceUID: r.NamespaceUID, DeploymentUID: r.DeploymentUID,
		Gateway:           kubeobserve.RouteReferenceObject{Namespace: r.GatewayNamespace, Name: r.GatewayName, UID: r.GatewayUID},
		HTTPRoute:         kubeobserve.RouteReferenceObject{Namespace: r.RouteNamespace, Name: r.RouteName, UID: r.RouteUID},
		GatewayGeneration: r.GatewayGeneration, HTTPRouteGeneration: r.RouteGeneration,
		Revision: kubeobserve.ManagedHTTPSRevision(r.Revision),
	}
}

func (r routeRecord) sameLifetime(old routeRecord) bool {
	return r.routeOwner == old.routeOwner && r.GatewayUID == old.GatewayUID && r.RouteUID == old.RouteUID &&
		r.NamespaceUID == old.NamespaceUID && r.DeploymentUID == old.DeploymentUID
}

func (r routeRecord) follows(old routeRecord) bool {
	return (r.Revision == old.Revision || r.Revision.advances(old.Revision)) &&
		r.GatewayGeneration >= old.GatewayGeneration && r.RouteGeneration >= old.RouteGeneration
}

func (r routeStamp) matches(uid string, version kubeobserve.ManagedHTTPSRevision) bool {
	return r.RouteUID == uid && r.Revision == revision(version)
}

func (r routeStamp) valid() bool {
	return jwsv1.ValidID(r.InstallationID) && jwsv1.ValidID(r.ClusterID) &&
		spec.ValidComponentID(r.AccountID) && jwsv1.ValidID(r.ProjectID) &&
		jwsv1.ValidApplicationID(r.ApplicationID) && jwsv1.ValidEnvironmentID(r.EnvironmentID) &&
		spec.ValidComponentID(r.ComponentID) &&
		r.GatewayNamespace == r.AccountID && spec.ValidComponentID(r.GatewayName) &&
		r.RouteNamespace == r.AccountID && spec.ValidComponentID(r.RouteName) &&
		validUID(r.GatewayUID) && validUID(r.RouteUID) && r.GatewayUID != r.RouteUID &&
		r.GatewayGeneration > 0 && r.GatewayGeneration <= math.MaxInt64 &&
		r.RouteGeneration > 0 && r.RouteGeneration <= math.MaxInt64 && r.Revision.valid()
}

func (r routeRecord) valid() bool {
	return r.routeStamp.valid() && validUID(r.NamespaceUID) && validUID(r.DeploymentUID) &&
		r.NamespaceUID != r.DeploymentUID && r.NamespaceUID != r.GatewayUID && r.NamespaceUID != r.RouteUID &&
		r.DeploymentUID != r.GatewayUID && r.DeploymentUID != r.RouteUID
}

type objectName struct {
	kind, namespace, name string
}

type lifetime struct {
	routeStamp
	active bool
}

type routeHistory struct {
	lifetimes map[routeScope][]lifetime
	names     map[objectName]routeScope
	uids      map[string]objectName
	routeUIDs map[string]struct{}
}

func (d document) validateRoutes() error {
	history := routeHistory{
		lifetimes: make(map[routeScope][]lifetime),
		names:     make(map[objectName]routeScope),
		uids:      make(map[string]objectName),
		routeUIDs: make(map[string]struct{}),
	}
	for digest, retired := range d.Revoked {
		if _, active := d.Routes[digest]; active {
			return fmt.Errorf("%w: route digest is both active and revoked", ErrConflict)
		}
		if err := history.add(d, digest, lifetime{routeStamp: retired}); err != nil {
			return err
		}
	}
	namespaces := make(map[string]string)
	for digest, route := range d.Routes {
		if !route.valid() {
			return ErrInvalid
		}
		if err := history.add(d, digest, lifetime{routeStamp: route.routeStamp, active: true}); err != nil {
			return err
		}
		namespace := objectName{kind: "Namespace", name: route.AccountID}
		deployment := objectName{kind: "Deployment", namespace: route.RouteNamespace, name: route.RouteName}
		if (namespaces[route.AccountID] != "" && namespaces[route.AccountID] != route.NamespaceUID) ||
			!history.bindUID(route.NamespaceUID, namespace) || !history.bindUID(route.DeploymentUID, deployment) {
			return fmt.Errorf("%w: active workload object identity changed", ErrConflict)
		}
		namespaces[route.AccountID] = route.NamespaceUID
	}
	for _, observed := range d.MetricRoutes {
		route := observed.Binding
		namespace := objectName{kind: "Namespace", name: route.AccountID}
		deployment := objectName{kind: "Deployment", namespace: route.RouteNamespace, name: route.RouteName}
		if !history.bindUID(route.NamespaceUID, namespace) || !history.bindUID(route.DeploymentUID, deployment) {
			return fmt.Errorf("%w: reused observed workload identity", ErrConflict)
		}
	}
	for _, items := range history.lifetimes {
		if err := validateLifetimeOrder(items); err != nil {
			return err
		}
	}
	return nil
}

func (h routeHistory) add(d document, digest string, item lifetime) error {
	if !validDigest(digest) || !item.routeStamp.valid() {
		return ErrInvalid
	}
	reserved, ok := d.Tenants[tenantKey(item.AccountID, item.ApplicationID)]
	if !ok || reserved.ProjectID != item.ProjectID {
		return fmt.Errorf("%w: missing exact tenant reservation", ErrConflict)
	}
	if _, duplicate := h.routeUIDs[item.RouteUID]; duplicate {
		return fmt.Errorf("%w: reused HTTPRoute UID", ErrConflict)
	}
	gateway := objectName{kind: "Gateway", namespace: item.GatewayNamespace, name: item.GatewayName}
	route := objectName{kind: "HTTPRoute", namespace: item.RouteNamespace, name: item.RouteName}
	if !h.bindName(gateway, item.routeScope) || !h.bindName(route, item.routeScope) ||
		!h.bindUID(item.GatewayUID, gateway) || !h.bindUID(item.RouteUID, route) {
		return fmt.Errorf("%w: reused Gateway or HTTPRoute identity", ErrConflict)
	}
	h.routeUIDs[item.RouteUID] = struct{}{}
	h.lifetimes[item.routeScope] = append(h.lifetimes[item.routeScope], item)
	return nil
}

func (h routeHistory) bindName(name objectName, scope routeScope) bool {
	if previous, ok := h.names[name]; ok && previous != scope {
		return false
	}
	h.names[name] = scope
	return true
}

func (h routeHistory) bindUID(uid string, name objectName) bool {
	if previous, ok := h.uids[uid]; ok && previous != name {
		return false
	}
	h.uids[uid] = name
	return true
}

func validateLifetimeOrder(items []lifetime) error {
	if len(items) < 2 {
		return nil
	}
	slices.SortFunc(items, func(a, b lifetime) int {
		return compareRevision(a.Revision, b.Revision)
	})
	previous := items[0]
	gateways := map[string]struct{}{previous.GatewayUID: {}}
	for _, item := range items[1:] {
		if item.routeOwner != previous.routeOwner || (previous.active && item.active) {
			return fmt.Errorf("%w: multiple route placements for one managed scope", ErrConflict)
		}
		if previous.active || !item.Revision.advances(previous.Revision) {
			return fmt.Errorf("%w: superseded route lifetime", ErrStale)
		}
		if item.GatewayUID == previous.GatewayUID {
			if item.GatewayGeneration < previous.GatewayGeneration {
				return fmt.Errorf("%w: Gateway generation decreased", ErrStale)
			}
		} else if _, used := gateways[item.GatewayUID]; used {
			return fmt.Errorf("%w: superseded Gateway UID", ErrStale)
		}
		gateways[item.GatewayUID] = struct{}{}
		previous = item
	}
	return nil
}
