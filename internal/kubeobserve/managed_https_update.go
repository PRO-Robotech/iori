// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"reflect"
	"strconv"
	"time"

	"github.com/PRO-Robotech/corelib/validate/nameform"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/nativecreate"
)

// ManagedHTTPSUpdateFieldManager owns the port fields changed by the writer.
const ManagedHTTPSUpdateFieldManager = "iori-managed-https-update"

// ManagedHTTPSUpdateAttempt binds one PATCH to the current assignment and an
// existing journal-owned Kubernetes resource at an exact resourceVersion.
type ManagedHTTPSUpdateAttempt struct {
	InstallationID, ClusterID, ComponentID string
	Address                                RouteReferenceAddress
	NamespaceUID, DeploymentUID            string
	ServiceAccountUID                      UID
	APIVersion, Kind, Resource, Name, UID  string
	ResourceVersion                        ResourceVersion
	OldObjectSHA256                        string
	HTTPRouteCreateID                      string
	Revision                               ManagedHTTPSRevision
	BeforePort, AfterPort                  uint16
	DispatchBefore                         time.Time
}

func (a ManagedHTTPSUpdateAttempt) Valid() bool {
	if !jwsv1.ValidID(a.InstallationID) || !jwsv1.ValidID(a.ClusterID) || !nameform.OK(a.ComponentID) ||
		!nameform.OK(a.Address.AccountID) || !jwsv1.ValidID(a.Address.ProjectID) ||
		!jwsv1.ValidApplicationID(a.Address.ApplicationID) || !jwsv1.ValidEnvironmentID(a.Address.EnvironmentID) ||
		!nameform.OK(a.Name) || !routeReferenceUID(a.UID) || !routeReferenceUID(a.NamespaceUID) ||
		!routeReferenceUID(a.DeploymentUID) || a.UID == a.NamespaceUID || a.UID == a.DeploymentUID ||
		a.NamespaceUID == a.DeploymentUID || !routeReferenceUID(string(a.ServiceAccountUID)) ||
		string(a.ServiceAccountUID) == a.UID || string(a.ServiceAccountUID) == a.NamespaceUID ||
		string(a.ServiceAccountUID) == a.DeploymentUID || !validVersion(a.ResourceVersion) ||
		!validWorkloadMarker(a.OldObjectSHA256, "sha256:") || !a.Revision.valid() ||
		a.BeforePort == 0 || a.AfterPort == 0 || a.BeforePort == a.AfterPort || a.DispatchBefore.IsZero() ||
		a.DispatchBefore.Location() != time.UTC {
		return false
	}
	switch a.Kind {
	case "Service":
		return a.APIVersion == "v1" && a.Resource == "services" && a.HTTPRouteCreateID == ""
	case "NetworkPolicy":
		return a.APIVersion == "networking.k8s.io/v1" && a.Resource == "networkpolicies" && a.HTTPRouteCreateID == ""
	case "HTTPRoute":
		return a.APIVersion == routeGatewayVersion && a.Resource == "httproutes" && jwsv1.ValidJTI(a.HTTPRouteCreateID)
	default:
		return false
	}
}

type managedHTTPSPortField struct {
	values map[string]any
	path   string
}

func managedHTTPSPort(kind string, spec map[string]any) managedHTTPSPortField {
	switch kind {
	case "Service":
		return managedHTTPSPortField{values: singleManagedHTTPSField(spec["ports"]), path: "/spec/ports/0"}
	case "NetworkPolicy":
		ingress := singleManagedHTTPSField(spec["ingress"])
		return managedHTTPSPortField{values: singleManagedHTTPSField(ingress["ports"]), path: "/spec/ingress/0/ports/0"}
	case "HTTPRoute":
		rule := singleManagedHTTPSField(spec["rules"])
		return managedHTTPSPortField{values: singleManagedHTTPSField(rule["backendRefs"]), path: "/spec/rules/0/backendRefs/0"}
	default:
		return managedHTTPSPortField{}
	}
}

func singleManagedHTTPSField(value any) map[string]any {
	items, ok := value.([]any)
	if !ok || len(items) != 1 {
		return nil
	}
	field, _ := items[0].(map[string]any)
	return field
}

func (s managedHTTPSWrite) prepareUpdate(ctx context.Context, ref routeReferenceResource, claim managedHTTPSClaim,
	live managedHTTPSDocument,
) (ManagedHTTPSUpdateAttempt, []byte, error) {
	spec, err := nativecreate.DecodeObject(live.spec)
	if err != nil {
		return ManagedHTTPSUpdateAttempt{}, nil, ErrManagedHTTPSMismatch
	}
	port := managedHTTPSPort(ref.kind, spec)
	oldPort, _ := port.values["port"].(json.Number)
	before, err := strconv.ParseUint(string(oldPort), 10, 16)
	deadline, bounded := ctx.Deadline()
	if err != nil || !bounded || (ref.kind == "Service" && port.values["targetPort"] != oldPort) {
		return ManagedHTTPSUpdateAttempt{}, nil, ErrManagedHTTPSMismatch
	}
	p := s.plan
	a := ManagedHTTPSUpdateAttempt{
		InstallationID: p.profile.InstallationID, ClusterID: p.profile.ClusterID, ComponentID: p.target.ComponentID,
		Address: p.target.Address, NamespaceUID: p.target.Deployment.NamespaceUID, DeploymentUID: p.target.Deployment.UID,
		ServiceAccountUID: p.target.ServiceAccountUID,
		APIVersion:        ref.version, Kind: ref.kind, Resource: ref.plural, Name: ref.name, UID: claim.UID,
		ResourceVersion: live.stamp.revision, OldObjectSHA256: "sha256:" + hex.EncodeToString(live.stamp.digest[:]),
		HTTPRouteCreateID: claim.HTTPRouteCreateID,
		Revision:          s.receipt.Version, BeforePort: uint16(before), AfterPort: p.target.Port, DispatchBefore: deadline.UTC(),
	}
	if !a.Valid() {
		return ManagedHTTPSUpdateAttempt{}, nil, ErrManagedHTTPSMismatch
	}
	type patch struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value"`
	}
	changes := []patch{
		{Op: "test", Path: "/metadata/uid", Value: a.UID},
		{Op: "test", Path: "/metadata/resourceVersion", Value: a.ResourceVersion},
		{Op: "replace", Path: port.path + "/port", Value: a.AfterPort},
	}
	if ref.kind == "Service" {
		changes = append(changes, patch{Op: "replace", Path: port.path + "/targetPort", Value: a.AfterPort})
	}
	body, err := json.Marshal(changes)
	return a, body, err
}

// CheckUpdateAdmission checks the exact stored object, compares the allowed
// port-only change on the final validating-admission object, and verifies the
// resulting Service, NetworkPolicy or HTTPRoute against the current plan.
func (p *ManagedHTTPSRoute) CheckUpdateAdmission(a ManagedHTTPSUpdateAttempt, oldRaw, newRaw []byte) error {
	if p == nil || !a.Valid() || a.InstallationID != p.profile.InstallationID || a.ClusterID != p.profile.ClusterID ||
		a.Address != p.target.Address || a.ComponentID != p.target.ComponentID || a.AfterPort != p.target.Port ||
		a.NamespaceUID != p.target.Deployment.NamespaceUID || a.DeploymentUID != p.target.Deployment.UID ||
		a.ServiceAccountUID != p.target.ServiceAccountUID {
		return ErrManagedHTTPSMismatch
	}
	for _, item := range p.objects {
		ref := item.resource
		if ref.kind == a.Kind && ref.version == a.APIVersion && ref.plural == a.Resource && ref.name == a.Name &&
			ref.namespace == a.Address.AccountID {
			return p.checkPortUpdate(a, item, oldRaw, newRaw)
		}
	}
	return ErrManagedHTTPSMismatch
}

func (p *ManagedHTTPSRoute) checkPortUpdate(a ManagedHTTPSUpdateAttempt, item managedHTTPSObject, oldRaw, newRaw []byte) error {
	identity := managedHTTPSIdentity{resource: item.resource, uid: a.UID}
	live, err := decodeManagedHTTPSResource(oldRaw, identity)
	if err != nil || live.stamp.revision != a.ResourceVersion ||
		"sha256:"+hex.EncodeToString(live.stamp.digest[:]) != a.OldObjectSHA256 ||
		!p.owns(a.Kind, live, a.HTTPRouteCreateID) {
		return ErrManagedHTTPSMismatch
	}
	next, err := decodeManagedHTTPSResource(newRaw, identity)
	if err != nil || next.stamp.revision != a.ResourceVersion {
		return ErrManagedHTTPSMismatch
	}
	expected, err := json.Marshal(item.spec)
	if err != nil || !managedHTTPSWriterSpecEqual(a.Kind, next.spec, expected) {
		return ErrManagedHTTPSMismatch
	}
	oldObject, oldErr := nativecreate.DecodeObject(oldRaw)
	newObject, newErr := nativecreate.DecodeObject(newRaw)
	if oldErr != nil || newErr != nil || !applyManagedHTTPSPortChange(a, oldObject) {
		return ErrManagedHTTPSMismatch
	}
	oldMeta, _ := oldObject["metadata"].(map[string]any)
	newMeta, _ := newObject["metadata"].(map[string]any)
	if !managedHTTPSPortOwnership(a, oldMeta["managedFields"], newMeta["managedFields"]) {
		return ErrManagedHTTPSMismatch
	}
	delete(oldMeta, "managedFields")
	delete(newMeta, "managedFields")
	// Service REST keeps generation unchanged. NetworkPolicy and HTTPRoute
	// REST increment the generation for the spec change before validation.
	if a.Kind != "Service" {
		if live.stamp.generation <= 0 || live.stamp.generation >= math.MaxInt64 {
			return ErrManagedHTTPSMismatch
		}
		oldMeta["generation"] = json.Number(strconv.FormatUint(live.stamp.generation+1, 10))
	}
	if !reflect.DeepEqual(oldObject, newObject) {
		return ErrManagedHTTPSMismatch
	}
	return nil
}

func applyManagedHTTPSPortChange(a ManagedHTTPSUpdateAttempt, oldObject map[string]any) bool {
	spec, _ := oldObject["spec"].(map[string]any)
	port := managedHTTPSPort(a.Kind, spec).values
	before := json.Number(strconv.Itoa(int(a.BeforePort)))
	after := json.Number(strconv.Itoa(int(a.AfterPort)))
	if port["port"] != before || (a.Kind == "Service" && port["targetPort"] != before) {
		return false
	}
	port["port"] = after
	if a.Kind == "Service" {
		port["targetPort"] = after
	}
	return true
}
