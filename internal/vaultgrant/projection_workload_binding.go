// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package vaultgrant

import (
	"context"
	"errors"
	"slices"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/vaultinput"
	"github.com/PRO-Robotech/iori/internal/vaultkv"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	// Match the maximum binding count supported by sealed workload delivery.
	maxRuntimeBindings      = 32
	runtimeBindingReadLimit = 4
)

// RuntimeBinding identifies one exact logical binding and its physical KV
// version. Path contains the KV mount and the data segment.
type RuntimeBinding struct {
	Kind            string `json:"kind"`
	ResourceID      string `json:"resourceId"`
	Version         string `json:"version"`
	Key             string `json:"key"`
	Path            string `json:"path"`
	PhysicalVersion string `json:"physicalVersion"`
}

// RuntimeBindingRequest carries the exact managed binding set for a workload
// selected by trusted projection or plan authorities. The reply binds the
// supplied scope and a fresh challenge. It is not a plan or fence attestation.
type RuntimeBindingRequest struct {
	InstallationID     string                 `json:"installationId"`
	VaultProfileDigest string                 `json:"vaultProfileDigest"`
	AttemptID          string                 `json:"attemptId"`
	Scope              workloaddelivery.Scope `json:"scope"`
	SubjectID          string                 `json:"subjectId"`
	ClientID           string                 `json:"clientId"`
	Bindings           []RuntimeBinding       `json:"bindings"`
}

// RuntimeBindingIdentity is the installed workload identity. The caller
// supplies the assignment generation and launch digest.
type RuntimeBindingIdentity struct {
	AccountID         string `json:"accountId"`
	ProjectID         string `json:"projectId"`
	ApplicationID     string `json:"applicationId"`
	EnvironmentID     string `json:"environmentId"`
	ClusterID         string `json:"clusterId"`
	ComponentID       string `json:"componentId"`
	NamespaceUID      string `json:"namespaceUid"`
	ServiceAccountUID string `json:"serviceAccountUid"`
	ProfileID         string `json:"profileId"`
	ProfileDigest     string `json:"profileDigest"`
	SubjectID         string `json:"subjectId"`
	ClientID          string `json:"clientId"`
}

type RuntimeBindingEnrollment struct {
	Identity   RuntimeBindingIdentity `json:"identity"`
	CallerURIs []string               `json:"callerUris"`
	TargetID   string                 `json:"targetId,omitempty"`
}

func (i RuntimeBindingIdentity) valid() bool {
	return jwsv1.ValidID(i.AccountID) && jwsv1.ValidID(i.ProjectID) && jwsv1.ValidApplicationID(i.ApplicationID) &&
		jwsv1.ValidEnvironmentID(i.EnvironmentID) && jwsv1.ValidID(i.ClusterID) && jwsv1.ValidID(i.ComponentID) &&
		jwsv1.ValidJTI(i.NamespaceUID) && jwsv1.ValidJTI(i.ServiceAccountUID) && jwsv1.ValidID(i.ProfileID) &&
		workloaddelivery.ValidMaterialDigest(i.ProfileDigest) && workloaddelivery.ValidSubjectID(i.SubjectID) && jwsv1.ValidID(i.ClientID)
}

func (r RuntimeBindingRequest) identity() RuntimeBindingIdentity {
	s := r.Scope
	return RuntimeBindingIdentity{
		AccountID: s.AccountID, ProjectID: s.ProjectID, ApplicationID: s.ApplicationID, EnvironmentID: s.EnvironmentID,
		ClusterID: s.ClusterID, ComponentID: s.ComponentID, NamespaceUID: s.NamespaceUID, ServiceAccountUID: s.ServiceAccountUID,
		ProfileID: s.ProfileID, ProfileDigest: s.ProfileDigest, SubjectID: r.SubjectID, ClientID: r.ClientID,
	}
}

func (r RuntimeBindingRequest) valid() bool {
	if r.InstallationID != r.Scope.InstallationID || !r.Scope.Valid() || !jwsv1.ValidJTI(r.AttemptID) ||
		!sha256Tag.MatchString(r.VaultProfileDigest) || !workloaddelivery.ValidSubjectID(r.SubjectID) ||
		!jwsv1.ValidID(r.ClientID) || r.Bindings == nil || len(r.Bindings) > maxRuntimeBindings {
		return false
	}
	for _, binding := range r.Bindings {
		version, ok := protectedVersion(binding.Version)
		ref := workloaddelivery.Reference{Path: binding.Path, Version: binding.PhysicalVersion}
		if !ok || version <= 0 || binding.PhysicalVersion != "1" || !ref.Valid() ||
			!vaultinput.ValidItemID(binding.Kind, binding.ResourceID) || !vaultinput.ValidKey(binding.Key) {
			return false
		}
	}
	return true
}

type runtimeBindingResource struct {
	kind, id, relativePath string
	version                int64
}

func (r RuntimeBindingRequest) resources(mount string) (map[runtimeBindingResource][]string, bool) {
	resources := make(map[runtimeBindingResource][]string, len(r.Bindings))
	scope := r.Scope
	var kv vaultkv.Client
	for _, binding := range r.Bindings {
		version, _ := protectedVersion(binding.Version)
		path, err := kv.Path(vaultkv.Target{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID,
			EnvironmentID: scope.EnvironmentID, Kind: vaultkv.Kind(binding.Kind), ResourceID: binding.ResourceID, Version: version})
		if err != nil || binding.Path != mount+"/data/"+path {
			return nil, false
		}
		key := runtimeBindingResource{kind: binding.Kind, id: binding.ResourceID, relativePath: path, version: version}
		resources[key] = append(resources[key], binding.Key)
	}
	return resources, true
}

type bindingVerdict uint8

const (
	bindingUnconfirmed bindingVerdict = iota
	bindingAllowed
	bindingUseDenied
)

// A diagnostic refers to a single version on one enrolled application and
// revision. No key, value, Vault path, token or raw tenant identifier leaves
// the authority. All fields below are validated IDs or positive decimals.
func (r RuntimeBindingRequest) denialRef(resource runtimeBindingResource) string {
	s := r.Scope
	return taggedSHA256([]byte(strings.Join([]string{
		"iori/workload-use-denial/v1", s.InstallationID, s.ClusterID, s.AccountID, s.ProjectID,
		s.ApplicationID, s.EnvironmentID, s.ComponentID, s.AssignmentGeneration, s.Revision,
		s.ServiceAccountUID, r.SubjectID, resource.kind, resource.id, decimal(resource.version),
	}, "\x00")))
}

// The second result is present only for a single explicit negative Kaname
// Check and an otherwise fully verified set. It is never an authorization.
func (a *ProjectionAuthority) authorizeRuntimeBindings(ctx context.Context, input RuntimeBindingRequest) (bool, string, error) {
	if ctx.Err() != nil {
		return false, "", vaultkv.ErrUnavailable
	}
	scope := input.Scope
	if !input.valid() || input.InstallationID != a.profile.InstallationID || input.VaultProfileDigest != a.profile.VaultProfileDigest {
		return false, "", vaultkv.ErrInvalid
	}
	resources, ok := input.resources(a.profile.KVMount)
	if !ok {
		return false, "", vaultkv.ErrInvalid
	}
	address := store.Address{AccountID: scope.AccountID, ProjectID: scope.ProjectID, ApplicationID: scope.ApplicationID, EnvironmentID: scope.EnvironmentID}
	group, readCtx := errgroup.WithContext(ctx)
	group.SetLimit(runtimeBindingReadLimit)
	type result struct {
		resource runtimeBindingResource
		verdict  bindingVerdict
	}
	results := make([]result, 0, len(resources))
	for resource, keys := range resources {
		results = append(results, result{resource: resource})
		out := &results[len(results)-1]
		group.Go(func() error {
			verdict, err := a.checkRuntimeBindingResource(readCtx, address, resource, keys, input.SubjectID)
			out.verdict = verdict
			return err
		})
	}
	if group.Wait() != nil || ctx.Err() != nil {
		return false, "", vaultkv.ErrUnavailable
	}
	var denied string
	for _, r := range results {
		if r.verdict == bindingAllowed {
			continue
		}
		if r.verdict != bindingUseDenied || denied != "" {
			return false, "", nil
		}
		denied = input.denialRef(r.resource)
	}
	return denied == "", denied, nil
}

func (a *ProjectionAuthority) checkRuntimeBindingResource(ctx context.Context, address store.Address, resource runtimeBindingResource,
	keys []string, subject string,
) (bindingVerdict, error) {
	source, present, err := a.readRuntimeBindingResource(ctx, address, resource, keys)
	if err != nil || !present {
		return bindingUnconfirmed, err
	}
	object := "iori_" + resource.kind + ":" + resource.id
	err = a.checkModel(ctx, Scope{
		AccountID: address.AccountID, ProjectID: address.ProjectID, ApplicationID: address.ApplicationID, EnvironmentID: address.EnvironmentID,
		AuthzObject: object, RegistrationSourceVersion: source,
	})
	if errors.Is(err, vaultkv.ErrPermissionDenied) {
		return bindingUnconfirmed, nil
	}
	if err != nil {
		return bindingUnconfirmed, err
	}
	allowed, err := a.subjects.CheckSubject(ctx, subject, object, "v_use"+resource.kind)
	if err != nil || ctx.Err() != nil {
		return bindingUnconfirmed, vaultkv.ErrUnavailable
	}
	current, present, err := a.readRuntimeBindingResource(ctx, address, resource, keys)
	if err != nil || !present {
		return bindingUnconfirmed, err
	}
	if current != source {
		return bindingUnconfirmed, vaultkv.ErrUnavailable
	}
	if !allowed {
		return bindingUseDenied, nil
	}
	return bindingAllowed, nil
}

func (a *ProjectionAuthority) readRuntimeBindingResource(ctx context.Context, address store.Address, resource runtimeBindingResource,
	keys []string,
) (string, bool, error) {
	if ctx.Err() != nil {
		return "", false, vaultkv.ErrUnavailable
	}
	item, err := a.store.ReadVaultGrantItem(ctx, address, resource.kind, resource.id, resource.version)
	if ctx.Err() != nil {
		return "", false, vaultkv.ErrUnavailable
	}
	if errors.Is(err, store.ErrNotFound) {
		return "", false, nil
	}
	if err != nil || item == nil || item.Address != address || item.Kind != resource.kind ||
		item.ID != resource.id || item.Version != resource.version || item.Path != resource.relativePath {
		return "", false, vaultkv.ErrUnavailable
	}
	if item.DeletedAt != nil {
		return "", false, nil
	}
	if _, valid := projectionRegistrationSource(item.SourceVersion); !valid {
		return "", false, vaultkv.ErrUnavailable
	}
	for _, key := range keys {
		if !slices.Contains(item.Keys, key) {
			return "", false, nil
		}
	}
	return item.SourceVersion, true, nil
}
