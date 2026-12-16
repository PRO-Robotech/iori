// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package workloadfence

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/store"
)

// InstalledDeploymentQuery names an ordinary Deployment and the immutable
// workload evidence to compare with its committed template.
type InstalledDeploymentQuery struct {
	Pair                             Pair
	Object                           Object
	OwnerID                          string
	ControllerIdentity, ComponentID  string
	Replicas                         int32
	LaunchPlanDigest, ProfileDigest  string
	ChangeDigest                     string // Optional digest of the independently rendered complete change.
	DeclaredImage, ManifestReference string
}

type InstalledDeployment struct {
	Sequence           int64
	Marker             string
	MeasuredAt, ReadAt time.Time
}

// ReadInstalledDeployment reads the ordinary command at the current open
// journal head. The caller brackets its independent Kubernetes read with
// this method. This method only reads the WAL-confirmed journal.
func (o *Owner) ReadInstalledDeployment(ctx context.Context, query InstalledDeploymentQuery) (InstalledDeployment, error) {
	if o == nil || o.routed != nil || query.OwnerID != o.key.OwnerID || query.Object != o.object {
		return InstalledDeployment{}, ErrInvalid
	}
	return readInstalledDeployment(ctx, o.read, o.journal, query)
}

// ControllerIdentity is the installation-pinned controller that can own the
// workload command read by this observer.
func (r *OpenFenceReader) ControllerIdentity() string { return r.controller }

// ReadInstalledDeployment checks the exact command installed for an ordinary
// tenant Deployment. The journal must support read-only command confirmation.
func (r *OpenFenceReader) ReadInstalledDeployment(ctx context.Context, address store.Address, query InstalledDeploymentQuery) (InstalledDeployment, error) {
	if r == nil || !r.AllowsAddress(address) || query.OwnerID != r.key.OwnerID ||
		query.ControllerIdentity != r.controller || query.Object.ClusterID != r.cluster ||
		query.Object.Namespace != address.AccountID || query.Object.Name != address.EnvironmentID || !validObject(query.Object) {
		return InstalledDeployment{}, ErrInvalid
	}
	journal, ok := r.journal.(installedCommandReader)
	if !ok {
		return InstalledDeployment{}, ErrUnavailable
	}
	key := r.key
	key.Address = address
	read := func(ctx context.Context, id string) (Snapshot, error) {
		result, err := r.journal.Read(ctx, key, id)
		if err != nil {
			return Snapshot{}, err
		}
		return validateReadSnapshot(result, key, query.Object, nil, id)
	}
	return readInstalledDeployment(ctx, read, journal, query)
}

func readInstalledDeployment(ctx context.Context, read func(context.Context, string) (Snapshot, error),
	journal installedCommandReader, query InstalledDeploymentQuery,
) (InstalledDeployment, error) {
	if ctx == nil || !query.Pair.valid() || query.Pair.Revision < 1 ||
		!identityPattern.MatchString(query.ControllerIdentity) || !identityPattern.MatchString(query.ComponentID) ||
		query.Replicas < 1 || !digestPattern.MatchString(query.LaunchPlanDigest) || !digestPattern.MatchString(query.ProfileDigest) ||
		(query.ChangeDigest != "" && !digestPattern.MatchString(query.ChangeDigest)) {
		return InstalledDeployment{}, ErrInvalid
	}
	first, err := read(ctx, "")
	if err != nil {
		return InstalledDeployment{}, err
	}
	fence := first.Fence
	if fence == nil || fence.Pair != query.Pair || fence.ControllerIdentity != query.ControllerIdentity ||
		fence.State != Open || fence.Pending != nil || fence.Seal != nil || !fence.hasBarrier() ||
		!fence.hasAdmission() || first.ReadAt.Before(fence.InstalledAt) {
		return InstalledDeployment{}, ErrStale
	}
	command, err := latestInstalledCommand(ctx, journal, *fence, query.ComponentID)
	if err != nil {
		return InstalledDeployment{}, err
	}
	change := command.Patch.Workload
	request := WorkRequest{ID: command.ID, ControllerIdentity: command.ControllerIdentity, ComponentID: command.ComponentID,
		Pair: command.Pair, ChangeDigest: command.ChangeDigest}
	if command.Pair != query.Pair || command.ControllerIdentity != query.ControllerIdentity ||
		command.Rollout != nil || change.Retire || change.Deactivate || change.Replicas != query.Replicas ||
		(query.ChangeDigest != "" && command.ChangeDigest != query.ChangeDigest) ||
		!request.valid() || command.Patch.Command != commandMarker(fence.Key, request, nil) {
		return InstalledDeployment{}, ErrStale
	}
	if fence.TrustedAdmission != nil && (!command.TrustedImage.matches(*fence, *command) ||
		command.TrustedImage.DeclaredImage != query.DeclaredImage) {
		return InstalledDeployment{}, ErrStale
	}
	native, err := change.NativeApplicationImage()
	if err != nil || native != query.ManifestReference || !installedDeploymentTemplateMatches(change.Template, query) {
		return InstalledDeployment{}, ErrStale
	}
	last, err := read(ctx, "")
	if err != nil || last.Fence == nil || last.Fence.Sequence != fence.Sequence ||
		last.ReadAt.Before(first.ReadAt) || ctx.Err() != nil {
		return InstalledDeployment{}, ErrUnavailable
	}
	return InstalledDeployment{Sequence: fence.Sequence, Marker: command.Patch.Command, MeasuredAt: first.ReadAt, ReadAt: last.ReadAt}, nil
}

func installedDeploymentTemplateMatches(raw json.RawMessage, query InstalledDeploymentQuery) bool {
	var template struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if json.Unmarshal(raw, &template) != nil {
		return false
	}
	annotations := template.Metadata.Annotations
	return annotations[launchadmission.GenerationAnnotation] == strconv.FormatInt(query.Pair.Generation, 10) &&
		annotations[launchadmission.RevisionAnnotation] == strconv.FormatInt(query.Pair.Revision, 10) &&
		annotations[launchadmission.LaunchPlanAnnotation] == query.LaunchPlanDigest &&
		annotations[launchadmission.ProfileDigestAnnotation] == query.ProfileDigest
}
