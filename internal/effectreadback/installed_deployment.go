// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package effectreadback

import (
	"context"
	"encoding/json"
	"regexp"
	"time"

	"github.com/PRO-Robotech/iori/internal/spec"
	"github.com/PRO-Robotech/iori/internal/statusevidence"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

const installedDeploymentKind = "installed_deployment"

var workloadCommandMarker = regexp.MustCompile(`^cmd-[a-f0-9]{64}$`)

type installedDeploymentSelector struct {
	OwnerID           string `json:"ownerId"`
	ControllerID      string `json:"controllerId"`
	ComponentID       string `json:"componentId"`
	ClusterID         string `json:"clusterId"`
	NamespaceUID      string `json:"namespaceUid"`
	DeploymentName    string `json:"deploymentName"`
	DeploymentUID     string `json:"deploymentUid"`
	Replicas          int32  `json:"replicas"`
	LaunchPlanDigest  string `json:"launchPlanDigest"`
	ProfileDigest     string `json:"profileDigest"`
	ChangeDigest      string `json:"changeDigest,omitempty"`
	DeclaredImage     string `json:"declaredImage"`
	ManifestReference string `json:"manifestReference"`
}

func (s installedDeploymentSelector) valid() bool {
	declared, err := spec.ParseImage(s.DeclaredImage)
	if err != nil {
		return false
	}
	manifest, err := spec.ParseImage(s.ManifestReference)
	return err == nil && manifest.Registry == declared.Registry && manifest.Repository == declared.Repository &&
		referencePattern.MatchString(s.OwnerID) && referencePattern.MatchString(s.ControllerID) && componentIDPattern.MatchString(s.ComponentID) &&
		referencePattern.MatchString(s.ClusterID) && referencePattern.MatchString(s.NamespaceUID) &&
		referencePattern.MatchString(s.DeploymentName) && referencePattern.MatchString(s.DeploymentUID) &&
		s.Replicas > 0 && wireDigestPattern.MatchString(s.LaunchPlanDigest) && wireDigestPattern.MatchString(s.ProfileDigest) &&
		(s.ChangeDigest == "" || wireDigestPattern.MatchString(s.ChangeDigest))
}

type installedDeploymentData struct {
	Sequence decimal `json:"sequence"`
	Marker   string  `json:"commandMarker"`
}

type InstalledDeploymentHead struct {
	Sequence int64
	Marker   string
}

// ReadInstalledDeployment verifies an ordinary committed Deployment command
// through a separately authorized peer on the installed owner's reader.
func (c *WorkloadFenceClient) ReadInstalledDeployment(ctx context.Context, query WorkloadFenceQuery,
	want workloadfence.InstalledDeploymentQuery) (InstalledDeploymentHead, error) {
	if c == nil || c.upstream == nil || query.InstallationID != c.upstream.installation || query.Target != c.upstream.target {
		return InstalledDeploymentHead{}, errOwnerConfig
	}
	scope, err := newWireScope(query.InstallationID, query.Scope)
	if err != nil {
		return InstalledDeploymentHead{}, err
	}
	sel := installedDeploymentSelector{OwnerID: want.OwnerID, ControllerID: want.ControllerIdentity, ComponentID: want.ComponentID,
		ClusterID: want.Object.ClusterID, NamespaceUID: want.Object.NamespaceUID, DeploymentName: want.Object.Name, DeploymentUID: want.Object.UID,
		Replicas: want.Replicas, LaunchPlanDigest: want.LaunchPlanDigest, ProfileDigest: want.ProfileDigest, ChangeDigest: want.ChangeDigest,
		DeclaredImage: want.DeclaredImage, ManifestReference: want.ManifestReference}
	if !sel.valid() || want.Object.Namespace != query.Scope.Address.AccountID ||
		want.Pair != (workloadfence.Pair{Generation: int64(scope.AssignmentGeneration), Revision: int64(scope.SpecRevision),
			TargetsDigest: scope.ProtectedTargetsDigest}) {
		return InstalledDeploymentHead{}, errMalformedEvidence
	}
	started := time.Now()
	result, err := c.upstream.readItem(ctx, scope, installedDeploymentKind, sel)
	if err != nil {
		return InstalledDeploymentHead{}, err
	}
	value := result.Value
	const clockTolerance = 5 * time.Second
	var data installedDeploymentData
	if result.Result != statusevidence.Confirmed || value == nil || value.MeasuredAt.IsZero() ||
		value.ReadAt.Before(value.MeasuredAt.Time) || value.ValidFrom != nil || value.ValidThrough != nil ||
		value.MeasuredAt.Before(started.Add(-clockTolerance)) || value.ReadAt.After(time.Now().Add(clockTolerance)) ||
		decodeObject(value.Data, &data) != nil || data.Sequence <= 0 || !workloadCommandMarker.MatchString(data.Marker) ||
		value.SnapshotID != data.Marker || ctx.Err() != nil {
		return InstalledDeploymentHead{}, errOwnerUnavailable
	}
	return InstalledDeploymentHead{Sequence: int64(data.Sequence), Marker: data.Marker}, nil
}

func (o workloadFenceOwner) observeInstalledDeployment(ctx context.Context, pair workloadfence.Pair, s installedDeploymentSelector) *wireValue {
	got, err := o.owner.ReadInstalledDeployment(ctx, workloadfence.InstalledDeploymentQuery{
		Pair: pair, OwnerID: s.OwnerID, ControllerIdentity: s.ControllerID, ComponentID: s.ComponentID,
		Object: workloadfence.Object{ClusterID: s.ClusterID, Namespace: o.owner.Key().Address.AccountID,
			NamespaceUID: s.NamespaceUID, Name: s.DeploymentName, UID: s.DeploymentUID},
		Replicas: s.Replicas, LaunchPlanDigest: s.LaunchPlanDigest, ProfileDigest: s.ProfileDigest, ChangeDigest: s.ChangeDigest,
		DeclaredImage: s.DeclaredImage, ManifestReference: s.ManifestReference,
	})
	if err != nil {
		return nil
	}
	data, err := json.Marshal(installedDeploymentData{Sequence: decimal(got.Sequence), Marker: got.Marker})
	if err != nil {
		return nil
	}
	return &wireValue{SnapshotID: got.Marker, MeasuredAt: timestamp{got.MeasuredAt}, ReadAt: timestamp{got.ReadAt}, Data: data}
}
