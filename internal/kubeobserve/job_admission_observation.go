// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package kubeobserve

import (
	"strings"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
)

// JobAdmissionObservation is the wire representation of a snapshot for the
// authenticated native Job admission observer API.
type JobAdmissionObservation struct {
	InstallationID string                      `json:"installationId"`
	ClusterID      string                      `json:"clusterId"`
	Namespace      string                      `json:"namespace"`
	NamespaceUID   UID                         `json:"namespaceUid"`
	ProfileDigest  string                      `json:"profileDigest"`
	CreatorName    string                      `json:"creatorName"`
	CreatorUID     UID                         `json:"creatorUid"`
	Validating     JobAdmissionWebhookRevision `json:"validating"`
	Mutating       JobAdmissionWebhookRevision `json:"mutating"`
}

// JobAdmissionWebhookRevision carries the identity and exact observed revision
// of a native Job webhook configuration.
type JobAdmissionWebhookRevision struct {
	UID             UID             `json:"uid"`
	ResourceVersion ResourceVersion `json:"resourceVersion"`
	Digest          string          `json:"digest"`
}

// Observation preserves both revisions from a confirmed Kubernetes snapshot.
func (s JobAdmissionSnapshot) Observation() (JobAdmissionObservation, error) {
	o := JobAdmissionObservation{
		InstallationID: s.InstallationID,
		ClusterID:      s.ClusterID,
		Namespace:      s.Namespace,
		NamespaceUID:   UID(s.NamespaceUID),
		ProfileDigest:  s.ProfileDigest,
		CreatorName:    s.CreatorName,
		CreatorUID:     UID(s.CreatorUID),
		Validating:     JobAdmissionWebhookRevision{s.revision.validating.uid, s.revision.validating.version, s.revision.validating.digest},
		Mutating:       JobAdmissionWebhookRevision{s.revision.mutating.uid, s.revision.mutating.version, s.revision.mutating.digest},
	}
	if _, err := o.Snapshot(s.JobAdmissionActivation); err != nil {
		return JobAdmissionObservation{}, err
	}
	return o, nil
}

// Snapshot restores a comparable snapshot from an authenticated observation.
// Supply the expected installation and creator from local pins, the Namespace
// from the request, and the observed profile digest from the controller.
func (o JobAdmissionObservation) Snapshot(expected JobAdmissionActivation) (JobAdmissionSnapshot, error) {
	a := JobAdmissionActivation{
		InstallationID: o.InstallationID,
		ClusterID:      o.ClusterID,
		Namespace:      o.Namespace,
		NamespaceUID:   string(o.NamespaceUID),
		ProfileDigest:  o.ProfileDigest,
		CreatorName:    o.CreatorName,
		CreatorUID:     string(o.CreatorUID),
	}
	if a != expected || !jwsv1.ValidID(a.InstallationID) || !visibleASCII(a.ClusterID, 128) || strings.Contains(a.ClusterID, "/") ||
		!ids.IsValid(a.Namespace, "acc") || !jwsv1.ValidJTI(a.NamespaceUID) || !jwsv1.ValidJTI(a.CreatorUID) ||
		a.CreatorName != NativeJobPodCreator || o.NamespaceUID == o.CreatorUID || !o.validWebhookUIDs() ||
		o.Validating.UID == o.NamespaceUID || o.Mutating.UID == o.NamespaceUID ||
		o.Validating.UID == o.CreatorUID || o.Mutating.UID == o.CreatorUID ||
		!validVersion(o.Validating.ResourceVersion) || !validVersion(o.Mutating.ResourceVersion) ||
		!validWorkloadMarker(o.Validating.Digest, "sha256:") || !validWorkloadMarker(o.Mutating.Digest, "sha256:") ||
		a.ProfileDigest != jobAdmissionProfileDigest(o.Validating.Digest, o.Mutating.Digest) {
		return JobAdmissionSnapshot{}, ErrProfileIdentityMismatch
	}
	return JobAdmissionSnapshot{JobAdmissionActivation: a, revision: nativeJobWebhooks{
		validating: nativeJobWebhookRevision{uid: o.Validating.UID, version: o.Validating.ResourceVersion, digest: o.Validating.Digest},
		mutating:   nativeJobWebhookRevision{uid: o.Mutating.UID, version: o.Mutating.ResourceVersion, digest: o.Mutating.Digest},
	}}, nil
}

func (o JobAdmissionObservation) validWebhookUIDs() bool {
	return o.Validating.UID != o.Mutating.UID && jwsv1.ValidJTI(string(o.Validating.UID)) && jwsv1.ValidJTI(string(o.Mutating.UID))
}
