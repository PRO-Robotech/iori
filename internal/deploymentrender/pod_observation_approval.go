// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package deploymentrender

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"strconv"

	"github.com/gowebpki/jcs"

	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/launchadmission"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
)

const (
	maxPodObservationApprovalBytes = 16 << 10
	maxPodObservationBytes         = 3 << 20 // Same limit as launchadmission.CheckFinalPod.
	podObservationArgsDomain       = "iori/deployment/pod-observation-args/v1\x00"
	podObservationShapeDomain      = "iori/deployment/pod-observation-shape/v1\x00"
)

// PodObservationApproval is the public, plan-derived input to persisted Pod
// verification. The transport must authenticate the source of the approval.
type PodObservationApproval struct {
	wire podObservationApproval
}

type podObservationApproval struct {
	Version     int                          `json:"version"`
	Carrier     string                       `json:"carrierImage"`
	Direct      podObservationDirectApproval `json:"direct"`
	Keys        launchObservationKeys        `json:"keys"`
	ArgsDigest  string                       `json:"argsDigest"`
	ShapeDigest string                       `json:"shapeDigest"`
}

// List the permitted fields explicitly so a new DirectApproval field cannot
// silently enter the observation wire format.
type podObservationDirectApproval struct {
	Namespace               string `json:"namespace"`
	ServiceAccount          string `json:"serviceAccount"`
	ProfileID               string `json:"profileId"`
	ProfileDigest           string `json:"profileDigest"`
	LaunchPlanDigest        string `json:"launchPlanDigest"`
	AssignmentGeneration    string `json:"assignmentGeneration"`
	Revision                string `json:"revision"`
	ConfigMap               string `json:"configMap"`
	MaterialDigest          string `json:"materialDigest"`
	SubjectTokenAudience    string `json:"subjectTokenAudience"`
	FederationTokenAudience string `json:"federationTokenAudience"`
	VaultAudience           string `json:"vaultAudience"`
	ApplicationImage        string `json:"applicationImage"`
	RuntimeClassName        string `json:"runtimeClassName"`
	RunAsUser               int64  `json:"runAsUser"`
	RunAsGroup              int64  `json:"runAsGroup"`
	DatabaseNetworkLabel    string `json:"databaseNetworkLabel,omitempty"`
}

func (a *ApprovedLaunch) PodObservationApproval() (PodObservationApproval, error) {
	if a == nil || a.repository == "" || a.direct == nil || a.direct.Job != nil || len(a.expected.Spec.Containers) != 1 {
		return PodObservationApproval{}, denied("missing approved Deployment Pod shape")
	}
	shape := a.expected.observationShape(a.expected.Metadata.Annotations, a.expected.Spec.NodeSelector)
	d := a.direct
	wire := podObservationApproval{
		Version: 1, Carrier: a.carrier, Keys: a.expected.observationKeys(),
		Direct: podObservationDirectApproval{
			Namespace: d.Namespace, ServiceAccount: d.ServiceAccount, ProfileID: d.ProfileID,
			ProfileDigest: d.ProfileDigest, LaunchPlanDigest: d.LaunchPlanDigest,
			AssignmentGeneration: d.AssignmentGeneration, Revision: d.Revision, ConfigMap: d.ConfigMap,
			MaterialDigest: d.MaterialDigest, SubjectTokenAudience: d.SubjectTokenAudience,
			FederationTokenAudience: d.FederationTokenAudience, VaultAudience: d.VaultAudience,
			ApplicationImage: d.ApplicationImage, RuntimeClassName: d.RuntimeClassName,
			RunAsUser: d.RunAsUser, RunAsGroup: d.RunAsGroup, DatabaseNetworkLabel: d.DatabaseNetworkLabel,
		},
		ArgsDigest:  observationDigest(podObservationArgsDomain, d.ApplicationArgs),
		ShapeDigest: observationDigest(podObservationShapeDomain, shape),
	}
	approval := PodObservationApproval{wire: wire}
	if _, err := approval.MarshalJSON(); err != nil {
		return PodObservationApproval{}, err
	}
	return approval, nil
}

// ValidFor binds the serialized approval to the independently selected workload.
func (a PodObservationApproval) ValidFor(namespace, serviceAccount, applicationImage string) bool {
	d := a.wire.Direct
	return d.Namespace == namespace && d.ServiceAccount == serviceAccount && d.ApplicationImage == applicationImage && a.wire.valid()
}

// CarrierImage returns the pinned launcher image from the approved plan.
func (a PodObservationApproval) CarrierImage() string {
	return a.wire.Carrier
}

// VerifyPod verifies final admission and the approved launch shape, independently
// of the owning Deployment template or the Pod's readiness.
func (a PodObservationApproval) VerifyPod(raw json.RawMessage) error {
	w := a.wire
	if !w.valid() || len(raw) > maxPodObservationBytes {
		return denied("persisted Pod does not match the installed launch profile")
	}
	var pod launchPod
	if json.Unmarshal(raw, &pod) != nil {
		return denied("persisted Pod launch differs from the approved workload plan")
	}
	shape, ok := pod.admittedShape(w.Keys)
	if !ok || observationDigest(podObservationArgsDomain, shape.Container.Args) != w.ArgsDigest ||
		observationDigest(podObservationShapeDomain, shape) != w.ShapeDigest {
		return denied("persisted Pod launch differs from the approved workload plan")
	}

	// Recover literal arguments only after their full digest matches.
	d := w.Direct
	direct := launchadmission.DirectApproval{
		Namespace: d.Namespace, ServiceAccount: d.ServiceAccount, ProfileID: d.ProfileID,
		ProfileDigest: d.ProfileDigest, LaunchPlanDigest: d.LaunchPlanDigest,
		AssignmentGeneration: d.AssignmentGeneration, Revision: d.Revision, ConfigMap: d.ConfigMap,
		MaterialDigest: d.MaterialDigest, SubjectTokenAudience: d.SubjectTokenAudience,
		FederationTokenAudience: d.FederationTokenAudience, VaultAudience: d.VaultAudience,
		ApplicationImage: d.ApplicationImage, ApplicationArgs: shape.Container.Args, RuntimeClassName: d.RuntimeClassName,
		RunAsUser: d.RunAsUser, RunAsGroup: d.RunAsGroup, DatabaseNetworkLabel: d.DatabaseNetworkLabel,
	}
	if launchadmission.CheckFinalPod(raw, d.Namespace, w.Carrier, &direct) != nil {
		return denied("persisted Pod does not match the installed launch profile")
	}
	return nil
}

func (a PodObservationApproval) MarshalJSON() ([]byte, error) {
	if !a.wire.valid() {
		return nil, denied("invalid Deployment Pod observation approval")
	}
	raw, err := json.Marshal(a.wire)
	if err != nil || len(raw) > maxPodObservationApprovalBytes {
		return nil, denied("invalid Deployment Pod observation approval size")
	}
	return raw, nil
}

func (a *PodObservationApproval) UnmarshalJSON(raw []byte) error {
	if len(raw) > maxPodObservationApprovalBytes {
		return denied("invalid Deployment Pod observation approval size")
	}
	canonical, err := jcs.Transform(raw)
	var wire podObservationApproval
	if err != nil || json.Unmarshal(canonical, &wire) != nil || !wire.valid() {
		return denied("invalid Deployment Pod observation approval")
	}
	// A round trip over the fixed schema excludes unknown or differently cased
	// fields, including raw arguments and any future DirectApproval extensions.
	expected, err := canonicalObservationJSON(wire)
	if err != nil || !bytes.Equal(canonical, expected) {
		return denied("invalid Deployment Pod observation approval fields")
	}
	a.wire = wire
	return nil
}

func (w podObservationApproval) valid() bool {
	d := w.Direct
	return w.Version == 1 && validImageReference(w.Carrier) &&
		sha256Value.MatchString(w.ArgsDigest) && sha256Value.MatchString(w.ShapeDigest) &&
		validObservationKeys(w.Keys.Annotations) && validObservationKeys(w.Keys.NodeSelector) &&
		dnsLabel.MatchString(d.Namespace) && jwsv1.ValidApplicationID(d.ServiceAccount) &&
		jwsv1.ValidID(d.ProfileID) && workloaddelivery.ValidMaterialDigest(d.ProfileDigest) &&
		workloaddelivery.ValidMaterialDigest(d.LaunchPlanDigest) && workloaddelivery.ValidMaterialDigest(d.MaterialDigest) &&
		observationRevision(d.AssignmentGeneration) && observationRevision(d.Revision) &&
		workloaddelivery.ValidConfigMapName(d.ConfigMap) && workloaddelivery.ValidConfigMapName(d.RuntimeClassName) &&
		workloaddelivery.ValidFederatedAudiences(d.SubjectTokenAudience, d.FederationTokenAudience, d.VaultAudience) &&
		(d.DatabaseNetworkLabel == "" || workloaddelivery.ValidDatabaseNetworkLabelValue(d.DatabaseNetworkLabel)) &&
		validImageReference(d.ApplicationImage) &&
		d.RunAsUser > 0 && d.RunAsUser <= math.MaxInt32 && d.RunAsGroup > 0 && d.RunAsGroup <= math.MaxInt32
}

func validObservationKeys(keys []string) bool {
	if len(keys) == 0 || keys[0] == "" {
		return false
	}
	for i := 1; i < len(keys); i++ {
		if keys[i-1] >= keys[i] {
			return false
		}
	}
	return true
}

func observationRevision(value string) bool {
	revision, err := strconv.ParseInt(value, 10, 64)
	return err == nil && revision > 0 && strconv.FormatInt(revision, 10) == value
}

func observationDigest(domain string, value any) string {
	canonical, err := canonicalObservationJSON(value)
	if err != nil {
		return ""
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte(domain))
	_, _ = hash.Write(canonical)
	return fmt.Sprintf("sha256:%x", hash.Sum(nil))
}

func canonicalObservationJSON(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return jcs.Transform(raw)
}
