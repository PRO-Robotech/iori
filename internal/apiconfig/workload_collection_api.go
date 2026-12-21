// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"strconv"
	"time"

	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// Only the controller derives selectors and Kubernetes paths.
type workloadCollectionRequest struct {
	MaterialDigest    string                   `json:",omitempty"`
	ServiceAccountUID kubeobserve.UID          `json:",omitempty"`
	Candidates        bool                     `json:",omitempty"`
	Observe           *workloadCohortQuery     `json:",omitempty"`
	Watch             *workloadContinuityQuery `json:",omitempty"`
	Drain             *workloadDrainQuery      `json:",omitempty"`
}

type workloadCohortQuery struct {
	Approval                         deploymentrender.PodObservationApproval
	TemplateSHA256                   [sha256.Size]byte
	Replicas                         int32
	ManifestReference, CommandMarker string
	Annotations                      map[string]string
	AllowUnprobedWorker              bool
}

type workloadContinuityQuery struct {
	From, Through kubeobserve.ResourceVersion
}

type workloadDrainQuery struct {
	TemplateSHA256 [sha256.Size]byte
	Gate, Command  string
}

type workloadCollectionResult struct {
	MaterialMatches   *bool                                `json:",omitempty"`
	Candidates        []kubeobserve.UID                    `json:",omitzero"`
	Observation       *kubeobserve.OrdinaryDeploymentFacts `json:",omitempty"`
	ApplicationConfig string                               `json:",omitempty"`
	CarrierConfig     string                               `json:",omitempty"`
	Confirmed         bool                                 `json:",omitempty"`
}

func (q workloadFactRequest) lifetime() time.Duration {
	if q.Collection != nil && q.Collection.Watch != nil {
		// Seven seconds of WATCH plus at most one second for both hops.
		return workloadContinuityLifetime
	}
	return workloadFactLifetime
}

func (r workloadCollectionRequest) valid(d workloadFactDeployment) bool {
	if drain := r.Drain; drain != nil {
		return r.ServiceAccountUID == "" && r.MaterialDigest == "" && !r.Candidates && r.Observe == nil && r.Watch == nil &&
			drain.TemplateSHA256 != ([sha256.Size]byte{}) && jwsv1.ValidID(drain.Gate) && jwsv1.ValidID(drain.Command)
	}
	uid := string(r.ServiceAccountUID)
	if !jwsv1.ValidID(uid) || uid == d.NamespaceUID || uid == d.DeploymentUID {
		return false
	}
	if r.MaterialDigest != "" {
		return workloaddelivery.ValidMaterialDigest(r.MaterialDigest) && !r.Candidates && r.Observe == nil && r.Watch == nil
	}
	if r.Candidates {
		return r.Observe == nil && r.Watch == nil
	}
	if watch := r.Watch; watch != nil {
		first, e1 := strconv.ParseUint(string(watch.From), 10, 64)
		last, e2 := strconv.ParseUint(string(watch.Through), 10, 64)
		return r.Observe == nil && e1 == nil && e2 == nil && first > 0 && first < last &&
			strconv.FormatUint(first, 10) == string(watch.From) && strconv.FormatUint(last, 10) == string(watch.Through)
	}
	o := r.Observe
	if o == nil || o.Replicas <= 0 || o.Replicas > 50 || o.TemplateSHA256 == ([sha256.Size]byte{}) ||
		!o.Approval.ValidFor(d.Address.AccountID, d.Address.ApplicationID, o.ManifestReference) ||
		!jwsv1.ValidID(o.CommandMarker) || len(o.Annotations) != 5 {
		return false
	}
	for _, key := range []string{deploymentrender.GenerationAnnotation, deploymentrender.RevisionAnnotation, deploymentrender.ProfileAnnotation,
		deploymentrender.LaunchPlanAnnotation, deploymentrender.ProfileDigestAnnotation} {
		if o.Annotations[key] == "" {
			return false
		}
	}
	return true
}

func (out workloadCollectionResult) matches(q workloadFactRequest) bool {
	r := q.Collection
	if r == nil || q.Deployment == nil {
		return false
	}
	if r.MaterialDigest != "" || out.MaterialMatches != nil {
		return r.MaterialDigest != "" && out.MaterialMatches != nil && !out.Confirmed && out.Candidates == nil &&
			out.Observation == nil && out.ApplicationConfig == "" && out.CarrierConfig == ""
	}
	if r.Observe != nil {
		_, obj := q.objects()
		return !out.Confirmed && out.Candidates == nil && out.Observation != nil &&
			out.Observation.Matches(obj, r.ServiceAccountUID, r.Observe.Replicas) &&
			(out.ApplicationConfig == "" || deploymentReadbackDigest.MatchString(out.ApplicationConfig)) &&
			(out.CarrierConfig == "" || deploymentReadbackDigest.MatchString(out.CarrierConfig))
	}
	if out.Observation != nil || out.ApplicationConfig != "" || out.CarrierConfig != "" {
		return false
	}
	if !r.Candidates {
		return out.Confirmed && out.Candidates == nil && (r.Drain != nil || r.Watch != nil)
	}
	if out.Confirmed || out.Candidates == nil || len(out.Candidates) > 256 {
		return false
	}
	seen := make(map[kubeobserve.UID]bool, len(out.Candidates))
	for _, uid := range out.Candidates {
		if !jwsv1.ValidID(string(uid)) || seen[uid] {
			return false
		}
		seen[uid] = true
	}
	return true
}

func (c *workloadFactReconciler) collect(ctx context.Context, q workloadFactRequest) (*workloadCollectionResult, error) {
	if c.identity == nil || c.node == nil {
		return nil, workloadfence.ErrUnavailable
	}
	key, object := q.objects()
	r := q.Collection
	if drain := r.Drain; drain != nil {
		expected := workloadfence.ObjectState{Object: object, Gate: drain.Gate, Command: drain.Command}
		if err := c.identity.VerifyOrdinaryDrainDigest(ctx, key, expected, drain.TemplateSHA256); err != nil {
			return nil, err
		}
		return &workloadCollectionResult{Confirmed: true}, nil
	}
	bound, err := c.identity.BindObservedDeployment(key, object, r.ServiceAccountUID, func(ctx context.Context, node string) (kubeobserve.UID, error) {
		if node != c.scope.Node {
			return "", workloadfence.ErrDenied
		}
		return c.node(ctx, node)
	})
	if err != nil {
		return nil, err
	}
	if r.Observe == nil {
		// The selector is name-based. Pin both sides of a LIST, a WATCH
		// or a material check to the same three native object lifetimes.
		if err := c.checkBinding(ctx, key, object, r.ServiceAccountUID); err != nil {
			return nil, err
		}
		out := &workloadCollectionResult{}
		switch {
		case r.Candidates:
			out.Candidates, err = bound.CandidateUIDs(ctx)
		case r.Watch != nil:
			err = bound.ProvePodCollectionUnchanged(ctx, r.Watch.From, r.Watch.Through)
			out.Confirmed = err == nil
		case r.MaterialDigest != "":
			var matched bool
			matched, err = c.identity.VerifyDeliveryMaterial(ctx, q.profileIdentity(), r.MaterialDigest)
			out.MaterialMatches = &matched
		default:
			return nil, workloadfence.ErrDenied
		}
		if err != nil {
			return nil, err
		}
		if err := c.checkBinding(ctx, key, object, r.ServiceAccountUID); err != nil {
			return nil, err
		}
		return out, nil
	}
	o := r.Observe
	out := &workloadCollectionResult{}
	observed, err := bound.Observe(ctx, kubeobserve.RoutedDeploymentQuery{
		CommandMarker: o.CommandMarker, Replicas: o.Replicas, ManifestReference: o.ManifestReference, Annotations: o.Annotations,
		Ordinary: &kubeobserve.OrdinaryDeploymentProof{TemplateSHA256: o.TemplateSHA256, VerifyPod: o.Approval.VerifyPod,
			AllowUnprobedWorker: o.AllowUnprobedWorker, VerifyImageConfig: out.recordConfig(o)},
	})
	if err != nil {
		return nil, err
	}
	facts, err := observed.OrdinaryFacts()
	if err != nil {
		return nil, err
	}
	out.Observation = &facts
	return out, nil
}

func (c *workloadFactReconciler) checkBinding(ctx context.Context, key workloadfence.Key, object workloadfence.Object, sa kubeobserve.UID) error {
	if c.physical == nil {
		return workloadfence.ErrUnavailable
	}
	state, err := c.physical(ctx, key, object)
	if err != nil {
		return err
	}
	if id, valid := state.InstallationIdentity(object); !valid || id.ServiceAccountUID != string(sa) {
		return workloadfence.ErrDenied
	}
	return nil
}

func (q workloadFactRequest) profileIdentity() kubeobserve.ProfileIdentityQuery {
	d := q.Deployment
	return kubeobserve.ProfileIdentityQuery{ClusterID: q.Scope.Cluster, AccountID: d.Address.AccountID, ApplicationID: d.Address.ApplicationID,
		NamespaceUID: kubeobserve.UID(d.NamespaceUID), ServiceAccountUID: q.Collection.ServiceAccountUID}
}

// A runtime may report a config digest instead of the manifest reference.
// Keep at most one claim per pinned image across both LISTs. The existing OCI
// authority in the proxy must verify each such claim before using the result.
func (out *workloadCollectionResult) recordConfig(q *workloadCohortQuery) func(string, string) bool {
	return func(ref, digest string) bool {
		if !deploymentReadbackDigest.MatchString(digest) {
			return false
		}
		var dst *string
		switch ref {
		case q.ManifestReference:
			dst = &out.ApplicationConfig
		case q.Approval.CarrierImage():
			dst = &out.CarrierConfig
		default:
			return false
		}
		if *dst != "" && *dst != digest {
			return false
		}
		*dst = digest
		return true
	}
}
