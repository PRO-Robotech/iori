// Copyright (c) PRO-Robotech
// SPDX-License-Identifier: Apache-2.0

package apiconfig

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/PRO-Robotech/corelib/ids"
	"github.com/PRO-Robotech/iori/internal/deploymentrender"
	"github.com/PRO-Robotech/iori/internal/jwsv1"
	"github.com/PRO-Robotech/iori/internal/kubeobserve"
	"github.com/PRO-Robotech/iori/internal/scopedruntime"
	"github.com/PRO-Robotech/iori/internal/store"
	"github.com/PRO-Robotech/iori/internal/workloaddelivery"
	"github.com/PRO-Robotech/iori/internal/workloadfederation"
	"github.com/PRO-Robotech/iori/internal/workloadfence"
)

// The audit source and collection selector are installation inputs. They
// never come from a request, including one authenticated as a scoped Guard.
const controllerPodAuditPath = "/var/run/iori/controller-pod-audit/audit.jsonl"

type scopedPodAudit struct {
	WebhookName string `json:"webhookName"`
	PodCreator  string `json:"podCreator"`
}

type scopedPodGrant struct {
	Project     string            `json:"projectId"`
	Environment string            `json:"environmentId"`
	Component   string            `json:"componentId"`
	Name        string            `json:"deploymentName"`
	UID         string            `json:"deploymentUid"`
	Selector    map[string]string `json:"selectorLabels"`
}

func (g *scopedPodGrant) valid(s workloadFactScope, e deliveryReader) bool {
	if g == nil || !ids.IsValid(g.Project, "prj") || !jwsv1.ValidID(g.Component) ||
		!workloaddelivery.ValidConfigMapName(g.Name) || len(g.Selector) == 0 ||
		!workloadfence.AllowsInstallationAddress(s.SystemAccount, store.Address{AccountID: e.Account, ProjectID: g.Project,
			ApplicationID: e.Application, EnvironmentID: g.Environment}) {
		return false
	}
	for name := range g.Selector {
		if name == "" {
			return false
		}
	}
	uids := []string{g.UID, e.NamespaceUID, e.ServiceAccountUID}
	for i, id := range uids {
		if !jwsv1.ValidJTI(id) || slices.Contains(uids[:i], id) {
			return false
		}
	}
	return true
}

func (g scopedPodGrant) digest() [sha256.Size]byte {
	raw, _ := json.Marshal(g)
	return sha256.Sum256(raw)
}

type scopedPodSelection struct {
	Environment, Name, UID, Image string
	Deployment                    [sha256.Size]byte
	Approval                      deploymentrender.PodObservationApproval
}

func (q deliveryObservationRequest) readerKey() deliveryReaderKey {
	key := deliveryReaderKey{q.Caller, q.Target, q.Account, q.Application, ""}
	if q.Pod != nil {
		key.Environment = q.Pod.Environment
	}
	return key
}

func deliveryLimit(caller string) int {
	if caller == deliveryScopedGuardCaller {
		return workloadFactLimit
	}
	return deliveryObservationLimit
}

func (s scopedPodSelection) allowed(e deliveryReader) bool {
	return e.Deployment != nil && s.Environment == e.Deployment.Environment &&
		s.Deployment == e.Deployment.digest() && workloaddelivery.ValidConfigMapName(s.Name) &&
		jwsv1.ValidJTI(s.UID) && s.UID != e.Deployment.UID && s.UID != e.NamespaceUID && s.UID != e.ServiceAccountUID &&
		s.Approval.ValidFor(e.Account, e.Application, s.Image)
}

func (r deliveryObservationResult) validPod(q deliveryObservationRequest) bool {
	if q.Pod == nil || !*r.Matched {
		return r.Pod == nil
	}
	p := r.Pod
	if p == nil || p.PodName != q.Pod.Name || string(p.PodUID) != q.Pod.UID ||
		p.Namespace != q.Account || p.ServiceAccountName != q.Application ||
		string(p.NamespaceUID) != q.NamespaceUID || string(p.ServiceAccountUID) != q.ServiceAccountUID ||
		p.PodResourceVersion == "" || !p.ReplicaSet.Controller || p.ReplicaSet.APIVersion != "apps/v1" ||
		p.ReplicaSet.Kind != "ReplicaSet" || !workloaddelivery.ValidConfigMapName(p.ReplicaSet.Name) ||
		!workloaddelivery.ValidConfigMapName(p.Deployment.Name) || p.Deployment.ResourceVersion == "" ||
		p.Deployment.ReplicaSetResourceVersion == "" || !jwsv1.ValidJTI(p.AuditID) ||
		!workloaddelivery.ValidMaterialDigest(p.TemplateDigest) || p.AuditCompletedAt.IsZero() ||
		p.AuditCompletedAt.After(q.ExpiresAt) {
		return false
	}
	uids := []kubeobserve.UID{p.PodUID, p.NamespaceUID, p.ServiceAccountUID, p.ReplicaSet.UID, p.Deployment.UID}
	for i, uid := range uids {
		if !jwsv1.ValidJTI(string(uid)) || slices.Contains(uids[:i], uid) {
			return false
		}
	}
	return true
}

type scopedPodReaders map[deliveryReaderKey]*workloadfederation.DeploymentPodObserver

func (c *infrastructureReconciler) observeScopedPod(ctx context.Context, q deliveryObservationRequest) (deliveryObservationResult, error) {
	reader := c.podReaders[q.readerKey()]
	if reader == nil {
		return deliveryObservationResult{}, workloadfence.ErrUnavailable
	}
	s := q.Pod
	birth, err := reader.ObserveApproved(ctx, s.Name, s.UID, s.Image, s.Approval)
	if err != nil || ctx.Err() != nil {
		return deliveryObservationResult{}, workloadfence.ErrUnavailable
	}
	yes := birth != nil
	out := deliveryObservationResult{RequestSHA256: q.digest(), Matched: &yes}
	if yes {
		evidence := scopedruntime.EvidenceFromBirth(*birth)
		out.Pod = &evidence
	}
	if !out.valid(q) {
		return deliveryObservationResult{}, workloadfence.ErrUnavailable
	}
	return out, nil
}

func openScopedPodEvidence(owner ReadOwner, budget time.Duration, installation, target string, slot effectSlot) (scopedruntime.PodEvidenceReader, error) {
	client, err := openDeliveryObservation(owner, budget, installation, slot.ClusterID, target, deliveryScopedGuardCaller)
	if err != nil {
		return nil, err
	}
	pin := scopedPodGrant{Project: slot.ProjectID, Environment: slot.EnvironmentID, Component: slot.ComponentID,
		Name: slot.DeploymentName, UID: slot.DeploymentUID, Selector: maps.Clone(slot.SelectorLabels)}
	if !jwsv1.ValidJTI(pin.UID) || !jwsv1.ValidJTI(slot.ServiceAccountUID) || !jwsv1.ValidJTI(slot.NamespaceUID) ||
		!workloaddelivery.ValidConfigMapName(pin.Name) || len(pin.Selector) == 0 || !jwsv1.ValidID(pin.Component) {
		return nil, workloadfence.ErrInvalid
	}
	return func(ctx context.Context, query workloadfederation.ApprovalQuery, launch *deploymentrender.ApprovedLaunch) (*scopedruntime.PodEvidence, error) {
		if launch == nil || !launch.IsDeployment(pin.Name, pin.UID) || !maps.Equal(pin.Selector, launch.SelectorLabels()) {
			return nil, workloadfence.ErrUnavailable
		}
		approval, err := launch.PodObservationApproval()
		if err != nil {
			return nil, workloadfence.ErrUnavailable
		}
		repo, manifest, _ := launch.OCI()
		q := client.base
		q.Account, q.Application = slot.AccountID, slot.ApplicationID
		q.NamespaceUID, q.ServiceAccountUID = slot.NamespaceUID, slot.ServiceAccountUID
		q.Pod = &scopedPodSelection{Environment: pin.Environment, Name: query.PodName, UID: query.PodUID, Image: repo + "@" + manifest,
			Deployment: pin.digest(), Approval: approval}
		if !q.Pod.allowed(deliveryReader{Account: q.Account, Application: q.Application, NamespaceUID: q.NamespaceUID,
			ServiceAccountUID: q.ServiceAccountUID, Deployment: &pin}) {
			return nil, workloadfence.ErrDenied
		}
		result, err := client.exchange(ctx, q)
		if err != nil {
			return nil, err
		}
		if !*result.Matched {
			return nil, nil
		}
		if result.Pod.Deployment.Name != pin.Name || string(result.Pod.Deployment.UID) != pin.UID {
			return nil, workloadfence.ErrUnavailable
		}
		return result.Pod, nil
	}, nil
}
